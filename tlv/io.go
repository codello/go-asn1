// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"errors"
	"io"
)

// decoderByteReader implements [io.ByteReader] with the readByte method of a
// [Decoder].
type decoderByteReader Decoder

func (r *decoderByteReader) ReadByte() (byte, error) { return (*Decoder)(r).readByte() }

//region bufferedReader

// maxConsecutiveEmptyReads is the maximum number of empty reads before
// [bufferedReader] returns an error from its Read method.
const maxConsecutiveEmptyReads = 100

// errNegativeRead indicates that a reader returned a negative number from its
// Read method.
var errNegativeRead = errors.New("tlv: reader returned negative count from Read")

// bufferedReader works similar to the [bufio.Reader] type but supports an
// additional limit that controls how far buffer fills may read ahead.
//
// The limit is controlled via the [bufferedReader.Limit] and
// [bufferedReader.SetLimit] methods.
//
//   - A limit of 0 indicates that no reading ahead is allowed. Reading from the
//     bufferedReader will directly read from the underlying reader.
//   - A limit of -1 indicates that buffer fills may read arbitrarily far ahead.
//   - Any other positive limit indicates the number of bytes that may be read
//     during buffer fills.
//
// Note that even for a limit of 0, read operations may read buffered data, if
// the buffer is already filled.
type bufferedReader struct {
	rd   io.Reader
	buf  []byte
	r, w int // buf read and write positions
	lim  int // number of bytes we are allowed to buffer from rd
	err  error
}

// Reset resets b to read from r. The buffer of b will be reused but its
// contents are discarded.
func (b *bufferedReader) Reset(r io.Reader) {
	b.rd = r
	if b.buf == nil && r != nil {
		b.buf = make([]byte, 1024)
	}
	b.r = 0
	b.w = 0
	b.lim = 0
	b.err = nil
}

// SetLimit configures the buffer limit of b. b will not read more than n bytes
// ahead from the current position to fill its buffer. If b has already buffered
// more than n bytes, it will not buffer any additional bytes (unless a new
// limit is set).
func (b *bufferedReader) SetLimit(n int) { b.lim = n }

// Limit returns the current buffer limit of b. The buffer limit is the number
// of bytes that b is allowed to read ahead of the current position. A limit of
// 0 indicates that b is not allowed to read ahead. A limit of -1 indicates that
// b may read arbitrarily far.
//
// Note that the value returned by this method is always relative to the current
// read position. The value may differ from the limit last set via
// [bufferedReader.SetLimit].
func (b *bufferedReader) Limit() int { return b.lim }

// fill reads a new chunk into the buffer.
func (b *bufferedReader) fill() {
	// Slide existing data to beginning.
	if b.r > 0 {
		copy(b.buf, b.buf[b.r:b.w])
		b.w -= b.r
		b.r = 0
	}

	if b.w >= len(b.buf) {
		panic("tlv: tried to fill full buffer")
	}

	// Read new data: try a limited number of times.
	for i := maxConsecutiveEmptyReads; i > 0; i-- {
		n, err := b.rd.Read(b.buf[b.w:MinLength(len(b.buf), b.lim)])
		if n < 0 {
			panic(errNegativeRead)
		}
		b.w += n
		b.lim = max(b.lim-n, LengthIndefinite)
		if err != nil {
			b.err = err
			return
		}
		if n > 0 {
			return
		}
	}
	b.err = io.ErrNoProgress
}

// readErr returns any error encountered during the last fill operation.
func (b *bufferedReader) readErr() error {
	err := b.err
	b.err = nil
	return err
}

// Buffered returns the number of bytes that are currently in the buffer.
func (b *bufferedReader) Buffered() int { return b.w - b.r }

// Read implements [io.Reader].
func (b *bufferedReader) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		if b.Buffered() > 0 {
			return 0, nil
		}
		return 0, b.readErr()
	}
	if b.r == b.w { //nolint:nestif // The structure is the same as in bufio.Reader.Read.
		if b.err != nil {
			return 0, b.readErr()
		}
		if len(p) >= len(b.buf) || b.lim == 0 {
			// Read directly into p to avoid copy.
			n, b.err = b.rd.Read(p)
			if n < 0 {
				panic(errNegativeRead)
			}
			if b.lim > 0 {
				b.lim = max(b.lim-n, 0)
			}
			return n, b.readErr()
		}
		// One read.
		// Do not use b.fill, which will loop.
		b.r = 0
		b.w = 0
		n, b.err = b.rd.Read(b.buf[:MinLength(len(b.buf), b.lim)])
		if n < 0 {
			panic(errNegativeRead)
		}
		if n == 0 {
			return 0, b.readErr()
		}
		b.w += n
		b.lim = max(b.lim-n, LengthIndefinite)
	}

	n = copy(p, b.buf[b.r:b.w])
	b.r += n
	return n, nil
}

// ReadByte implements [io.ByteReader].
func (b *bufferedReader) ReadByte() (byte, error) {
	for b.r == b.w {
		if b.err != nil {
			return 0, b.readErr()
		}
		if b.lim == 0 {
			if br, ok := b.rd.(io.ByteReader); ok {
				return br.ReadByte()
			}
			// The buffer is empty, so it can hold the byte.
			_, err := io.ReadFull(b.rd, b.buf[:1])
			return b.buf[0], err
		}
		b.fill()
	}
	c := b.buf[b.r]
	b.r++
	return c, nil
}

// Discard discards up to n bytes from b. It returns the number of bytes
// discarded. An error is returned iff discarded < n.
//
// If the underlying reader of r implements its own Discard method it will be
// used for more efficient discarding.
func (b *bufferedReader) Discard(n int) (discarded int, err error) {
	if n < 0 {
		return 0, errors.New("tlv: negative count")
	}
	discarded = min(n, b.Buffered())
	b.r += discarded
	if discarded == n {
		return discarded, nil
	}
	if b.err != nil {
		return discarded, b.readErr()
	}
	if n-discarded > len(b.buf) {
		// Smaller remainders are read with one fill.
		d, err := discard(b.rd, n-discarded, b.buf)
		discarded += d
		if b.lim > 0 {
			b.lim = max(b.lim-d, 0)
		}
		if d != 0 || !errors.Is(err, errors.ErrUnsupported) {
			return discarded, err
		}
	}

	// Read the remaining bytes into the buffer and drop them.
	if b.lim >= 0 {
		b.lim = max(b.lim, n-discarded)
	}
	for discarded < n {
		if b.r == b.w {
			if b.err != nil {
				return discarded, b.readErr()
			}
			b.fill()
			continue
		}
		skip := min(n-discarded, b.Buffered())
		b.r += skip
		discarded += skip
	}
	return discarded, nil
}

//endregion

// discard implements a fast path for discarding n bytes from r. Its return
// values follow the same contract as [bufio.Reader.Discard]. It returns
// (0, errors.ErrUnsupported) if no fast path exists for r.
//
// buf holds a byte that discard reads. It can be nil if r implements
// [io.ByteReader].
func discard(r io.Reader, n int, buf []byte) (int, error) {
	if dr, ok := r.(interface{ Discard(n int) (int, error) }); ok {
		discarded, err := dr.Discard(n)
		if discarded != 0 || !errors.Is(err, errors.ErrUnsupported) {
			return discarded, err
		}
	}
	s, ok := r.(io.Seeker)
	if !ok {
		return 0, errors.ErrUnsupported
	}
	// Seeking by 0 bytes does not move the offset, so a failure is safe.
	start, err := s.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, errors.ErrUnsupported
	}
	if _, err = s.Seek(int64(n-1), io.SeekCurrent); err != nil {
		return 0, err
	}

	// Seeking past the end is not an error. Reading the last byte detects
	// truncated input.
	if br, ok := r.(io.ByteReader); ok {
		_, err = br.ReadByte()
	} else {
		_, err = io.ReadFull(r, buf[:1])
	}
	switch {
	case err == nil:
		return n, nil
	case err != io.EOF:
		return n - 1, err
	}
	end, err := s.Seek(0, io.SeekEnd)
	if err != nil {
		// we cannot reliably determine how many bytes were discarded
		return 0, err
	}
	return int(end - start), io.EOF
}

// encoderByteWriter implements [io.ByteWriter] with the writeByte method of an
// [Encoder].
type encoderByteWriter Encoder

func (w *encoderByteWriter) WriteByte(b byte) error { return (*Encoder)(w).writeByte(b) }

//region bufferedWriter

// bufferedWriter works similar to [bufio.Writer] but supports a flush
// checkpoint set by [bufferedWriter.Flushable].
type bufferedWriter struct {
	wr  io.Writer
	buf []byte
	n   int
	cp  int // flushable checkpoint
}

// Reset resets b to write to w. The buffer of b is reused, and any buffered
// data is discarded.
func (b *bufferedWriter) Reset(w io.Writer) {
	b.wr = w
	if b.buf == nil && w != nil {
		b.buf = make([]byte, 1024)
	}
	b.n = 0
	b.cp = 0
}

// Flushable marks the current buffer position as a checkpoint for subsequent
// calls to [bufferedWriter.flush].
func (b *bufferedWriter) Flushable() {
	b.cp = b.n
}

// Flush writes all buffered data to the underlying writer.
func (b *bufferedWriter) Flush() error {
	// Flush should flush the entire buffer, so we implicitly accept the current
	// position as flushable
	b.Flushable()
	return b.flush()
}

// flush writes buffered data up to the checkpoint (or all buffered data if no
// checkpoint is set) to the underlying writer. Any unwritten bytes remain in
// the buffer.
func (b *bufferedWriter) flush() error {
	if b.n == 0 {
		return nil
	}
	write := b.cp
	if write == 0 {
		// We have to write some bytes.
		// Without a checkpoint we flush the entire buffer.
		write = b.n
	}
	n, err := b.wr.Write(b.buf[:write])
	if n > 0 {
		// move unwritten data to the front of the buffer
		copy(b.buf[0:b.n-n], b.buf[n:b.n])
		b.n -= n
		b.cp = max(b.cp-n, 0)
	}
	if n < write && err == nil {
		err = io.ErrShortWrite
	}
	return err
}

// Available returns the number of unused bytes in the buffer.
func (b *bufferedWriter) Available() int { return len(b.buf) - b.n }

// Buffered returns the number of bytes that are currently in the buffer.
func (b *bufferedWriter) Buffered() int { return b.n }

// Write implements [io.Writer].
func (b *bufferedWriter) Write(p []byte) (nn int, err error) {
	for len(p) > b.Available() && err == nil {
		var n int
		if b.Buffered() == 0 {
			// Large write, empty buffer.
			// Write directly from p to avoid copy.
			n, err = b.wr.Write(p)
		} else {
			n = copy(b.buf[b.n:], p)
			b.n += n
			err = b.flush()
		}
		nn += n
		p = p[n:]
	}
	if err != nil {
		return nn, err
	}
	n := copy(b.buf[b.n:], p)
	b.n += n
	nn += n
	return nn, nil
}

// WriteByte implements [io.ByteWriter].
func (b *bufferedWriter) WriteByte(c byte) error {
	if b.Available() <= 0 {
		if err := b.flush(); err != nil {
			return err
		}
	}
	b.buf[b.n] = c
	b.n++
	return nil
}

//endregion
