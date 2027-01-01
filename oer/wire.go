package oer

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"math"
	"math/bits"
	"slices"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/vlq"
)

const (
	// maxPooledBufSize limits memory retained by pooled encode/decode buffers.
	maxPooledBufSize = 64 << 10

	// maxReadChunk bounds the initial allocation per read iteration on streaming
	// readers so untrusted lengths cannot trigger OOM before hitting EOF.
	maxReadChunk = 4096
)

//region wire primitives

// appendLengthDeterminant appends the minimal OER length determinant for n to dst (Rec.
// ITU-T X.696, section 8.6). n must be non-negative.
func appendLengthDeterminant(dst []byte, n int) []byte {
	if n < 128 {
		return append(dst, byte(n))
	}
	numBytes := (bits.Len64(uint64(n)) + 7) / 8
	dst = append(dst, 0x80|byte(numBytes))
	for shift := (numBytes - 1) * 8; shift >= 0; shift -= 8 {
		dst = append(dst, byte(n>>shift))
	}
	return dst
}

// appendQuantity appends the minimal OER quantity field (length determinant +
// variable-size unsigned integer) for n to dst (Rec. ITU-T X.696, section
// 17.2). n must be non-negative.
func appendQuantity(dst []byte, n int) []byte {
	numBytes := max(1, (bits.Len64(uint64(n))+7)/8)
	dst = append(dst, byte(numBytes))
	for shift := (numBytes - 1) * 8; shift >= 0; shift -= 8 {
		dst = append(dst, byte(n>>shift))
	}
	return dst
}

// compareZeroPadded compares a and b as octet strings padded on the right with
// zero octets to equal length (Rec. ITU-T X.696, section 31.8).
func compareZeroPadded(a, b []byte) int {
	n := min(len(a), len(b))
	if c := bytes.Compare(a[:n], b[:n]); c != 0 {
		return c
	}
	nonZero := func(x byte) bool { return x != 0 }
	if slices.ContainsFunc(a[n:], nonZero) {
		return 1
	}
	if slices.ContainsFunc(b[n:], nonZero) {
		return -1
	}
	return 0
}

//endregion

//region type bitmap

// bitmap is a presence bitmap. Bit 0 is the most significant bit of the first
// octet.
type bitmap []byte

// get reports whether bit i is set. Bits past the end of b are not set.
func (b bitmap) get(i int) bool { return i/8 < len(b) && b[i/8]&(0x80>>(i%8)) != 0 }

// set sets bit i, which must be within b.
func (b bitmap) set(i int) { b[i/8] |= 0x80 >> (i % 8) }

//endregion

//region encodeState wire helpers

// writeByte appends b to e.buf.
func (e *encodeState) writeByte(b byte) {
	e.buf = append(e.buf, b)
}

// writeBytes appends p to e.buf.
func (e *encodeState) writeBytes(p []byte) {
	e.buf = append(e.buf, p...)
}

// writeString appends s to e.buf.
func (e *encodeState) writeString(s string) {
	e.buf = append(e.buf, s...)
}

// writeLengthDeterminant writes the minimal OER length determinant for n (Rec.
// ITU-T X.696, section 8.6). n must be non-negative.
func (e *encodeState) writeLengthDeterminant(n int) {
	e.buf = appendLengthDeterminant(e.buf, n)
}

// writeQuantity writes the minimal OER quantity field for n (Rec. ITU-T X.696,
// section 17.2). n must be non-negative.
func (e *encodeState) writeQuantity(n int) {
	e.buf = appendQuantity(e.buf, n)
}

// writeTag writes the OER encoding of tag (Rec. ITU-T X.696, section 8.7).
func (e *encodeState) writeTag(tag asn1.Tag) {
	classBits := byte(tag.Class() >> 8)
	num := tag.Number()
	if num < 63 {
		e.buf = append(e.buf, classBits|byte(num))
		return
	}
	e.buf = append(e.buf, classBits|0x3F)
	e.buf = vlq.Append(e.buf, num)
}

// withLengthDeterminant runs fn and prefixes the octets appended to e.buf with
// their OER length determinant (Rec. ITU-T X.696, section 8.6).
func (e *encodeState) withLengthDeterminant(fn func(*encodeState) error) error {
	start := len(e.buf)
	e.buf = append(e.buf, 0)
	if err := fn(e); err != nil {
		return err
	}
	n := len(e.buf) - start - 1
	if n < 128 {
		e.buf[start] = byte(n)
		return nil
	}
	var prefix [9]byte
	e.buf = slices.Replace(e.buf, start, start+1, appendLengthDeterminant(prefix[:0], n)...)
	return nil
}

// withQuantity runs fn and prefixes the octets appended to e.buf with the OER
// quantity field for the count returned by fn (Rec. ITU-T X.696, section 17.2).
func (e *encodeState) withQuantity(fn func(*encodeState) (int, error)) error {
	start := len(e.buf)
	e.buf = append(e.buf, 0, 0)
	count, err := fn(e)
	if err != nil {
		return err
	}
	var prefix [9]byte
	e.buf = slices.Replace(e.buf, start, start+2, appendQuantity(prefix[:0], count)...)
	return nil
}

//endregion

//region type decodeReader

// errLimitExceeded is returned by [decodeReader] when a read exceeds the active
// limit.
var errLimitExceeded = errors.New("read exceeds limit")

// decodeReader implements an [io.Reader] and [io.ByteReader] backed by a byte
// slice or another reader. Similar to [io.LimitReader] it can be limited to a
// certain number of bytes before reading returns [errLimitExceeded].
//
// Backing readers are pooled to avoid allocations.
type decodeReader struct {
	r    io.Reader
	bytr io.ByteReader
	raw  bytes.Reader
	br   *bufio.Reader
	one  [1]byte // single-byte buffer when r does not implement io.ByteReader

	offset   int64 // number of bytes read since the last reset
	end      int64 // offset at which the active limit ends
	allowEOF bool  // true before the first byte of an unbuffered read
}

// reset releases backing resources held by r. After reset returns r is not
// usable. Call [decodeReader.resetBytes], [decodeReader.resetBuffered], or
// [decodeReader.resetUnbuffered] before reusing r.
func (r *decodeReader) reset() {
	r.r = nil
	r.bytr = nil
	r.raw.Reset(nil)
	if r.br != nil {
		r.br.Reset(nil)
	}
	r.end = math.MaxInt64
	r.offset = 0
	r.allowEOF = false
}

// resetBytes releases backing resources held by r and prepares it to read from
// the given byte slice.
func (r *decodeReader) resetBytes(b []byte) {
	r.reset()
	r.raw.Reset(b)
	r.r = &r.raw
	r.bytr = &r.raw
}

// resetBuffered releases backing resources held by r and prepares it to read
// from src. Unless src implements [io.ByteReader], r will buffer reads from
// src.
func (r *decodeReader) resetBuffered(src io.Reader) {
	r.reset()
	if br, ok := src.(io.ByteReader); ok {
		r.r = src
		r.bytr = br
		return
	}
	if r.br == nil {
		r.br = bufio.NewReader(src)
	} else {
		r.br.Reset(src)
	}
	r.r = r.br
	r.bytr = r.br
}

// resetUnbuffered releases backing resources held by r and prepares it to read
// from src. For efficient reading, src should implement [io.ByteReader].
func (r *decodeReader) resetUnbuffered(src io.Reader) {
	r.reset()
	r.r = src
	r.bytr, _ = src.(io.ByteReader)
	r.allowEOF = true
}

// pushLimit limits r to the next n bytes and returns the previous limit for
// [decodeReader.popLimit]. It returns [errLimitExceeded] if n exceeds the
// active limit.
func (r *decodeReader) pushLimit(n int) (prev int64, err error) {
	if int64(n) > r.end-r.offset {
		return 0, errLimitExceeded
	}
	prev, r.end = r.end, r.offset+int64(n)
	return prev, nil
}

// popLimit restores the limit prev and returns the number of bytes that were
// left unread within the limit it replaces.
func (r *decodeReader) popLimit(prev int64) int64 {
	rem := r.end - r.offset
	r.end = prev
	return rem
}

// Read implements [io.Reader].
func (r *decodeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.offset == r.end {
		return 0, errLimitExceeded
	}
	p = p[:min(int64(len(p)), r.end-r.offset)]
	n, err := r.r.Read(p)
	r.offset += int64(n)
	if n > 0 {
		r.allowEOF = false
		return n, err
	}
	return 0, r.mapEOF(err)
}

func (r *decodeReader) ReadByte() (byte, error) {
	if r.offset == r.end {
		return 0, errLimitExceeded
	}
	var b byte
	var err error
	if r.bytr != nil {
		b, err = r.bytr.ReadByte()
	} else {
		_, err = io.ReadFull(r.r, r.one[:])
		b = r.one[0]
	}
	if err != nil {
		return 0, r.mapEOF(err)
	}
	r.offset++
	r.allowEOF = false
	return b, nil
}

// AppendTo appends the next n bytes from r to dst and returns the extended
// buffer. If an error occurs, AppendTo returns the bytes that have been
// appended up to the error.
func (r *decodeReader) AppendTo(dst []byte, n int) ([]byte, error) {
	if n < 0 {
		return dst, errors.New("oer: negative count")
	}
	if n == 0 {
		return dst, nil
	}
	for rem := n; rem > 0; {
		chunk := min(rem, maxReadChunk)
		dst = slices.Grow(dst, chunk)
		start := len(dst)
		dst = dst[:start+chunk]
		nr, err := io.ReadFull(r, dst[start:])
		dst = dst[:start+nr]
		if err != nil {
			return dst, err
		}
		rem -= nr
	}
	return dst, nil
}

// Discard skips the next n bytes, returning the number of bytes discarded.
// If Discard skips fewer than n bytes, it also returns an error.
func (r *decodeReader) Discard(n int) (int, error) {
	if n < 0 {
		return 0, errors.New("oer: negative count")
	}
	if n == 0 {
		return 0, nil
	}
	discarded, err := io.CopyN(io.Discard, r, int64(n))
	return int(discarded), r.mapEOF(err)
}

// Offset returns the number of bytes read so far.
func (r *decodeReader) Offset() int64 { return r.offset }

// atEOF reports whether the underlying buffered/slice reader has no unread
// bytes remaining.
func (r *decodeReader) atEOF() (bool, error) {
	_, err := r.bytr.ReadByte()
	if err == io.EOF {
		return true, nil
	}
	return false, err
}

func (r *decodeReader) mapEOF(err error) error {
	if err == io.EOF && !r.allowEOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

//endregion

//region decodeState wire helpers

// readScratch reads n bytes into d.scratch and returns a temporary view.
// Callers must not retain the returned slice beyond the next readScratch call
// on d.
func (d *decodeState) readScratch(n int) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	bs, err := d.r.AppendTo(d.scratch[:0], n)
	if err != nil {
		return nil, err
	}
	d.scratch = bs
	return bs, nil
}

// readLengthDeterminant reads an OER length determinant (Rec. ITU-T X.696,
// section 8.6).
func (d *decodeState) readLengthDeterminant() (int, error) {
	off := d.r.Offset()
	b, err := d.r.ReadByte()
	if err != nil {
		return 0, err
	}
	if b < 0x80 {
		return int(b), nil
	}
	n := int(b & 0x7F)
	if n == 0 {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("invalid length determinant 0x80")}
	}
	minimal := options.Test(d.opts, options.FlagMinimalLength)
	var v uint64
	sig := 0
	for i := range n {
		c, err := d.r.ReadByte()
		if err != nil {
			return 0, err
		}
		if i == 0 && minimal && c == 0 {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("length determinant is not minimally encoded")}
		}
		if sig == 0 && c == 0 {
			continue
		}
		sig++
		if sig > 8 {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("length determinant overflows int")}
		}
		v = v<<8 | uint64(c)
	}
	if v > uint64(math.MaxInt) {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("length determinant overflows int")}
	}
	if minimal && v < 128 {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("length determinant is not minimally encoded")}
	}
	return int(v), nil
}

// readQuantity reads an OER SEQUENCE OF / SET OF quantity field (Rec. ITU-T
// X.696, sections 17.2 and 31.7).
func (d *decodeState) readQuantity() (int, error) {
	off := d.r.Offset()
	nLen, err := d.readLengthDeterminant()
	if err != nil {
		return 0, err
	}
	if nLen == 0 {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("empty quantity field")}
	}
	minimal := options.Test(d.opts, options.FlagMinimalIntegers)
	var v uint64
	sig := 0
	for i := range nLen {
		c, err := d.r.ReadByte()
		if err != nil {
			return 0, err
		}
		if i == 0 && minimal && nLen > 1 && c == 0 {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("quantity is not minimally encoded")}
		}
		if sig == 0 && c == 0 {
			continue
		}
		sig++
		if sig > 8 {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("quantity overflows int")}
		}
		v = v<<8 | uint64(c)
	}
	if v > uint64(math.MaxInt) {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("quantity overflows int")}
	}
	return int(v), nil
}

// readTag reads an OER tag (Rec. ITU-T X.696, section 8.7).
func (d *decodeState) readTag() (asn1.Tag, error) {
	off := d.r.Offset()
	b, err := d.r.ReadByte()
	if err != nil {
		return 0, err
	}
	class := asn1.Class(b&0xC0) << 8
	num := uint(b & 0x3F)
	if num < 0x3F {
		tag := class | asn1.Tag(num)
		if tag == asn1.TagReserved {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("reserved tag [UNIVERSAL 0]")}
		}
		return tag, nil
	}
	num, err = vlq.ReadMinimal[uint](&d.r)
	if err != nil {
		if errors.Is(err, vlq.ErrNotMinimal) || errors.Is(err, vlq.ErrOverflow) {
			return 0, &SyntaxError{ByteOffset: off, Err: err}
		}
		return 0, err
	}
	if num < 63 {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("tag number below 63 in long form")}
	}
	if num > asn1.MaxTag {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("tag number exceeds maximum")}
	}
	return class | asn1.Tag(num), nil
}

// withLengthDeterminant reads an OER length determinant (Rec. ITU-T X.696,
// section 8.6), runs fn within a bounded window of that exact length, and
// verifies that fn consumed every byte.
func (d *decodeState) withLengthDeterminant(fn func(*decodeState) error) error {
	off := d.r.Offset()
	n, err := d.readLengthDeterminant()
	if err != nil {
		return err
	}
	prev, err := d.r.pushLimit(n)
	if err != nil {
		return &SyntaxError{ByteOffset: off, Err: errors.New("value exceeds enclosing length")}
	}
	err = fn(d)
	rem := d.r.popLimit(prev)
	if err != nil {
		if errors.Is(err, errLimitExceeded) {
			return &SyntaxError{ByteOffset: d.r.Offset(), Err: errors.New("value exceeds declared length")}
		}
		return err
	}
	if rem != 0 {
		return &SyntaxError{ByteOffset: d.r.Offset(), Err: errors.New("trailing bytes in value")}
	}
	return nil
}

// skipLengthPrefixed reads an OER length determinant and skips its payload
// bytes.
func (d *decodeState) skipLengthPrefixed() error {
	n, err := d.readLengthDeterminant()
	if err != nil {
		return err
	}
	_, err = d.r.Discard(n)
	return err
}

//endregion
