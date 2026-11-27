// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

func TestBufferedReader(t *testing.T) {
	t.Parallel()
	limits := []int{-1, 0, 1, 10, 20, 64, 1024}
	input := strings.Repeat("abc", 1024)

	for _, limit := range limits {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			t.Parallel()
			r := new(bufferedReader)
			r.Reset(strings.NewReader(input))
			if err := iotest.TestReader(r, []byte(input)); err != nil {
				t.Errorf("Read() returned an unexpected error: %s", err)
			}
		})
	}
}

func TestBufferedReader_Limit(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)

	for _, limit := range []int{0, 1, 10, 20, 64, 1024} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			t.Parallel()
			sr := strings.NewReader(input)
			r := new(bufferedReader)
			r.Reset(sr)
			r.SetLimit(limit)
			_, err := r.ReadByte()
			if err != nil {
				t.Errorf("ReadByte() returned an unexpected error: %s", err)
			}
			if r.Buffered() > max(limit-1, 0) {
				t.Errorf("r.Buffered() = %d, expected < %d", r.Buffered(), limit)
			}
			if len(input)-sr.Len() != r.Buffered()+1 {
				t.Errorf("r read %d bytes, expected %d", len(input)-sr.Len(), r.Buffered())
			}
		})
	}
}

func TestBufferedReader_LimitDirectRead(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)
	sr := strings.NewReader(input)
	r := new(bufferedReader)
	r.Reset(sr)
	r.SetLimit(2000)
	p := make([]byte, 1500)
	if _, err := io.ReadFull(r, p); err != nil {
		t.Fatalf("ReadFull() returned an unexpected error: %s", err)
	}
	if _, err := r.ReadByte(); err != nil {
		t.Fatalf("ReadByte() returned an unexpected error: %s", err)
	}
	if read := len(input) - sr.Len(); read > 2000 {
		t.Errorf("r read %d bytes, expected at most 2000", read)
	}
}

func TestBufferedReader_Discard(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)
	t.Run("Seeker", func(t *testing.T) {
		t.Parallel()
		sr := strings.NewReader(input)
		r := new(bufferedReader)
		r.Reset(sr)
		n, err := r.Discard(100)
		if err != nil {
			t.Errorf("r.Discard(100) returned an unexpected error: %s", err)
		}
		if n != 100 {
			t.Errorf("r.Discard(100) = %d, expected %d", n, 100)
		}
	})
	t.Run("DiscardMore", func(t *testing.T) {
		t.Parallel()
		sr := strings.NewReader(input)
		r := new(bufferedReader)
		r.Reset(sr)
		n, err := r.Discard(len(input) + 5)
		if err != io.EOF {
			t.Errorf("r.Discard(%d) returned an unexpected error: %s, want %s", n, err, io.EOF)
		}
		if n != len(input) {
			t.Errorf("r.Discard(%d) = %d, expected %d", len(input)+5, n, len(input))
		}
	})
}

func TestBufferedWriter(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)

	var buf bytes.Buffer
	buf.Grow(len(input))
	w := new(bufferedWriter)
	w.Reset(&buf)
	n, err := io.WriteString(w, input)
	if err != nil {
		t.Errorf("io.WriteString(w) returned an unexpected error: %s", err)
	}
	err = w.Flush()
	if err != nil {
		t.Errorf("w.Flush() returned an unexpected error: %s", err)
	}
	if n != len(input) {
		t.Errorf("io.WriteString(w) = %d, expected %d", n, len(input))
	}
}

// shortWriter writes one byte less than requested and returns no error.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	return max(len(p)-1, 0), nil
}

func TestBufferedWriter_ShortWrite(t *testing.T) {
	t.Parallel()
	w := new(bufferedWriter)
	w.Reset(shortWriter{})
	if _, err := w.Write([]byte("abc")); err != nil {
		t.Fatalf("w.Write() returned an unexpected error: %s", err)
	}
	if err := w.Flush(); err != io.ErrShortWrite {
		t.Errorf("w.Flush() = %v, want %v", err, io.ErrShortWrite)
	}
}

func TestBufferedWriter_Flushable(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)

	var buf bytes.Buffer
	buf.Grow(len(input))
	w := &bufferedWriter{buf: make([]byte, 1024)}
	w.Reset(&buf)
	n, err := io.WriteString(w, input[0:500])
	if err != nil {
		t.Errorf("io.WriteString(w) returned an unexpected error: %s", err)
	}
	if n != 500 {
		t.Errorf("io.WriteString(w) = %d, expected %d", n, 500)
	}
	w.Flushable()
	n, err = io.WriteString(w, input[500:1500])
	if err != nil {
		t.Errorf("io.WriteString(w) returned an unexpected error: %s", err)
	}
	if n != 1000 {
		t.Errorf("io.WriteString(w) = %d, expected %d", n, 1000)
	}
	if buf.Len() != 500 {
		t.Errorf("buf.Len() = %d, expected %d", buf.Len(), 500)
	}
	n, err = io.WriteString(w, input[1500:2000])
	if err != nil {
		t.Errorf("io.WriteString(w) returned an unexpected error: %s", err)
	}
	if n != 500 {
		t.Errorf("io.WriteString(w) = %d, expected %d", n, 500)
	}
	if buf.Len() != 500+1024 {
		t.Errorf("buf.Len() = %d, expected %d", buf.Len(), 500+1024)
	}
}

// byteReader hides all methods of its reader except Read and ReadByte.
type byteReader struct{ r *bytes.Reader }

func (r byteReader) Read(p []byte) (int, error) { return r.r.Read(p) }
func (r byteReader) ReadByte() (byte, error)    { return r.r.ReadByte() }

// readerOnly hides all methods of its reader except Read.
type readerOnly struct{ io.Reader }

func TestValueReader_Discard(t *testing.T) {
	t.Parallel()
	data := []byte{0x04, 0x03, 0xAA, 0xBB, 0xCC, 0x02, 0x01, 0x15}
	readers := map[string]func([]byte) io.Reader{
		"Seeker":     func(b []byte) io.Reader { return bytes.NewReader(b) },
		"ByteReader": func(b []byte) io.Reader { return byteReader{bytes.NewReader(b)} },
		"Buffered":   func(b []byte) io.Reader { return readerOnly{bytes.NewReader(b)} },
		"BufferedSeeker": func(b []byte) io.Reader {
			r := bytes.NewReader(b)
			return struct {
				io.Reader
				io.Seeker
			}{r, r}
		},
	}
	for name, newReader := range readers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(newReader(data))
			_, v, err := d.ReadHeader()
			if err != nil {
				t.Fatal(err)
			}
			if n, err := v.Discard(2); n != 2 || err != nil {
				t.Fatalf("v.Discard(2) = %d, %v, want 2, nil", n, err)
			}
			if n, err := v.Discard(5); n != 1 || err != io.EOF {
				t.Fatalf("v.Discard(5) = %d, %v, want 1, EOF", n, err)
			}
			h, v, err := d.ReadHeader()
			if err != nil {
				t.Fatalf("d.ReadHeader() after Discard returned an unexpected error: %q", err)
			}
			if b, err := v.ReadByte(); h.Tag != 2 || b != 0x15 || err != nil {
				t.Errorf("next value = %v, %#x, %v, want INTEGER 0x15", h, b, err)
			}
		})
		t.Run(name+"Truncated", func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(newReader(data[:3]))
			_, v, err := d.ReadHeader()
			if err != nil {
				t.Fatal(err)
			}
			if n, err := v.Discard(3); n != 1 || err != io.ErrUnexpectedEOF {
				t.Errorf("v.Discard(3) = %d, %v, want 1, %v", n, err, io.ErrUnexpectedEOF)
			}
		})
	}
}

func TestValueReader_DiscardAllocs(t *testing.T) { //nolint:paralleltest // testing.AllocsPerRun panics in a parallel test.
	data := []byte{0x04, 0x03, 0xAA, 0xBB, 0xCC}
	for name, r := range map[string]interface { //nolint:paralleltest // testing.AllocsPerRun panics in a parallel test.
		io.Reader
		io.ByteReader
	}{
		"Seeker":     bytes.NewReader(data),
		"ByteReader": byteReader{bytes.NewReader(data)},
	} {
		t.Run(name, func(t *testing.T) {
			d := NewDecoder(r)
			allocs := testing.AllocsPerRun(100, func() {
				switch r := r.(type) {
				case *bytes.Reader:
					r.Reset(data)
				case byteReader:
					r.r.Reset(data)
				}
				d.Reset(r)
				_, v, _ := d.ReadHeader()
				if _, err := v.Discard(v.Len()); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Errorf("Discard allocates %v times, want 0", allocs)
			}
		})
	}
}

// countingSeeker counts the calls of Seek.
type countingSeeker struct {
	*bytes.Reader
	seeks int
}

func (s *countingSeeker) Seek(offset int64, whence int) (int64, error) {
	s.seeks++
	return s.Reader.Seek(offset, whence)
}

func TestBufferedReader_DiscardSeeks(t *testing.T) {
	t.Parallel()
	const size = 10_000
	data := append([]byte{0x04, 0x82, size >> 8, size & 0xFF}, make([]byte, size)...)
	data = append(data, 0x02, 0x01, 0x15)
	s := &countingSeeker{Reader: bytes.NewReader(data)}
	d := NewDecoder(struct {
		io.Reader
		io.Seeker
	}{s, s})
	_, v, err := d.ReadHeader()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := v.Discard(v.Len()); n != size || err != nil {
		t.Fatalf("v.Discard(%d) = %d, %v, want %d, nil", size, n, err, size)
	}
	if s.seeks == 0 {
		t.Errorf("Discard did not seek")
	}
	h, v, err := d.ReadHeader()
	if err != nil {
		t.Fatalf("d.ReadHeader() after Discard returned an unexpected error: %q", err)
	}
	if b, err := v.ReadByte(); h.Tag != 2 || b != 0x15 || err != nil {
		t.Errorf("next value = %v, %#x, %v, want INTEGER 0x15", h, b, err)
	}
}

func TestBufferedReader_ReadByteAllocs(t *testing.T) { //nolint:paralleltest // testing.AllocsPerRun panics in a parallel test.
	data := []byte{0x02, 0x01, 0x05}
	br := bytes.NewReader(data)
	var r io.Reader = readerOnly{br}
	d := NewDecoder(r)
	allocs := testing.AllocsPerRun(100, func() {
		br.Reset(data)
		d.Reset(r)
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("ReadHeader on a buffered reader allocates %v times, want 0", allocs)
	}
}

// unsupportedReader returns errors.ErrUnsupported from Discard and Seek.
type unsupportedReader struct {
	*bytes.Reader
	calls int
}

func (r *unsupportedReader) Discard(int) (int, error) {
	r.calls++
	return 0, errors.ErrUnsupported
}

func (r *unsupportedReader) Seek(int64, int) (int64, error) {
	r.calls++
	return 0, errors.ErrUnsupported
}

func TestValueReader_DiscardUnsupported(t *testing.T) {
	t.Parallel()
	data := []byte{0x04, 0x03, 0xAA, 0xBB, 0xCC, 0x02, 0x01, 0x15}
	r := &unsupportedReader{Reader: bytes.NewReader(data)}
	d := NewDecoder(r)
	_, v, err := d.ReadHeader()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := v.Discard(3); n != 3 || err != nil {
		t.Fatalf("v.Discard(3) = %d, %v, want 3, nil", n, err)
	}
	if r.calls != 2 {
		t.Errorf("Discard called Discard and Seek %d times, want 2", r.calls)
	}
	h, v, err := d.ReadHeader()
	if err != nil {
		t.Fatalf("d.ReadHeader() after Discard returned an unexpected error: %q", err)
	}
	if b, err := v.ReadByte(); h.Tag != 2 || b != 0x15 || err != nil {
		t.Errorf("next value = %v, %#x, %v, want INTEGER 0x15", h, b, err)
	}
}

func TestBufferedReader_DiscardReads(t *testing.T) {
	t.Parallel()
	const size = 10_000
	header := []byte{0x04, 0x82, size >> 8, size & 0xFF}

	t.Run("Complete", func(t *testing.T) {
		t.Parallel()
		data := slices.Concat(header, make([]byte, size), []byte{0x02, 0x01, 0x15})
		d := NewDecoder(readerOnly{bytes.NewReader(data)})
		_, v, err := d.ReadHeader()
		if err != nil {
			t.Fatal(err)
		}
		if n, err := v.Discard(size); n != size || err != nil {
			t.Fatalf("v.Discard(%d) = %d, %v, want %d, nil", size, n, err, size)
		}
		h, v, err := d.ReadHeader()
		if err != nil {
			t.Fatalf("d.ReadHeader() after Discard returned an unexpected error: %q", err)
		}
		if b, err := v.ReadByte(); h.Tag != 2 || b != 0x15 || err != nil {
			t.Errorf("next value = %v, %#x, %v, want INTEGER 0x15", h, b, err)
		}
	})
	t.Run("Truncated", func(t *testing.T) {
		t.Parallel()
		data := slices.Concat(header, make([]byte, size-1))
		d := NewDecoder(readerOnly{bytes.NewReader(data)})
		_, v, err := d.ReadHeader()
		if err != nil {
			t.Fatal(err)
		}
		if n, err := v.Discard(size); n != size-1 || err != io.ErrUnexpectedEOF {
			t.Errorf("v.Discard(%d) = %d, %v, want %d, %v", size, n, err, size-1, io.ErrUnexpectedEOF)
		}
	})
}

// partialDiscarder discards at most one byte per Discard call and then returns
// errors.ErrUnsupported.
type partialDiscarder struct{ r *bytes.Reader }

func (p partialDiscarder) Read(b []byte) (int, error) { return p.r.Read(b) }

func (p partialDiscarder) Discard(n int) (int, error) {
	if n == 0 {
		return 0, errors.ErrUnsupported
	}
	if _, err := p.r.ReadByte(); err != nil {
		return 0, err
	}
	return 1, errors.ErrUnsupported
}

// partialByteDiscarder is a partialDiscarder that implements io.ByteReader.
type partialByteDiscarder struct{ partialDiscarder }

func (p partialByteDiscarder) ReadByte() (byte, error) { return p.r.ReadByte() }

func TestValueReader_DiscardPartialError(t *testing.T) {
	t.Parallel()
	const size = 10_000
	data := append([]byte{0x04, 0x82, size >> 8, size & 0xFF}, make([]byte, size)...)
	data = append(data, 0x02, 0x01, 0x15)
	for name, newReader := range map[string]func(*bytes.Reader) io.Reader{
		"ByteReader": func(r *bytes.Reader) io.Reader { return partialByteDiscarder{partialDiscarder{r}} },
		"Buffered":   func(r *bytes.Reader) io.Reader { return partialDiscarder{r} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(newReader(bytes.NewReader(data)))
			_, v, err := d.ReadHeader()
			if err != nil {
				t.Fatal(err)
			}
			// The Discard method has discarded a byte, so its error is returned.
			if n, err := v.Discard(size); n != 1 || !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("v.Discard(%d) = %d, %v, want 1, %v", size, n, err, errors.ErrUnsupported)
			}
		})
	}
}

func TestBufferedReader_DiscardSeeksTruncated(t *testing.T) {
	t.Parallel()
	const size = 10_000
	data := append([]byte{0x04, 0x82, size >> 8, size & 0xFF}, make([]byte, size-10)...)
	s := &countingSeeker{Reader: bytes.NewReader(data)}
	d := NewDecoder(struct {
		io.Reader
		io.Seeker
	}{s, s})
	_, v, err := d.ReadHeader()
	if err != nil {
		t.Fatal(err)
	}
	n, err := v.Discard(size)
	if s.seeks == 0 {
		t.Errorf("Discard did not seek")
	}
	// The count only includes the bytes of the input.
	if n != size-10 || err != io.ErrUnexpectedEOF {
		t.Errorf("v.Discard(%d) = %d, %v, want %d, %v", size, n, err, size-10, io.ErrUnexpectedEOF)
	}
}

// failingSeeker can report its offset, but fails to move it.
type failingSeeker struct{ *bytes.Reader }

var errSeek = errors.New("seek failed")

func (s failingSeeker) Seek(offset int64, whence int) (int64, error) {
	if offset == 0 && whence == io.SeekCurrent {
		return s.Reader.Seek(offset, whence)
	}
	return 0, errSeek
}

func TestValueReader_DiscardSeekError(t *testing.T) {
	t.Parallel()
	data := []byte{0x04, 0x03, 0xAA, 0xBB, 0xCC}
	d := NewDecoder(failingSeeker{bytes.NewReader(data)})
	_, v, err := d.ReadHeader()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := v.Discard(3); n != 0 || !errors.Is(err, errSeek) {
		t.Errorf("v.Discard(3) = %d, %v, want 0, %v", n, err, errSeek)
	}
}
