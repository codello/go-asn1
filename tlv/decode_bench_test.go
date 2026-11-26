// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

type indefiniteReader struct {
	data   []byte
	offset int
}

func (r *indefiniteReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = r.data[(r.offset+i)%len(r.data)]
	}
	r.offset = (r.offset + len(b)) % len(r.data)
	return len(b), nil
}

func BenchmarkDecodePrimitive(b *testing.B) {
	b.SetBytes(3)

	r := indefiniteReader{data: []byte{0x02, 0x01, 0x15}}
	d := NewDecoder(bufio.NewReader(&r))
	var (
		err error
		val *ValueReader
	)
	for b.Loop() {
		_, val, err = d.ReadHeader()
		if err != nil {
			b.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
		}
		if _, err = val.Discard(val.Len()); err != nil {
			b.Fatalf("val.Discard() returned an unexpected error: %q", err)
		}
	}
}

func BenchmarkDecodeConstructed(b *testing.B) {
	for _, k := range []int{1, 3, 10, 20} {
		b.Run(strconv.Itoa(k), func(b *testing.B) {
			data := make([]byte, 0, 2*k+3)
			for i := k - 1; i >= 0; i-- {
				data = append(data, 0x30, byte(i)*2)
			}
			b.SetBytes(int64(len(data)))

			r := indefiniteReader{data: data}
			d := NewDecoder(bufio.NewReader(&r))
			var err error
			for b.Loop() {
				_, _, err = d.ReadHeader()
				if err != nil {
					b.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
				}
				if err = d.Skip(); err != nil {
					b.Fatalf("d.Skip() returned an unexpected error: %q", err)
				}
			}
		})
	}
}

func BenchmarkSkip(b *testing.B) {
	small := []byte{0x30, 30}
	for range 10 {
		small = append(small, 0x02, 0x01, 0x05)
	}
	large := append([]byte{0x30, 0x82, 0x27, 0x14, 0x04, 0x82, 0x27, 0x10}, make([]byte, 10000)...)
	readers := []struct {
		name string
		f    func(*bytes.Reader) io.Reader
	}{
		{"Seeker", func(r *bytes.Reader) io.Reader { return r }},
		{"ByteReader", func(r *bytes.Reader) io.Reader { return byteReader{r} }},
		{"Buffered", func(r *bytes.Reader) io.Reader { return readerOnly{r} }},
		{"BufferedSeeker", func(r *bytes.Reader) io.Reader {
			return struct {
				io.Reader
				io.Seeker
			}{r, r}
		}},
		{"Bufio", func(r *bytes.Reader) io.Reader { return bufio.NewReader(r) }},
	}
	for _, data := range []struct {
		name string
		b    []byte
	}{{"Small", small}, {"Large", large}} {
		for _, rd := range readers {
			b.Run(data.name+"/"+rd.name, func(b *testing.B) {
				br := bytes.NewReader(data.b)
				r := rd.f(br)
				d := NewDecoder(r)
				b.ReportAllocs()
				b.SetBytes(int64(len(data.b)))
				for b.Loop() {
					br.Reset(data.b)
					if bf, ok := r.(*bufio.Reader); ok {
						bf.Reset(br)
					}
					d.Reset(r)
					if _, _, err := d.ReadHeader(); err != nil {
						b.Fatal(err)
					}
					if err := d.Skip(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func discardData(n int) []byte {
	h := []byte{0x04, 0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	return append(h, make([]byte, n)...)
}

func BenchmarkValueReader_Discard(b *testing.B) {
	for _, n := range []int{3, 100, 10_000, 1_000_000} {
		data := discardData(n)
		b.Run("BytesReader/"+strconv.Itoa(n), func(b *testing.B) {
			r := bytes.NewReader(data)
			d := NewDecoder(r)
			b.ReportAllocs()
			for b.Loop() {
				r.Reset(data)
				d.Reset(r)
				_, v, _ := d.ReadHeader()
				if _, err := v.Discard(n); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("File/"+strconv.Itoa(n), func(b *testing.B) {
			name := filepath.Join(b.TempDir(), "data")
			if err := os.WriteFile(name, data, 0o600); err != nil {
				b.Fatal(err)
			}
			f, err := os.Open(name)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := f.Close(); err != nil {
					b.Error(err)
				}
			})
			d := NewDecoder(f)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					b.Fatal(err)
				}
				d.Reset(f)
				_, v, _ := d.ReadHeader()
				if _, err := v.Discard(n); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
