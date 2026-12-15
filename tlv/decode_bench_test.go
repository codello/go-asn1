// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func sequenceData(n int) []byte {
	var buf bytes.Buffer
	e := tlv.NewEncoder(&buf)
	if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: n * 3}); err != nil {
		panic(err)
	}
	for range n {
		w, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
		if err != nil {
			panic(err)
		}
		if err = w.WriteByte(0x15); err != nil {
			panic(err)
		}
	}
	if _, err := e.WriteHeader(tlv.EndOfContents); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func BenchmarkDecodePrimitive(b *testing.B) {
	data := bytes.Repeat([]byte{0x02, 0x01, 0x15}, 1024)
	readers := []struct {
		name string
		wrap func(*bytes.Reader) io.Reader
	}{
		{"BytesReader", func(r *bytes.Reader) io.Reader { return r }},
		{"Buffered", func(r *bytes.Reader) io.Reader { return onlyReader{r} }},
	}
	for _, rd := range readers {
		b.Run(rd.name, func(b *testing.B) {
			br := bytes.NewReader(data)
			r := rd.wrap(br)
			d := tlv.NewDecoder(r)
			b.ReportAllocs()
			b.SetBytes(3)
			for b.Loop() {
				_, val, err := d.ReadHeader()
				if err == io.EOF {
					br.Reset(data)
					d.Reset(r)
					_, val, err = d.ReadHeader()
				}
				if err != nil {
					b.Fatalf("ReadHeader() error = %v", err)
				}
				if _, err = val.Discard(val.Len()); err != nil {
					b.Fatalf("Discard() error = %v", err)
				}
			}
		})
	}
}

func BenchmarkDecodeConstructed(b *testing.B) {
	for _, k := range []int{1, 3, 10, 20} {
		b.Run(strconv.Itoa(k), func(b *testing.B) {
			single := make([]byte, 0, 2*k)
			for i := k - 1; i >= 0; i-- {
				single = append(single, 0x30, byte(i)*2)
			}
			data := bytes.Repeat(single, 128)
			br := bytes.NewReader(data)
			d := tlv.NewDecoder(br)
			walk := func() {
				for range k {
					_, _, err := d.ReadHeader()
					if err == io.EOF {
						br.Reset(data)
						d.Reset(br)
						_, _, err = d.ReadHeader()
					}
					if err != nil {
						b.Fatalf("ReadHeader() error = %v", err)
					}
				}
				for range k {
					if _, _, err := d.ReadHeader(); err != nil {
						b.Fatalf("ReadHeader(EOC) error = %v", err)
					}
				}
			}
			// Warm up the internal stack for nesting depths above the inline buffer.
			walk()
			b.ReportAllocs()
			b.SetBytes(int64(len(single)))
			for b.Loop() {
				walk()
			}
		})
	}
}

func BenchmarkDecodeSequence(b *testing.B) {
	data := sequenceData(2000)
	readers := []struct {
		name string
		wrap func(*bytes.Reader) io.Reader
	}{
		{"BytesReader", func(r *bytes.Reader) io.Reader { return r }},
		{"Buffered", func(r *bytes.Reader) io.Reader { return onlyReader{r} }},
	}
	for _, rd := range readers {
		b.Run(rd.name, func(b *testing.B) {
			br := bytes.NewReader(data)
			r := rd.wrap(br)
			d := tlv.NewDecoder(r)
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				br.Reset(data)
				d.Reset(r)
				if _, _, err := d.ReadHeader(); err != nil {
					b.Fatalf("ReadHeader() error = %v", err)
				}
				for {
					h, val, err := d.ReadHeader()
					if err != nil {
						b.Fatalf("ReadHeader() error = %v", err)
					}
					if h.Tag == tlv.TagEndOfContents {
						break
					}
					if _, err = val.ReadByte(); err != nil {
						b.Fatalf("ReadByte() error = %v", err)
					}
				}
			}
		})
	}
}

func BenchmarkReadRawValue(b *testing.B) {
	raw := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
	br := bytes.NewReader(raw)
	d := tlv.NewDecoder(br)
	buf := make([]byte, 0, len(raw))
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	for b.Loop() {
		br.Reset(raw)
		d.Reset(br)
		_, r, err := d.ReadRawValue()
		if err != nil {
			b.Fatalf("ReadRawValue() error = %v", err)
		}
		if buf, err = r.AppendTo(buf[:0]); err != nil {
			b.Fatalf("AppendTo() error = %v", err)
		}
	}
}

func BenchmarkCopy(b *testing.B) {
	data := []byte{0x30, 30}
	for range 10 {
		data = append(data, 0x02, 0x01, 0x05)
	}
	br := bytes.NewReader(data)
	d := tlv.NewDecoder(br)
	var out bytes.Buffer
	out.Grow(len(data))
	e := tlv.NewEncoder(&out)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		br.Reset(data)
		d.Reset(br)
		out.Reset()
		e.Reset(&out)
		if err := tlv.Copy(e, d); err != nil {
			b.Fatalf("Copy() error = %v", err)
		}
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
		{"Buffered", func(r *bytes.Reader) io.Reader { return onlyReader{r} }},
		{"BufferedSeeker", func(r *bytes.Reader) io.Reader { return readerSeeker{r, r} }},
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
				d := tlv.NewDecoder(r)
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
			d := tlv.NewDecoder(r)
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
			d := tlv.NewDecoder(f)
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
