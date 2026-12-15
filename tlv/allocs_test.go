// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !race

package tlv_test

import (
	"bufio"
	"bytes"
	"io"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func assertZeroAllocs(t *testing.T, f func()) {
	t.Helper()
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}
	if n := testing.AllocsPerRun(100, f); n != 0 {
		t.Errorf("allocs = %v, want 0", n)
	}
}

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	t.Run("EncodePrimitive", func(t *testing.T) {
		var out bytes.Buffer
		out.Grow(8)
		e := tlv.NewEncoder(&out)
		assertZeroAllocs(t, func() {
			out.Reset()
			w, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
			if err != nil {
				t.Fatal(err)
			}
			if err := w.WriteByte(0x15); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("EncodeConstructed", func(t *testing.T) {
		var out bytes.Buffer
		out.Grow(32)
		e := tlv.NewEncoder(&out)
		assertZeroAllocs(t, func() {
			out.Reset()
			if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 6}); err != nil {
				t.Fatal(err)
			}
			w, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
			if err != nil {
				t.Fatal(err)
			}
			if err := w.WriteByte(0x05); err != nil {
				t.Fatal(err)
			}
			w, err = e.WriteHeader(tlv.Header{Tag: asn1.TagBoolean, Length: 1})
			if err != nil {
				t.Fatal(err)
			}
			if err := w.WriteByte(0xFF); err != nil {
				t.Fatal(err)
			}
			if _, err := e.WriteHeader(tlv.EndOfContents); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("Decode", func(t *testing.T) {
		data := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
		for _, rd := range []struct {
			name string
			wrap func(*bytes.Reader) io.Reader
		}{
			{"BytesReader", func(r *bytes.Reader) io.Reader { return r }},
			{"Buffered", func(r *bytes.Reader) io.Reader { return onlyReader{r} }},
		} {
			t.Run(rd.name, func(t *testing.T) {
				br := bytes.NewReader(data)
				r := rd.wrap(br)
				d := tlv.NewDecoder(r)
				var buf [4]byte
				assertZeroAllocs(t, func() {
					br.Reset(data)
					d.Reset(r)
					for {
						_, val, err := d.ReadHeader()
						if err == io.EOF {
							return
						}
						if err != nil {
							t.Fatal(err)
						}
						if val != nil {
							if _, err := io.ReadFull(val, buf[:val.Len()]); err != nil {
								t.Fatal(err)
							}
						}
					}
				})
			})
		}
	})

	t.Run("ReadRawValue", func(t *testing.T) {
		data := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
		br := bytes.NewReader(data)
		d := tlv.NewDecoder(br)
		buf := make([]byte, 0, len(data))
		assertZeroAllocs(t, func() {
			br.Reset(data)
			d.Reset(br)
			_, r, err := d.ReadRawValue()
			if err != nil {
				t.Fatal(err)
			}
			if buf, err = r.AppendTo(buf[:0]); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("Skip", func(t *testing.T) {
		data := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
		for _, rd := range []struct {
			name string
			wrap func(*bytes.Reader) io.Reader
		}{
			{"Seeker", func(r *bytes.Reader) io.Reader { return r }},
			{"Buffered", func(r *bytes.Reader) io.Reader { return onlyReader{r} }},
			{"BufferedSeeker", func(r *bytes.Reader) io.Reader { return readerSeeker{r, r} }},
			{"Bufio", func(r *bytes.Reader) io.Reader { return bufio.NewReader(r) }},
		} {
			t.Run(rd.name, func(t *testing.T) {
				br := bytes.NewReader(data)
				r := rd.wrap(br)
				d := tlv.NewDecoder(r)
				assertZeroAllocs(t, func() {
					br.Reset(data)
					if bf, ok := r.(*bufio.Reader); ok {
						bf.Reset(br)
					}
					d.Reset(r)
					if _, _, err := d.ReadHeader(); err != nil {
						t.Fatal(err)
					}
					if err := d.Skip(); err != nil {
						t.Fatal(err)
					}
				})
			})
		}
	})

	t.Run("Copy", func(t *testing.T) {
		data := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
		br := bytes.NewReader(data)
		d := tlv.NewDecoder(br)
		var out bytes.Buffer
		out.Grow(len(data))
		e := tlv.NewEncoder(&out)
		assertZeroAllocs(t, func() {
			br.Reset(data)
			d.Reset(br)
			out.Reset()
			e.Reset(&out)
			if err := tlv.Copy(e, d); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("EncodeSequence", func(t *testing.T) {
		const count = 2000
		e := tlv.NewEncoder(onlyWriter{io.Discard})
		assertZeroAllocs(t, func() {
			if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: count * 3}); err != nil {
				t.Fatal(err)
			}
			for range count {
				w, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
				if err != nil {
					t.Fatal(err)
				}
				if err := w.WriteByte(0x15); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := e.WriteHeader(tlv.EndOfContents); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("DecodeSequence", func(t *testing.T) {
		data := sequenceData(2000)
		br := bytes.NewReader(data)
		var r io.Reader = onlyReader{br}
		d := tlv.NewDecoder(r)
		assertZeroAllocs(t, func() {
			br.Reset(data)
			d.Reset(r)
			if _, _, err := d.ReadHeader(); err != nil {
				t.Fatal(err)
			}
			for {
				h, val, err := d.ReadHeader()
				if err != nil {
					t.Fatal(err)
				}
				if h.Tag == tlv.TagEndOfContents {
					break
				}
				if _, err := val.ReadByte(); err != nil {
					t.Fatal(err)
				}
			}
		})
	})
}
