// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"bytes"
	"io"
	"strconv"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func BenchmarkEncodePrimitive(b *testing.B) {
	var out bytes.Buffer
	out.Grow(3)
	e := tlv.NewEncoder(&out)
	b.ReportAllocs()
	b.SetBytes(3)
	for b.Loop() {
		out.Reset()
		val, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
		if err != nil {
			b.Fatalf("WriteHeader() error = %v", err)
		}
		if err = val.WriteByte(0x15); err != nil {
			b.Fatalf("WriteByte() error = %v", err)
		}
	}
}

func BenchmarkEncodeConstructed(b *testing.B) {
	for _, k := range []int{1, 3, 10, 20} {
		b.Run(strconv.Itoa(k), func(b *testing.B) {
			var out bytes.Buffer
			out.Grow(k * 2)
			e := tlv.NewEncoder(&out)
			writeNested := func() {
				out.Reset()
				for i := k - 1; i >= 0; i-- {
					if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 2 * i}); err != nil {
						b.Fatalf("WriteHeader() error = %v", err)
					}
				}
				for range k {
					if _, err := e.WriteHeader(tlv.EndOfContents); err != nil {
						b.Fatalf("WriteHeader() error = %v", err)
					}
				}
			}
			// Warm up the internal stack for nesting depths above the inline buffer.
			writeNested()
			b.ReportAllocs()
			b.SetBytes(int64(k * 2))
			for b.Loop() {
				writeNested()
			}
		})
	}
}

func BenchmarkEncodeSequence(b *testing.B) {
	const count = 2000
	e := tlv.NewEncoder(onlyWriter{io.Discard})
	b.ReportAllocs()
	b.SetBytes(int64(4 + count*3))
	for b.Loop() {
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: count * 3}); err != nil {
			b.Fatalf("WriteHeader() error = %v", err)
		}
		for range count {
			w, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
			if err != nil {
				b.Fatalf("WriteHeader() error = %v", err)
			}
			if err = w.WriteByte(0x15); err != nil {
				b.Fatalf("WriteByte() error = %v", err)
			}
		}
		if _, err := e.WriteHeader(tlv.EndOfContents); err != nil {
			b.Fatalf("WriteHeader(EOC) error = %v", err)
		}
	}
}

func BenchmarkWriteRawValue(b *testing.B) {
	raw := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
	var out bytes.Buffer
	out.Grow(len(raw))
	e := tlv.NewEncoder(&out)
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	for b.Loop() {
		out.Reset()
		if err := e.WriteRawValue(raw); err != nil {
			b.Fatalf("WriteRawValue() error = %v", err)
		}
	}
}
