// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"bytes"
	"strconv"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func BenchmarkEncodePrimitive(b *testing.B) {
	var out bytes.Buffer
	out.Grow(3)
	e := tlv.NewEncoder(&out)
	var val *tlv.ValueWriter
	var err error
	b.SetBytes(3)
	for b.Loop() {
		out.Reset()
		val, err = e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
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
			b.SetBytes(int64(k * 2))

			var err error
			for b.Loop() {
				out.Reset()
				for i := k - 1; i >= 0; i-- {
					if _, err = e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 2 * i}); err != nil {
						b.Fatalf("WriteHeader() error = %v", err)
					}
				}
				for range k {
					if _, err = e.WriteHeader(tlv.EndOfContents); err != nil {
						b.Fatalf("WriteHeader() error = %v", err)
					}
				}
			}
		})
	}
}
