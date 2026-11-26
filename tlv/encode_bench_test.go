// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"bytes"
	"strconv"
	"testing"

	"codello.dev/asn1"
)

func BenchmarkEncodePrimitive(b *testing.B) {
	var out bytes.Buffer
	out.Grow(3)
	e := NewEncoder(&out)
	var val *ValueWriter
	var err error
	b.SetBytes(3)
	for b.Loop() {
		out.Reset()
		val, err = e.WriteHeader(Header{asn1.TagInteger, false, 1})
		if err != nil {
			b.Fatalf("WriteHeader() returned an unexpected error: %v", err)
		}
		if err = val.WriteByte(0x15); err != nil {
			b.Fatalf("WriteByte() returned an unexpected error: %v", err)
		}
	}
}

func BenchmarkEncodeConstructed(b *testing.B) {
	for _, k := range []int{1, 3, 10, 20} {
		b.Run(strconv.Itoa(k), func(b *testing.B) {
			var out bytes.Buffer
			out.Grow(k * 2)
			e := NewEncoder(&out)
			b.SetBytes(int64(k * 2))

			var err error
			for b.Loop() {
				out.Reset()
				for i := k - 1; i >= 0; i-- {
					if _, err = e.WriteHeader(Header{asn1.TagSequence, true, 2 * i}); err != nil {
						b.Fatalf("WriteHeader() returned an unexpected error: %v", err)
					}
				}
				for range k {
					if _, err = e.WriteHeader(Header{}); err != nil {
						b.Fatalf("WriteHeader() returned an unexpected error: %v", err)
					}
				}
			}
		})
	}
}
