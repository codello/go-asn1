// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"slices"
	"testing"

	"codello.dev/asn1"
)

func TestHeader_encode(t *testing.T) {
	tests := map[string]struct {
		Header
		want []byte
	}{
		"EndOfContents":      {Header{asn1.TagReserved, 0, false}, []byte{0x00, 0x00}},
		"UTF8String":         {Header{asn1.TagUTF8String, 5, false}, []byte{0x0C, 0x05}},
		"LongTag":            {Header{asn1.ClassContextSpecific | 173, 8, true}, []byte{0xBF, 0x81, 0x2D, 0x08}},
		"Sequence":           {Header{asn1.TagSequence, 60, true}, []byte{0x30, 60}},
		"LongSequence":       {Header{asn1.TagSequence, 746, true}, []byte{0x30, 0x80 | 0x02, 0x02, 0xEA}},
		"IndefiniteSequence": {Header{asn1.TagSequence, LengthIndefinite, true}, []byte{0x30, 0x80}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			hLen := tt.Header.numBytes()
			if got := hLen; got != len(tt.want) {
				t.Errorf("numBytes() = %v, want %v", got, len(tt.want))
			}
			var buf bytes.Buffer
			buf.Grow(hLen)
			n, err := tt.Header.writeTo(&buf)
			if err != nil {
				t.Errorf("encode() = error = %v, want nil", err)
			}
			if n != int64(len(tt.want)) {
				t.Errorf("encode() = %d, want %d", n, hLen)
			}
			if got := buf.Bytes(); !slices.Equal(tt.want, got) {
				t.Errorf("encode() = % X, want % X", got, tt.want)
			}
		})
	}
}
