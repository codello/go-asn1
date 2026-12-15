// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func BenchmarkStringReader_Segments(b *testing.B) {
	data := stringReaderTests["Constructed"].data
	br := bytes.NewReader(data)
	d := tlv.NewDecoder(br)
	b.ReportAllocs()
	for b.Loop() {
		br.Reset(data)
		d.Reset(br)
		r, err := ber.NewStringReader(d)
		if err != nil {
			b.Fatal(err)
		}
		for seg, err := range r.Segments() {
			if err != nil {
				b.Fatal(err)
			}
			for seg.Len() > 0 {
				if _, err = seg.ReadByte(); err != nil {
					b.Fatal(err)
				}
			}
		}
	}
}
