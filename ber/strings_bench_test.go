// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"io"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func BenchmarkStringReader_Segments(b *testing.B) {
	tc := stringReaderTests["Constructed"]
	br := bytes.NewReader(tc.data)
	d := tlv.NewDecoder(br)
	buf := make([]byte, len(tc.want))
	b.ReportAllocs()
	b.SetBytes(int64(len(tc.want)))
	for b.Loop() {
		br.Reset(tc.data)
		d.Reset(br)
		r, err := ber.NewStringReader(d)
		if err != nil {
			b.Fatal(err)
		}
		for seg, err := range r.Segments() {
			if err != nil {
				b.Fatal(err)
			}
			if _, err = io.ReadFull(seg, buf[:seg.Len()]); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkStringReader_Read(b *testing.B) {
	tc := stringReaderTests["Constructed"]
	br := bytes.NewReader(tc.data)
	d := tlv.NewDecoder(br)
	var buf [4]byte
	b.ReportAllocs()
	b.SetBytes(int64(len(tc.want)))
	for b.Loop() {
		br.Reset(tc.data)
		d.Reset(br)
		r, err := ber.NewStringReader(d)
		if err != nil {
			b.Fatal(err)
		}
		for {
			if _, err = r.Read(buf[:]); err == io.EOF {
				break
			} else if err != nil {
				b.Fatal(err)
			}
		}
	}
}
