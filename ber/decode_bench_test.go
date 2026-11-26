// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func BenchmarkUnmarshal(b *testing.B) {
	data, err := Marshal(newBenchStruct())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		var v benchStruct
		if err := Unmarshal(data, &v); err != nil {
			b.Fatal(err)
		}
	}
}

func (r *benchRecord) UnmarshalBER(d *tlv.Decoder) error {
	if _, _, err := d.ReadHeader(); err != nil {
		return err
	}
	if err := UnmarshalDecode(d, &r.ID); err != nil {
		return err
	}
	if err := UnmarshalDecode(d, &r.Name); err != nil {
		return err
	}
	if err := UnmarshalDecode(d, &r.OK, Implicit(asn1.ClassContextSpecific|0)); err != nil {
		return err
	}
	_, _, err := d.ReadHeader() // end-of-contents
	return err
}

func BenchmarkUnmarshal_Sequence(b *testing.B) {
	v := make([]*benchRecord, 10)
	for i := range v {
		v[i] = &benchRecord{ID: i, Name: "Record", OK: i%2 == 0}
	}
	data, err := Marshal(v)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		var v []*benchRecord
		if err := Unmarshal(data, &v); err != nil {
			b.Fatal(err)
		}
	}
}
