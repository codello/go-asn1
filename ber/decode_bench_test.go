// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"io"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func BenchmarkUnmarshal(b *testing.B) {
	structData, err := ber.Marshal(newBenchStruct(), ber.DER)
	if err != nil {
		b.Fatal(err)
	}
	scalarData, err := ber.Marshal(newBenchScalar())
	if err != nil {
		b.Fatal(err)
	}
	sliceData, err := ber.Marshal(newBenchSlice())
	if err != nil {
		b.Fatal(err)
	}

	b.Run("BER", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(structData)))
		for b.Loop() {
			var v benchStruct
			if err := ber.Unmarshal(structData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("DER", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(structData)))
		for b.Loop() {
			var v benchStruct
			if err := ber.Unmarshal(structData, &v, ber.DER); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Scalar", func(b *testing.B) {
		var v benchScalar
		b.ReportAllocs()
		b.SetBytes(int64(len(scalarData)))
		for b.Loop() {
			if err := ber.Unmarshal(scalarData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Slice", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(sliceData)))
		for b.Loop() {
			var v []int
			if err := ber.Unmarshal(sliceData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("SliceReuse", func(b *testing.B) {
		v := make([]int, 0, 100)
		b.ReportAllocs()
		b.SetBytes(int64(len(sliceData)))
		for b.Loop() {
			if err := ber.Unmarshal(sliceData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func (r *benchRecord) UnmarshalBER(d *tlv.Decoder) error {
	if _, _, err := d.ReadHeader(); err != nil {
		return err
	}
	if err := ber.UnmarshalDecode(d, &r.ID); err != nil {
		return err
	}
	if err := ber.UnmarshalDecode(d, &r.Name); err != nil {
		return err
	}
	if err := ber.UnmarshalDecode(d, &r.OK, asn1.Implicit(asn1.ClassContextSpecific|0)); err != nil {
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
	data, err := ber.Marshal(v)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		var v []*benchRecord
		if err := ber.Unmarshal(data, &v); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnmarshalRead(b *testing.B) {
	data, err := ber.Marshal(newBenchStruct())
	if err != nil {
		b.Fatal(err)
	}
	// The reader has no ReadByte method, so the decoder needs its buffer.
	type readerOnly struct{ io.Reader }
	var r bytes.Reader
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		r.Reset(data)
		var v benchStruct
		if err := ber.UnmarshalRead(readerOnly{&r}, &v); err != nil {
			b.Fatal(err)
		}
	}
}
