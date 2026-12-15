// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"io"
	"math/big"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// benchStruct contains 11 data values of common types.
type benchStruct struct {
	Version int
	Serial  *big.Int
	Algo    asn1.ObjectIdentifier
	Issuer  string
	Subject asn1.PrintableString
	Valid   bool
	Ratio   float64
	Key     []byte
	Bits    asn1.BitString
	Time    asn1.GeneralizedTime
	Ext     int `asn1:"explicit,tag:3"`
}

func newBenchStruct() *benchStruct {
	return &benchStruct{
		Version: 2,
		Serial:  big.NewInt(123456789012345),
		Algo:    asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11},
		Issuer:  "Example Issuer",
		Subject: "Example Subject",
		Valid:   true,
		Ratio:   0.75,
		Key:     make([]byte, 64),
		Bits:    asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3},
		Time:    asn1.GeneralizedTime(time.Date(2025, 11, 25, 13, 45, 12, 0, time.UTC)),
		Ext:     5,
	}
}

// benchScalar contains only non-allocating scalar fields to isolate framework overhead.
type benchScalar struct {
	A int
	B bool
	C float64
	D int `asn1:"explicit,tag:0"`
}

func newBenchScalar() benchScalar {
	return benchScalar{A: 12345, B: true, C: 0.75, D: -42}
}

func newBenchSlice() []int {
	s := make([]int, 100)
	for i := range s {
		s[i] = i
	}
	return s
}

func BenchmarkMarshal(b *testing.B) {
	v := newBenchStruct()
	scalar := newBenchScalar()
	slice := newBenchSlice()

	cases := []struct {
		name string
		val  any
		opts []asn1.Option
	}{
		{"BER", v, nil},
		{"DER", v, []asn1.Option{ber.DER}},
		{"Scalar", &scalar, nil},
		{"Slice", slice, nil},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			data, err := ber.Marshal(tc.val, tc.opts...)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := ber.Marshal(tc.val, tc.opts...); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkMarshalWrite(b *testing.B) {
	v := newBenchStruct()
	scalar := newBenchScalar()

	cases := []struct {
		name string
		val  any
		opts []asn1.Option
	}{
		{"BER", v, nil},
		{"DER", v, []asn1.Option{ber.DER}},
		{"Scalar", &scalar, nil},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			data, err := ber.Marshal(tc.val, tc.opts...)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if err := ber.MarshalWrite(io.Discard, tc.val, tc.opts...); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// benchRecord is a custom type that encodes itself with a Sequence.
type benchRecord struct {
	ID   int
	Name string
	OK   bool
}

func (r *benchRecord) MarshalBER(opts asn1.Options) (tlv.Header, ber.DataValue, error) {
	var s ber.Sequence
	s.Append(r.ID)
	s.Append(r.Name)
	s.Append(r.OK, asn1.Implicit(asn1.ClassContextSpecific|0))
	return s.MarshalBER(opts)
}

func BenchmarkMarshal_Sequence(b *testing.B) {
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
		if _, err := ber.Marshal(v); err != nil {
			b.Fatal(err)
		}
	}
}
