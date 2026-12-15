// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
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

func BenchmarkMarshal(b *testing.B) {
	v := newBenchStruct()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ber.Marshal(v); err != nil {
			b.Fatal(err)
		}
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
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ber.Marshal(v); err != nil {
			b.Fatal(err)
		}
	}
}
