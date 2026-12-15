// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cer_test

import (
	"bytes"
	"math/big"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/cer"
)

type fuzzStruct struct {
	A *int    `asn1:"optional"`
	B *string `asn1:"tag:0,optional"`
	C []byte  `asn1:"tag:1,explicit,optional"`
	D *bool   `asn1:"optional"`
}

// fuzzCanonical verifies that any accepted CER encoding re-encodes identically.
func fuzzCanonical[T any](t *testing.T, data []byte) {
	t.Helper()
	var v T
	if err := cer.Unmarshal(data, &v); err != nil {
		// invalid fuzz data, ignore
		return
	}
	got, err := cer.Marshal(v)
	if err != nil {
		t.Fatalf("cer.Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("cer.Marshal(cer.Unmarshal(% X)) = % X", data, got)
	}
}

// fuzzRoundTrip verifies cer.Marshal(cer.Unmarshal(...)) stability for types
// whose Go representation does not preserve every accepted CER form.
func fuzzRoundTrip[T any](t *testing.T, data []byte) {
	t.Helper()
	var v T
	if err := cer.Unmarshal(data, &v); err != nil {
		// invalid fuzz data, ignore
		return
	}
	b1, err := cer.Marshal(v)
	if err != nil {
		t.Fatalf("cer.Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	var v2 T
	if err = cer.Unmarshal(b1, &v2); err != nil {
		t.Fatalf("cer.Unmarshal(% X) error = %v (decoded from % X)", b1, err, data)
	}
	b2, err := cer.Marshal(v2)
	if err != nil {
		t.Fatalf("cer.Marshal(%#v) error = %v (decoded from % X)", v2, err, b1)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("cer.Marshal(cer.Unmarshal(% X)) = % X (decoded from % X)", b1, b2, data)
	}
}

func FuzzUnmarshal(f *testing.F) {
	segmented, err := cer.Marshal(bytes.Repeat([]byte{'a'}, 1005))
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range [][]byte{
		{0x01, 0x01, 0xFF},
		{0x02, 0x01, 0x05},
		{0x03, 0x02, 0x04, 0xF0},
		{0x04, 0x02, 0xAA, 0xBB},
		segmented,
		{0x05, 0x00},
		{0x06, 0x03, 0x2A, 0x03, 0x04},
		{0x09, 0x03, 0x80, 0xFB, 0x05},
		{0x0C, 0x02, 'h', 'i'},
		{0x17, 0x0D, '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x18, 0x0F, '2', '0', '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x30, 0x80, 0x02, 0x01, 0x05, 0x80, 0x01, 0x41, 0x00, 0x00},
		{0x31, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzCanonical[bool](t, data)
		fuzzCanonical[*big.Int](t, data)
		fuzzCanonical[asn1.BitString](t, data)
		fuzzCanonical[[]byte](t, data)
		fuzzCanonical[asn1.ObjectIdentifier](t, data)
		fuzzCanonical[asn1.RelativeOID](t, data)
		fuzzCanonical[asn1.UTF8String](t, data)
		fuzzCanonical[asn1.NumericString](t, data)
		fuzzCanonical[asn1.PrintableString](t, data)
		fuzzCanonical[asn1.IA5String](t, data)
		fuzzCanonical[asn1.VisibleString](t, data)
		fuzzCanonical[asn1.BMPString](t, data)
		fuzzCanonical[asn1.UniversalString](t, data)
		fuzzCanonical[asn1.UTCTime](t, data)
		fuzzCanonical[asn1.Date](t, data)
		fuzzCanonical[asn1.TimeOfDay](t, data)
		fuzzCanonical[fuzzStruct](t, data)
		fuzzCanonical[ber.RawValue](t, data)

		fuzzRoundTrip[float64](t, data)
		fuzzRoundTrip[*big.Float](t, data)
		fuzzRoundTrip[asn1.Time](t, data)
		fuzzRoundTrip[asn1.GeneralizedTime](t, data)
		fuzzRoundTrip[asn1.DateTime](t, data)
		fuzzRoundTrip[asn1.Duration](t, data)
		fuzzRoundTrip[asn1.SetOf[int]](t, data)
		fuzzRoundTrip[any](t, data)
	})
}
