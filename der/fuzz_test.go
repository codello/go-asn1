// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package der_test

import (
	"bytes"
	"math/big"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/der"
)

type fuzzStruct struct {
	A *int    `asn1:"optional"`
	B *string `asn1:"tag:0,optional"`
	C []byte  `asn1:"tag:1,explicit,optional"`
	D *bool   `asn1:"optional"`
}

// fuzzCanonical verifies that any accepted DER encoding re-encodes identically.
func fuzzCanonical[T any](t *testing.T, data []byte) {
	t.Helper()
	var v T
	if err := der.Unmarshal(data, &v); err != nil {
		// invalid fuzz data, ignore
		return
	}
	got, err := der.Marshal(v)
	if err != nil {
		t.Fatalf("der.Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("der.Marshal(der.Unmarshal(% X)) = % X", data, got)
	}
}

// fuzzRoundTrip verifies der.Marshal(der.Unmarshal(...)) stability for types
// whose Go representation does not preserve every accepted DER form.
func fuzzRoundTrip[T any](t *testing.T, data []byte) {
	t.Helper()
	var v T
	if err := der.Unmarshal(data, &v); err != nil {
		// invalid fuzz data, ignore
		return
	}
	b1, err := der.Marshal(v)
	if err != nil {
		t.Fatalf("der.Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	var v2 T
	if err = der.Unmarshal(b1, &v2); err != nil {
		t.Fatalf("der.Unmarshal(% X) error = %v (decoded from % X)", b1, err, data)
	}
	b2, err := der.Marshal(v2)
	if err != nil {
		t.Fatalf("der.Marshal(%#v) error = %v (decoded from % X)", v2, err, b1)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("der.Marshal(der.Unmarshal(% X)) = % X (decoded from % X)", b1, b2, data)
	}
}

func FuzzUnmarshal(f *testing.F) {
	for _, seed := range [][]byte{
		{0x01, 0x01, 0xFF},
		{0x02, 0x01, 0x05},
		{0x03, 0x02, 0x04, 0xF0},
		{0x04, 0x02, 0xAA, 0xBB},
		{0x05, 0x00},
		{0x06, 0x03, 0x2A, 0x03, 0x04},
		{0x09, 0x03, 0x80, 0xFB, 0x05},
		{0x09, 0x07, 0x03, '2', '.', '5', 'E', '+', '2'},
		{0x0C, 0x02, 'h', 'i'},
		{0x0D, 0x02, 0x03, 0x02},
		{0x0E, 0x14, '2', '0', '1', '4', '-', '0', '3', '-', '1', '2', 'T', '1', '3', ':', '3', '1', ':', '4', '2', 'Z'},
		{0x12, 0x03, '1', '2', '3'},
		{0x13, 0x02, 'h', 'i'},
		{0x16, 0x03, 'a', '@', 'b'},
		{0x17, 0x0D, '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x18, 0x0F, '2', '0', '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x1A, 0x02, 'h', 'i'},
		{0x1C, 0x04, 0x00, 0x01, 0x02, 0xC8},
		{0x1E, 0x02, 0x03, 0x91},
		{0x1F, 0x1F, 0x08, '2', '0', '1', '4', '0', '5', '2', '3'},
		{0x1F, 0x20, 0x06, '1', '5', '1', '2', '0', '3'},
		{0x1F, 0x21, 0x0E, '2', '0', '1', '9', '0', '8', '2', '9', '1', '5', '1', '2', '0', '3'},
		{0x1F, 0x22, 0x04, 'T', '1', '5', 'S'},
		{0x30, 0x06, 0x02, 0x01, 0x05, 0x80, 0x01, 0x41},
		{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02},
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
