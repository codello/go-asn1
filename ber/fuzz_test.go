// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"maps"
	"math/big"
	"testing"
	"time"

	"codello.dev/asn1"
)

// fuzzStruct is a SEQUENCE with different kinds of components.
type fuzzStruct struct {
	A int    `asn1:"optional,omitzero"`
	B string `asn1:"tag:0,optional,omitzero"`
	C []byte `asn1:"tag:1,explicit,optional,omitzero"`
	_ asn1.Extensible
	D asn1.ObjectIdentifier `asn1:"optional,omitzero"`
	E time.Time
	I *fuzzGroup `asn1:"group"`
	_ asn1.Extensible
	F *bool          `asn1:"tag:2,explicit,nullable"`
	G asn1.BitString `asn1:"optional,omitzero"`
	H []int          `asn1:"optional,omitzero"`
}

// fuzzGroup is an extension addition group.
type fuzzGroup struct {
	X bool
	Y int `asn1:"optional,omitzero"`
}

// fuzzRoundTrip decodes data into a T. If this succeeds, the value is encoded,
// decoded, and encoded again. Both encodings must be equal.
func fuzzRoundTrip[T any](t *testing.T, data []byte) {
	t.Helper()
	var v T
	if err := Unmarshal(data, &v); err != nil {
		return
	}
	b1, err := Marshal(v)
	if err != nil {
		t.Fatalf("Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	var v2 T
	if err = Unmarshal(b1, &v2); err != nil {
		t.Fatalf("Unmarshal(% X) error = %v (decoded from % X)", b1, err, data)
	}
	b2, err := Marshal(v2)
	if err != nil {
		t.Fatalf("Marshal(%#v) error = %v (decoded from % X)", v2, err, b1)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("Marshal(Unmarshal(% X)) = % X (decoded from % X)", b1, b2, data)
	}
}

func FuzzUnmarshal(f *testing.F) {
	for _, seed := range [][]byte{
		{0x02, 0x01, 0x05},
		{0x05, 0x00},
		{0x09, 0x03, 0x80, 0xFB, 0x05},
		{0x09, 0x07, 0x03, '2', '.', '5', 'e', '+', '2'},
		{0x06, 0x03, 0x2A, 0x03, 0x04},
		{0x0C, 0x02, 'h', 'i'},
		{0x17, 0x0D, '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x18, 0x0F, '2', '0', '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x30, 0x06, 0x02, 0x01, 0x05, 0x80, 0x01, 0x41},
		{0x30, 0x80, 0x02, 0x01, 0x05, 0xA2, 0x02, 0x05, 0x00, 0x00, 0x00},
		{0x24, 0x80, 0x04, 0x01, 0xAA, 0x04, 0x01, 0xBB, 0x00, 0x00},
		{0x03, 0x02, 0x04, 0xF0},
		{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzRoundTrip[any](t, data)
		fuzzRoundTrip[[]any](t, data)
		fuzzRoundTrip[fuzzStruct](t, data)
		fuzzRoundTrip[float64](t, data)
		fuzzRoundTrip[float32](t, data)
		fuzzRoundTrip[*big.Float](t, data)
		fuzzRoundTrip[*big.Int](t, data)
		fuzzRoundTrip[string](t, data)
		fuzzRoundTrip[time.Time](t, data)
		fuzzRoundTrip[asn1.BitString](t, data)

		// The order of the elements of a SET OF is not defined, so the sets are
		// compared.
		var set asn1.Set[int]
		if err := Unmarshal(data, &set); err == nil {
			b, err := Marshal(set)
			if err != nil {
				t.Fatalf("Marshal(%v) error = %v (decoded from % X)", set, err, data)
			}
			var set2 asn1.Set[int]
			if err = Unmarshal(b, &set2); err != nil || !maps.Equal(set, set2) {
				t.Fatalf("Unmarshal(% X) = %v, %v, want %v", b, set2, err, set)
			}
		}
	})
}
