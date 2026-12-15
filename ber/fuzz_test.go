// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"math/big"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

type fuzzStruct struct {
	A *int    `asn1:"optional"`
	B *string `asn1:"tag:0,optional"`
	C []byte  `asn1:"tag:1,explicit,optional"`
	_ asn1.Extensible
	D asn1.ObjectIdentifier `asn1:"optional"`
	E *time.Time            `asn1:"optional"`
	I *fuzzGroup            `asn1:"group"`
	_ asn1.Extensible
	F *bool           `asn1:"tag:2,explicit,optional"`
	G *asn1.BitString `asn1:"optional"`
	H []int           `asn1:"optional"`
}

type fuzzGroup struct {
	X bool
	Y *int `asn1:"optional"`
}

// fuzzRoundTrip verifies Marshal(Unmarshal(Marshal(Unmarshal(data)))) stability.
func fuzzRoundTrip[T any](t *testing.T, data []byte) {
	t.Helper()
	var v T
	if err := ber.Unmarshal(data, &v); err != nil {
		// invalid fuzz data, ignore
		return
	}
	b1, err := ber.Marshal(v)
	if err != nil {
		t.Fatalf("Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	var v2 T
	if err = ber.Unmarshal(b1, &v2); err != nil {
		t.Fatalf("Unmarshal(% X) error = %v (decoded from % X)", b1, err, data)
	}
	b2, err := ber.Marshal(v2)
	if err != nil {
		t.Fatalf("Marshal(%#v) error = %v (decoded from % X)", v2, err, b1)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("Marshal(Unmarshal(% X)) = % X (decoded from % X)", b1, b2, data)
	}
}

func FuzzUnmarshal(f *testing.F) {
	for _, seed := range [][]byte{
		{0x01, 0x01, 0xFF},
		{0x02, 0x01, 0x05},
		{0x03, 0x02, 0x04, 0xF0},
		{0x04, 0x02, 0xAA, 0xBB},
		{0x05, 0x00},
		{0x23, 0x08, 0x03, 0x02, 0x00, 0xF1, 0x03, 0x02, 0x07, 0x8F},
		{0x30, 0x06, 0x02, 0x01, 0x05, 0x80, 0x01, 0x41},
		{0x30, 0x80, 0x02, 0x01, 0x05, 0xA2, 0x02, 0x05, 0x00, 0x00, 0x00},
		{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzRoundTrip[any](t, data)
		fuzzRoundTrip[[]any](t, data)
		fuzzRoundTrip[fuzzStruct](t, data)
		fuzzRoundTrip[bool](t, data)
		fuzzRoundTrip[*big.Int](t, data)
		fuzzRoundTrip[asn1.BitString](t, data)
		fuzzRoundTrip[asn1.SetOf[int]](t, data)

		var raw ber.RawValue
		err := ber.Unmarshal(data, &raw)
		valid := ber.RawValue(data).IsValid()
		if (err == nil) != valid {
			t.Fatalf("RawValue(% X).IsValid() = %v, Unmarshal error = %v", data, valid, err)
		}
		if err == nil {
			if !bytes.Equal(raw, data) {
				t.Fatalf("Unmarshal(RawValue) = % X, want % X", raw, data)
			}
			got, err := ber.Marshal(raw)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("Marshal(RawValue(% X)) = (% X, %v)", data, got, err)
			}
		}
	})
}

func FuzzUnmarshal_Real(f *testing.F) {
	for _, seed := range [][]byte{
		{0x09, 0x00},
		{0x09, 0x01, 0x40},
		{0x09, 0x01, 0x41},
		{0x09, 0x01, 0x42},
		{0x09, 0x01, 0x43},
		{0x09, 0x03, 0x80, 0xFB, 0x05},
		{0x09, 0x04, 0x83, 0x01, 0x01, 0x05},
		{0x09, 0x07, 0x01, ' ', ' ', ' ', '-', '5', '7'},
		{0x09, 0x06, 0x02, '+', '5', '7', '.', '5'},
		{0x09, 0x07, 0x03, '2', '.', '5', 'e', '+', '2'},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzRoundTrip[float64](t, data)
		fuzzRoundTrip[float32](t, data)
		fuzzRoundTrip[*big.Float](t, data)
	})
}

func FuzzUnmarshal_Time(f *testing.F) {
	for _, seed := range [][]byte{
		timeData("2014-03-12T13:31:42.2Z", 0x0E),
		timeData("1985-W15-5", 0x0E),
		timeData("1985-102", 0x0E),
		timeData("1985-04-12T24:00:00Z", 0x0E),
		timeData("261127120000Z", 0x17),
		timeData("9604152030-0530", 0x17),
		timeData("20261127120000Z", 0x18),
		timeData("19851106210627.3-0500", 0x18),
		timeData("20140523", 0x1F, 0x1F),
		timeData("151203", 0x1F, 0x20),
		timeData("20190829151203", 0x1F, 0x21),
		timeData("20190829240000", 0x1F, 0x21),
		timeData("T2H15.015S", 0x1F, 0x22),
		timeData("T1,5S", 0x1F, 0x22),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzRoundTrip[asn1.Time](t, data)
		fuzzRoundTrip[asn1.UTCTime](t, data)
		fuzzRoundTrip[asn1.GeneralizedTime](t, data)
		fuzzRoundTrip[asn1.Date](t, data)
		fuzzRoundTrip[asn1.TimeOfDay](t, data)
		fuzzRoundTrip[asn1.DateTime](t, data)
		fuzzRoundTrip[asn1.Duration](t, data)
	})
}

func FuzzUnmarshal_String(f *testing.F) {
	for _, seed := range [][]byte{
		{0x04, 0x02, 0xAA, 0xBB},
		{0x24, 0x80, 0x04, 0x01, 0xAA, 0x04, 0x01, 0xBB, 0x00, 0x00},
		{0x0C, 0x02, 0xC3, 0x84},
		{0x2C, 0x06, 0x04, 0x01, 0xC3, 0x04, 0x01, 0x84},
		{0x12, 0x05, '1', '2', '3', ' ', '4'},
		{0x13, 0x05, 'H', 'e', 'l', 'l', 'o'},
		{0x16, 0x05, 'a', '@', 'b', '.', 'c'},
		{0x1A, 0x04, 'F', 'T', 'A', 'M'},
		{0x1C, 0x04, 0x00, 0x01, 0x02, 0xC8},
		{0x3C, 0x08, 0x04, 0x02, 0x00, 0x01, 0x04, 0x02, 0x02, 0xC8},
		{0x1E, 0x02, 0x03, 0x91},
		{0x3E, 0x06, 0x04, 0x01, 0x03, 0x04, 0x01, 0x91},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzRoundTrip[[]byte](t, data)
		fuzzRoundTrip[asn1.UTF8String](t, data)
		fuzzRoundTrip[asn1.NumericString](t, data)
		fuzzRoundTrip[asn1.PrintableString](t, data)
		fuzzRoundTrip[asn1.IA5String](t, data)
		fuzzRoundTrip[asn1.VisibleString](t, data)
		fuzzRoundTrip[asn1.BMPString](t, data)
		fuzzRoundTrip[asn1.UniversalString](t, data)
	})
}

func FuzzUnmarshal_OID(f *testing.F) {
	for _, seed := range [][]byte{
		{0x06, 0x01, 0x2A},
		{0x06, 0x06, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D},
		{0x06, 0x02, 0x88, 0x37},
		{0x0D, 0x01, 0x05},
		{0x0D, 0x04, 0xC2, 0x7B, 0x03, 0x02},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzRoundTrip[asn1.ObjectIdentifier](t, data)
		fuzzRoundTrip[asn1.RelativeOID](t, data)
	})
}
