package coer_test

import (
	"bytes"
	"math/big"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/coer"
	"codello.dev/asn1/oer"
)

type fuzzStruct struct {
	A *int    `asn1:"optional"`
	B *string `asn1:"tag:0,optional"`
	C []byte
	D *bool `asn1:"optional"`
	E fuzzChoice
}

type fuzzChoice struct {
	asn1.Choice
	A *int         `asn1:"tag:0"`
	B *[2]byte     `asn1:"tag:100"`
	C oer.RawValue `asn1:"tag:1"`
}

// fuzzCanonical verifies that any accepted COER encoding re-encodes
// identically.
func fuzzCanonical[T any](t *testing.T, data []byte, opts ...asn1.Option) {
	t.Helper()
	var v T
	if err := coer.Unmarshal(data, &v, opts...); err != nil {
		// invalid fuzz data, ignore
		return
	}
	got, err := coer.Marshal(v, opts...)
	if err != nil {
		t.Fatalf("coer.Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("coer.Marshal(coer.Unmarshal(% X)) = % X", data, got)
	}
}

// fuzzRoundTrip verifies coer.Marshal(coer.Unmarshal(...)) stability for types
// whose Go representation does not preserve every accepted COER form.
func fuzzRoundTrip[T any](t *testing.T, data []byte, opts ...asn1.Option) {
	t.Helper()
	var v T
	if err := coer.Unmarshal(data, &v, opts...); err != nil {
		// invalid fuzz data, ignore
		return
	}
	b1, err := coer.Marshal(v, opts...)
	if err != nil {
		t.Fatalf("coer.Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	var v2 T
	if err = coer.Unmarshal(b1, &v2, opts...); err != nil {
		t.Fatalf("coer.Unmarshal(% X) error = %v (decoded from % X)", b1, err, data)
	}
	b2, err := coer.Marshal(v2, opts...)
	if err != nil {
		t.Fatalf("coer.Marshal(%#v) error = %v (decoded from % X)", v2, err, b1)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("coer.Marshal(coer.Unmarshal(% X)) = % X (decoded from % X)", b1, b2, data)
	}
}

func FuzzUnmarshal(f *testing.F) {
	for _, seed := range [][]byte{
		{},
		{0xFF},
		{0x01, 0x05},
		{0x82, 0x03, 0xE8},
		{0x02, 0x04, 0xF0},
		{0x03, 0x2A, 0x03, 0x04},
		{0x03, 0x80, 0xFB, 0x05},
		{0x07, 0x03, '2', '.', '5', 'E', '+', '2'},
		{0x02, 'h', 'i'},
		{0x04, 0x00, 0x01, 0x02, 0xC8},
		{0x14, '2', '0', '1', '4', '-', '0', '3', '-', '1', '2', 'T', '1', '3', ':', '3', '1', ':', '4', '2', 'Z'},
		{0x0D, '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x0F, '2', '0', '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x02, 0x07, 0xDE, 0x05, 0x17},
		{0x02, 0x07, 0xE3, 0x08, 0x1D, 0x0F, 0x0C, 0x03},
		{0x02, 0x07, 0xE3, 0x08, 0x1D, 0x18, 0x00, 0x00},
		{0x0F, 0x0C, 0x03},
		{0x10, 0x01, 0x0F},
		{0x3F, 0x80, 0x00, 0x00},
		{0xE0, 0x01, 0x05, 0x01, 'A', 0x00, 0xFF, 0x80, 0x01, 0x05},
		{0x00, 0x00, 0xBF, 0x64, 0xAA, 0xBB},
		{0x01, 0x02, 0x01, 0x01, 0x01, 0x02},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzCanonical[bool](t, data)
		fuzzCanonical[*big.Int](t, data)
		fuzzCanonical[int](t, data, asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: -1000, Upper: 1000}}))
		fuzzCanonical[asn1.Enumerated](t, data)
		fuzzCanonical[asn1.BitString](t, data)
		fuzzCanonical[asn1.BitString](t, data, asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 10, Upper: 10}}))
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
		fuzzCanonical[[]int](t, data)
		fuzzCanonical[fuzzStruct](t, data)
		fuzzCanonical[oer.RawValue](t, data)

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
