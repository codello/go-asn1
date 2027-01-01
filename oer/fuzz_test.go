package oer_test

import (
	"bytes"
	"math/big"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

type fuzzStruct struct {
	A *int    `asn1:"optional"`
	B *string `asn1:"tag:0,optional"`
	C []byte  `asn1:"tag:1,optional"`
	_ asn1.Extensible
	D asn1.ObjectIdentifier `asn1:"optional"`
	I *fuzzGroup            `asn1:"group"`
	E *fuzzChoice           `asn1:"optional"`
	_ asn1.Extensible
	F *bool           `asn1:"tag:2,optional"`
	G *asn1.BitString `asn1:"optional"`
	H []int           `asn1:"optional"`
}

type fuzzGroup struct {
	X bool
	Y *int `asn1:"optional"`
}

type fuzzChoice struct {
	asn1.Choice
	A *int         `asn1:"tag:0"`
	B *[2]byte     `asn1:"tag:100"`
	C oer.RawValue `asn1:"tag:1"`
}

// fuzzRoundTrip verifies Marshal(Unmarshal(Marshal(Unmarshal(data)))) stability.
func fuzzRoundTrip[T any](t *testing.T, data []byte, opts ...asn1.Option) {
	t.Helper()
	var v T
	if err := oer.Unmarshal(data, &v, opts...); err != nil {
		// invalid fuzz data, ignore
		return
	}
	b1, err := oer.Marshal(v, opts...)
	if err != nil {
		t.Fatalf("Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	var v2 T
	if err = oer.Unmarshal(b1, &v2, opts...); err != nil {
		t.Fatalf("Unmarshal(% X) error = %v (decoded from % X)", b1, err, data)
	}
	b2, err := oer.Marshal(v2, opts...)
	if err != nil {
		t.Fatalf("Marshal(%#v) error = %v (decoded from % X)", v2, err, b1)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("Marshal(Unmarshal(% X)) = % X (decoded from % X)", b1, b2, data)
	}
}

func FuzzUnmarshal(f *testing.F) {
	for _, seed := range [][]byte{
		{},
		{0x01},
		{0x01, 0x05},
		{0x81, 0x02, 0x00, 0x05},
		{0x82, 0x03, 0xE8},
		{0x02, 0x04, 0xFF},
		{0x03, 0x2A, 0x03, 0x04},
		{0x03, 0x80, 0xFB, 0x05},
		{0x07, 0x03, '2', '.', '5', 'E', '+', '2'},
		{0x3F, 0x80, 0x00, 0x00},
		{0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		{0x02, 'h', 'i'},
		{0x04, 0x00, 0x01, 0x02, 0xC8},
		{0x14, '2', '0', '1', '4', '-', '0', '3', '-', '1', '2', 'T', '1', '3', ':', '3', '1', ':', '4', '2', 'Z'},
		{0x0F, '9', '6', '0', '4', '1', '5', '2', '0', '3', '0', '-', '0', '5', '3', '0'},
		{0x0F, '2', '0', '2', '6', '1', '1', '2', '7', '1', '2', '0', '0', '0', '0', 'Z'},
		{0x02, 0x07, 0xDE, 0x05, 0x17},
		{0x02, 0x07, 0xE3, 0x08, 0x1D, 0x0F, 0x0C, 0x03},
		{0x0F, 0x0C, 0x03},
		{0x10, 0x01, 0x0F},
		{0xC0, 0x01, 0x05, 0x01, 'A', 0x02, 0x05, 0xE0, 0x02, 0x01, 0x2A, 0x02, 0x00, 0xFF, 0x03, 0x80, 0x01, 0x05},
		{0xBF, 0x64, 0xAA, 0xBB},
		{0x01, 0x02, 0x01, 0x01, 0x01, 0x02},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzRoundTrip[fuzzStruct](t, data)
		fuzzRoundTrip[fuzzChoice](t, data)
		fuzzRoundTrip[[]any](t, data)
		fuzzRoundTrip[asn1.SetOf[int]](t, data)
		fuzzRoundTrip[bool](t, data)
		fuzzRoundTrip[*big.Int](t, data)
		fuzzRoundTrip[int](t, data, asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: -1000, Upper: 1000}}))
		fuzzRoundTrip[asn1.Enumerated](t, data)
		fuzzRoundTrip[asn1.BitString](t, data)
		fuzzRoundTrip[asn1.BitString](t, data, asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 10, Upper: 10}}))
		fuzzRoundTrip[[]byte](t, data)
		fuzzRoundTrip[asn1.ObjectIdentifier](t, data)
		fuzzRoundTrip[asn1.RelativeOID](t, data)
		fuzzRoundTrip[float64](t, data)
		fuzzRoundTrip[float32](t, data, asn1.WithConstraints(asn1.Constraints{
			Base:     2,
			Mantissa: asn1.Bounds{Lower: -99999, Upper: 99999},
			Exponent: asn1.Bounds{Lower: -20, Upper: 20},
		}))
		fuzzRoundTrip[*big.Float](t, data)
		fuzzRoundTrip[asn1.UTF8String](t, data)
		fuzzRoundTrip[asn1.PrintableString](t, data)
		fuzzRoundTrip[asn1.BMPString](t, data)
		fuzzRoundTrip[asn1.UniversalString](t, data)
		fuzzRoundTrip[asn1.Time](t, data)
		fuzzRoundTrip[asn1.UTCTime](t, data)
		fuzzRoundTrip[asn1.GeneralizedTime](t, data)
		fuzzRoundTrip[asn1.Date](t, data)
		fuzzRoundTrip[asn1.TimeOfDay](t, data)
		fuzzRoundTrip[asn1.DateTime](t, data)
		fuzzRoundTrip[asn1.Duration](t, data)
	})
}
