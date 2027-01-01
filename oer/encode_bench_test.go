package oer_test

import (
	"io"
	"math/big"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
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
	Ext     *int `asn1:"optional"`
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
		Ext:     new(5),
	}
}

// benchScalar contains only non-allocating scalar fields to isolate framework overhead.
type benchScalar struct {
	A int
	B bool
	C float64
	D int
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

// benchExtensible contains extension additions, which are encoded as open
// types.
type benchExtensible struct {
	A int
	_ asn1.Extensible
	B *int    `asn1:"optional"`
	C *string `asn1:"optional"`
}

func newBenchExtensible() *benchExtensible {
	return &benchExtensible{A: 12345, B: new(-42), C: new("Example")}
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
		{"OER", v, nil},
		{"COER", v, []asn1.Option{oer.Canonical}},
		{"Scalar", &scalar, nil},
		{"Extensible", newBenchExtensible(), nil},
		{"Slice", slice, nil},
		{"SortedSetOf", asn1.SetOf[int](slice), []asn1.Option{oer.Canonical}},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			data, err := oer.Marshal(tc.val, tc.opts...)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := oer.Marshal(tc.val, tc.opts...); err != nil {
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
		{"OER", v, nil},
		{"COER", v, []asn1.Option{oer.Canonical}},
		{"Scalar", &scalar, nil},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			data, err := oer.Marshal(tc.val, tc.opts...)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if err := oer.MarshalWrite(io.Discard, tc.val, tc.opts...); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
