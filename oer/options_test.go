package oer_test

import (
	"bytes"
	"errors"
	"math/big"
	"reflect"
	"slices"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

// Encodings that only BASIC-OER permits. Each case needs one of the options of
// Canonical.
func TestCanonical(t *testing.T) {
	t.Parallel()
	octets := bytes.Repeat([]byte{0x01}, 128)
	requireTrueByte := func(v bool) asn1.Option {
		if v {
			return oer.WithTrueByte(0xFF)
		}
		return oer.WithTrueByte(0)
	}
	tests := map[string]struct {
		typ       reflect.Type
		opts      []asn1.Option
		option    func(bool) asn1.Option // the option that rejects basic
		basic     []byte
		canonical []byte
	}{
		"True": {reflect.TypeFor[bool](), nil, requireTrueByte, []byte{0x01}, []byte{0xFF}},

		"LengthLongForm":    {reflect.TypeFor[[]byte](), nil, oer.RequireMinimalLength, []byte{0x81, 0x01, 0xAA}, []byte{0x01, 0xAA}},
		"LengthLeadingZero": {reflect.TypeFor[[]byte](), nil, oer.RequireMinimalLength, append([]byte{0x82, 0x00, 0x80}, octets...), append([]byte{0x81, 0x80}, octets...)},
		"Length127Octets":   {reflect.TypeFor[[]byte](), nil, oer.RequireMinimalLength, slices.Concat([]byte{0xFF}, make([]byte, 126), []byte{0x01, 0xAA}), []byte{0x01, 0xAA}},

		"IntegerPositive": {reflect.TypeFor[int64](), nil, oer.RequireMinimalIntegers, []byte{0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7F}, []byte{0x01, 0x7F}},
		"IntegerNegative": {reflect.TypeFor[int64](), nil, oer.RequireMinimalIntegers, []byte{0x02, 0xFF, 0x80}, []byte{0x01, 0x80}},
		"IntegerBig":      {reflect.TypeFor[big.Int](), nil, oer.RequireMinimalIntegers, []byte{0x0A, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0}, []byte{0x09, 0, 0x80, 0, 0, 0, 0, 0, 0, 0}},
		"IntegerUnsigned": {reflect.TypeFor[uint64](), withValue(0, nil), oer.RequireMinimalIntegers, []byte{0x02, 0x00, 0x80}, []byte{0x01, 0x80}},

		"EnumeratedLongForm": {reflect.TypeFor[asn1.Enumerated](), nil, oer.RequireMinimalIntegers, []byte{0x81, 0x05}, []byte{0x05}},
		"EnumeratedPadded":   {reflect.TypeFor[asn1.Enumerated](), nil, oer.RequireMinimalIntegers, []byte{0x82, 0xFF, 0xFF}, []byte{0x81, 0xFF}},
		"Quantity":           {reflect.TypeFor[[]bool](), nil, oer.RequireMinimalIntegers, []byte{0x02, 0x00, 0x01, 0xFF}, []byte{0x01, 0x01, 0xFF}},
		"Year":               {reflect.TypeFor[asn1.Date](), nil, oer.RequireMinimalIntegers, []byte{0x03, 0x00, 0x07, 0xE9, 1, 15}, []byte{0x02, 0x07, 0xE9, 1, 15}},

		"NamedBits": {reflect.TypeFor[uint8](), namedBits(sizeRange(4, 8)), oer.RequireCanonicalBitStrings, []byte{0x02, 0x03, 0x80}, []byte{0x02, 0x04, 0x80}},

		"UTCTime":         {reflect.TypeFor[asn1.UTCTime](), nil, oer.RequireCanonicalTimes, prefixed("190829171203+0200"), prefixed("190829151203Z")},
		"GeneralizedTime": {reflect.TypeFor[asn1.GeneralizedTime](), nil, oer.RequireCanonicalTimes, prefixed("20190829171203+0200"), prefixed("20190829151203Z")},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := reflect.New(tc.typ).Interface()
			if err := oer.Unmarshal(tc.basic, v, tc.opts...); err != nil {
				t.Fatalf("Unmarshal(% X) error = %v", tc.basic, err)
			}
			relaxed := append(slices.Clip(tc.opts), oer.Canonical, tc.option(false))
			if err := oer.Unmarshal(tc.basic, reflect.New(tc.typ).Interface(), relaxed...); err != nil {
				t.Errorf("Unmarshal(% X, relaxed Canonical) error = %v", tc.basic, err)
			}
			for name, opt := range map[string]asn1.Option{"option": tc.option(true), "Canonical": oer.Canonical} {
				opts := append(slices.Clip(tc.opts), opt)
				if got, err := oer.Marshal(v, opts...); err != nil || !bytes.Equal(got, tc.canonical) {
					t.Errorf("Marshal(%s) = (% X, %v), want % X", name, got, err, tc.canonical)
				}
				if err := oer.Unmarshal(tc.canonical, reflect.New(tc.typ).Interface(), opts...); err != nil {
					t.Errorf("Unmarshal(% X, %s) error = %v", tc.canonical, name, err)
				}
				if err := oer.Unmarshal(tc.basic, reflect.New(tc.typ).Interface(), opts...); !errors.As(err, new(*oer.SyntaxError)) {
					t.Errorf("Unmarshal(% X, %s) error = %v, want *oer.SyntaxError", tc.basic, name, err)
				}
			}
		})
	}
}

func TestWithTrueByte(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[bool]{
		"Custom": {val: true, data: []byte{0x42}, opts: []asn1.Option{oer.WithTrueByte(0x42)}},
		"Reset":  {val: true, data: []byte{0xFF}, opts: []asn1.Option{oer.WithTrueByte(0x42), oer.WithTrueByte(0)}},
	})
	testDecode(t, map[string]testCase[bool]{
		"Other": {data: []byte{0xFF}, opts: []asn1.Option{oer.WithTrueByte(0x42)}, wantErr: new(*oer.SyntaxError)},
	})
}

func TestRequireCanonicalBitStrings(t *testing.T) {
	t.Parallel()
	opts := func(c asn1.Constraints) []asn1.Option {
		return append(namedBits(c), oer.RequireCanonicalBitStrings(true))
	}
	testCodec(t, map[string]testCase[uint8]{
		"AllZero":   {val: 0, data: []byte{0x01, 0x00}, opts: opts(asn1.Constraints{})},
		"MinSize":   {val: 0, data: []byte{0x02, 0x04, 0x00}, opts: opts(sizeRange(4, 8))},
		"FixedSize": {val: 0, data: []byte{0x00}, opts: opts(sizeRange(8, 8))},
	})
}

func TestRequireSortedSetOf(t *testing.T) {
	t.Parallel()
	// The order is that of the encodings (Rec. ITU-T X.696, section 31.8). Thus
	// the length determinant puts {0x02} before {0x01, 0x00}.
	set := asn1.SetOf[[]byte]{{0x02}, {0x01, 0x05}, {0x01}, {0x01, 0x00}}
	sorted := []byte{0x01, 0x04, 0x01, 0x01, 0x01, 0x02, 0x02, 0x01, 0x00, 0x02, 0x01, 0x05}
	testEncode(t, map[string]testCase[asn1.SetOf[[]byte]]{
		"Option":    {val: set, data: sorted, opts: []asn1.Option{oer.RequireSortedSetOf(true)}},
		"Canonical": {val: set, data: sorted, opts: []asn1.Option{oer.Canonical}},
	})
}

func TestRequireCanonicalTimes(t *testing.T) {
	t.Parallel()
	local := asn1.GeneralizedTime(time.Date(2019, 8, 29, 15, 12, 3, 0, asn1.LocalTime))
	testEncode(t, map[string]testCase[asn1.GeneralizedTime]{
		"LocalTime": {val: local, opts: []asn1.Option{oer.RequireCanonicalTimes(true)}, wantErr: new(*oer.EncodeError)},
	})
}
