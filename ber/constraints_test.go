package ber_test

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func mustMarshal(t *testing.T, v any, opts ...asn1.Option) []byte {
	t.Helper()
	b, err := ber.Marshal(v, opts...)
	if err != nil {
		t.Fatalf("Marshal(%T) error = %v", v, err)
	}
	return b
}

// Each path that encodes or decodes a value checks its constraints. The tests of
// internal/binding contain the rules for the constraints.
func TestConstraints(t *testing.T) {
	t.Parallel()
	size := asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 4}})
	value := asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}})

	tests := map[string]struct {
		opts       []asn1.Option
		constraint asn1.Option
		valid      any
		invalid    any
	}{
		"Integer":         {nil, value, 15, 21},
		"Explicit":        {[]asn1.Option{asn1.Explicit(asn1.ClassContextSpecific | 3)}, value, 15, 21},
		"OctetString":     {nil, size, []byte{1, 2, 3}, []byte{1}},
		"BinaryAppender":  {nil, size, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
		"CharacterString": {nil, size, "ÄÖ", "Ä"},
		"Enumerated": {nil, asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinEnumerated,
			NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 2}},
		}), asn1.Enumerated(2), asn1.Enumerated(1)},
		// DER removes the trailing zero bits, also below the minimum size.
		"NamedBits": {[]asn1.Option{ber.DER}, asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 7}},
			Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 5, Upper: 8}},
		}), asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}, asn1.BitString{Bytes: []byte{0x00, 0x80}, BitLength: 9}},
		"SequenceOfTooShort": {nil, size, []int{1, 2}, []int{1}},
		"SequenceOfTooLong":  {nil, size, []int{1, 2, 3, 4}, []int{1, 2, 3, 4, 5}},
		"SortedSetOf":        {[]asn1.Option{ber.DER}, size, asn1.SetOf[int]{1, 2}, asn1.SetOf[int]{1}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := slices.Concat(tt.opts, []asn1.Option{tt.constraint})
			data := mustMarshal(t, tt.valid, opts...)
			if err := ber.Unmarshal(data, reflectNew(tt.valid), opts...); err != nil {
				t.Errorf("Unmarshal(valid) error = %v", err)
			}
			if _, err := ber.Marshal(tt.invalid, opts...); !errors.As(err, new(*ber.EncodeError)) {
				t.Errorf("Marshal(invalid) error = %v, want EncodeError", err)
			}
			data = mustMarshal(t, tt.invalid, tt.opts...)
			if err := ber.Unmarshal(data, reflectNew(tt.invalid), opts...); !errors.As(err, new(*ber.StructuralError)) {
				t.Errorf("Unmarshal(invalid) error = %v, want StructuralError", err)
			}
		})
	}
}

func TestConstraints_IterSeq(t *testing.T) {
	t.Parallel()
	list := func(builtin asn1.Builtin) asn1.Option {
		return asn1.WithSchema(&asn1.Schema{
			Builtin:     builtin,
			Elem:        &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
			Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 3}},
		})
	}
	for name, opts := range map[string][]asn1.Option{
		"SequenceOf":  {list(asn1.BuiltinSequenceOf)},
		"SortedSetOf": {list(asn1.BuiltinSetOf), ber.DER},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := ber.Marshal(slices.Values([]int{1, 2}), opts...); err != nil {
				t.Errorf("Marshal(2 elements) error = %v", err)
			}
			for _, n := range []int{1, 4} {
				if _, err := ber.Marshal(slices.Values(make([]int, n)), opts...); !errors.As(err, new(*ber.EncodeError)) {
					t.Errorf("Marshal(%d elements) error = %v, want EncodeError", n, err)
				}
			}
		})
	}
}

func TestConstraints_StructTag(t *testing.T) {
	t.Parallel()
	type packet struct {
		Version int `asn1:"value:1..3"`
	}
	testCodec(t, map[string]testCase[packet]{
		"Valid": {val: packet{3}, data: []byte{0x30, 0x03, 0x02, 0x01, 0x03}},
	})
	testEncode(t, map[string]testCase[packet]{
		"Invalid": {val: packet{4}, wantErr: new(*ber.EncodeError)},
	})
	testDecode(t, map[string]testCase[packet]{
		"Invalid": {data: []byte{0x30, 0x03, 0x02, 0x01, 0x04}, wantErr: new(*ber.StructuralError)},
	})
}

func TestConstraints_UnmarshalDecodeAll(t *testing.T) {
	t.Parallel()
	opt := asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}})
	// The constraint applies to each data value.
	var got []int
	d := tlv.NewDecoder(bytes.NewReader([]byte{0x02, 0x01, 0x0C, 0x02, 0x01, 0x12}))
	if err := ber.UnmarshalDecodeAll(d, &got, opt); err != nil || !slices.Equal(got, []int{12, 18}) {
		t.Errorf("UnmarshalDecodeAll() = (%v, %v), want [12 18]", got, err)
	}
	d = tlv.NewDecoder(bytes.NewReader([]byte{0x02, 0x01, 0x0C, 0x02, 0x01, 0x63}))
	if err := ber.UnmarshalDecodeAll(d, &got, opt); !errors.As(err, new(*ber.StructuralError)) {
		t.Errorf("UnmarshalDecodeAll() error = %v, want StructuralError", err)
	}
}

func TestConstraints_RealBase(t *testing.T) {
	t.Parallel()
	base2 := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Base: 2})}
	base10 := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Base: 10}), ber.DER}
	nr3 := func(s string) []byte { return append([]byte{0x09, byte(len(s) + 1), 0x03}, s...) }

	testCodec(t, map[string]testCase[float64]{
		"PosZero":      {val: 0, data: []byte{0x09, 0x00}, opts: base10},
		"NegZero":      {val: math.Copysign(0, -1), data: []byte{0x09, 0x01, 0x43}, opts: base10},
		"PosInf":       {val: math.Inf(1), data: []byte{0x09, 0x01, 0x40}, opts: base10},
		"NaN":          {val: math.NaN(), data: []byte{0x09, 0x01, 0x42}, opts: base10},
		"One":          {val: 1, data: nr3("1.E+0"), opts: base10},
		"NegOne":       {val: -1, data: nr3("-1.E+0"), opts: base10},
		"OnePointFive": {val: 1.5, data: nr3("15.E-1"), opts: base10},
		"Hundred":      {val: 100, data: nr3("1.E2"), opts: base10},
		"Milli":        {val: 0.001, data: nr3("1.E-3"), opts: base10},
	})
	testCodec(t, map[string]testCase[float32]{
		"Float32": {val: 0.1, data: nr3("1.E-1"), opts: base10},
	})
	large := new(big.Int).Lsh(big.NewInt(1), 200)
	large.Add(large, big.NewInt(12345))
	testCodec(t, map[string]testCase[*big.Float]{
		"BigFloat":      {val: big.NewFloat(1.5), data: nr3("15.E-1"), opts: base10},
		"BigFloatLarge": {val: new(big.Float).SetInt(large), data: nr3(large.String() + ".E+0"), opts: base10},
	})

	// 1.5 is 3×2^-1 or 15×10^-1, so only its binary mantissa is in range.
	smallMantissa := []asn1.Option{asn1.WithConstraints(asn1.Constraints{
		Mantissa: asn1.Bounds{Lower: 1, Upper: 10},
		Exponent: asn1.Bounds{Lower: -2, Upper: 2},
	})}
	binary := []byte{0x09, 0x03, 0x80, 0xFF, 0x03}
	testDecode(t, map[string]testCase[float64]{
		"BinaryForBase10": {data: binary, opts: base10, wantErr: new(*ber.StructuralError)},
		"DecimalForBase2": {data: nr3("15.E-1"), opts: base2, wantErr: new(*ber.StructuralError)},
		"BinaryMantissa":  {data: binary, opts: smallMantissa, val: 1.5},
		"DecimalMantissa": {data: nr3("15.E-1"), opts: smallMantissa, wantErr: new(*ber.StructuralError)},
	})
}

// interval is a SEQUENCE { lower INTEGER, upper INTEGER DEFAULT 10 } whose lower
// bound must not be larger than its upper bound.
type interval struct{ Lower, Upper int }

func (interval) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "lower", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
			{Name: "upper", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 10},
		},
	}
}

func (i interval) ASN1Validate() error {
	if i.Lower > i.Upper {
		return errors.New("empty interval")
	}
	return nil
}

// digit is an INTEGER (0..9) that does not permit the value 7.
type digit struct{ n int }

func (*digit) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 9}},
	}
}

func (d *digit) ASN1Validate() error {
	if d.n == 7 {
		return errors.New("invalid digit")
	}
	return nil
}

func (d *digit) ASN1Value() (any, error)                   { return d.n, nil }
func (d *digit) SetASN1Value(decode func(any) error) error { return decode(&d.n) }

type validatedChoice struct {
	asn1.Choice
	A *int
	asn1.Extensible
}

func (c validatedChoice) ASN1Validate() error {
	if c.A == nil || *c.A < 0 {
		return errors.New("A must not be negative")
	}
	return nil
}

func TestValidator(t *testing.T) {
	t.Parallel()
	skip := []asn1.Option{asn1.SkipValidation(true)}
	testCodec(t, map[string]testCase[[]interval]{
		"Valid": {val: []interval{{1, 2}}, data: []byte{0x30, 0x08, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}},
		// The value has its DEFAULT components when it is validated.
		"Default": {val: []interval{{1, 10}}, data: []byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01}},
		"Skip":    {val: []interval{{2, 1}}, data: []byte{0x30, 0x08, 0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01}, opts: skip},
	})
	testEncode(t, map[string]testCase[[]interval]{
		"Invalid": {val: []interval{{2, 1}}, wantErr: new(*ber.EncodeError)},
	})
	testDecode(t, map[string]testCase[[]interval]{
		"Invalid":        {data: []byte{0x30, 0x08, 0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
		"InvalidDefault": {data: []byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x0B}, wantErr: new(*ber.StructuralError)},
	})

	testCodec(t, map[string]testCase[digit]{
		"Valuer":     {val: digit{5}, data: []byte{0x02, 0x01, 0x05}},
		"ValuerSkip": {val: digit{7}, data: []byte{0x02, 0x01, 0x07}, opts: skip},
	})
	testEncode(t, map[string]testCase[digit]{
		"ValuerInvalid": {val: digit{7}, wantErr: new(*ber.EncodeError)},
		// SkipValidation has no effect on the constraints.
		"ValuerConstraint": {val: digit{10}, opts: skip, wantErr: new(*ber.EncodeError)},
	})
	testDecode(t, map[string]testCase[digit]{
		"ValuerInvalid":    {data: []byte{0x02, 0x01, 0x07}, wantErr: new(*ber.StructuralError)},
		"ValuerConstraint": {data: []byte{0x02, 0x01, 0x0A}, opts: skip, wantErr: new(*ber.StructuralError)},
	})

	// An unknown alternative has no value to validate.
	testDecode(t, map[string]testCase[validatedChoice]{
		"UnknownAlternative": {val: validatedChoice{}, data: []byte{0x01, 0x01, 0xFF}},
		"KnownAlternative":   {data: []byte{0x02, 0x01, 0xFF}, wantErr: new(*ber.StructuralError)},
	})
}
