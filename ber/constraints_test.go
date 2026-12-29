// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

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
	testMarshal(t, map[string]testCase[packet]{
		"Invalid": {val: packet{4}, wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[packet]{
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
	testUnmarshal(t, map[string]testCase[float64]{
		"BinaryForBase10": {data: binary, opts: base10, wantErr: new(*ber.StructuralError)},
		"DecimalForBase2": {data: nr3("15.E-1"), opts: base2, wantErr: new(*ber.StructuralError)},
		"BinaryMantissa":  {data: binary, opts: smallMantissa, val: 1.5},
		"DecimalMantissa": {data: nr3("15.E-1"), opts: smallMantissa, wantErr: new(*ber.StructuralError)},
	})
}

type loggedChild struct {
	V   int
	log *[]string
}

func (c loggedChild) ASN1Validate() error {
	if c.log != nil {
		*c.log = append(*c.log, "child")
	}
	if c.V < 0 {
		return errors.New("negative child")
	}
	return nil
}

// forbiddenChild fails if ASN1Validate is ever invoked (used to verify absent
// OPTIONAL and omitted DEFAULT components are not validated).
type forbiddenChild int

func (forbiddenChild) ASN1Validate() error {
	return errors.New("unexpected validation of absent/default component")
}

type loggedParent struct {
	A   loggedChild
	B   *forbiddenChild
	C   forbiddenChild
	log *[]string
}

func (loggedParent) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "a", Schema: asn1.ComponentSchema[loggedChild]()},
			{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}}, Optional: true},
			{Name: "c", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 1}}, Default: 7},
		},
	}
}

func (p loggedParent) ASN1Validate() error {
	if p.log != nil {
		*p.log = append(*p.log, "parent")
	}
	if p.C != 7 {
		return errors.New("default C not populated before parent validation")
	}
	return nil
}

type loggedValuer struct {
	Raw int
	log *[]string
}

func (*loggedValuer) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}},
	}
}

func (lv *loggedValuer) ASN1Validate() error {
	if lv.log != nil {
		*lv.log = append(*lv.log, "validate")
	}
	if lv.Raw == 99 {
		return errors.New("bad raw")
	}
	return nil
}

func (lv *loggedValuer) ASN1Value() (any, error) {
	if lv.log != nil {
		*lv.log = append(*lv.log, "value")
	}
	return lv.Raw, nil
}

func (lv *loggedValuer) SetASN1Value(decode func(any) error) error {
	if lv.log != nil {
		*lv.log = append(*lv.log, "set")
	}
	var n int
	if err := decode(&n); err != nil {
		return err
	}
	lv.Raw = n
	return nil
}

type validatedExtChoice struct {
	asn1.Choice
	A *int
	asn1.Extensible
}

func (c validatedExtChoice) ASN1Validate() error {
	if c.A == nil {
		return errors.New("no alternative selected")
	}
	if *c.A < 0 {
		return errors.New("negative A")
	}
	return nil
}

func TestValidator(t *testing.T) {
	t.Parallel()

	t.Run("ExtensibleChoiceUnknownSkipsValidate", func(t *testing.T) {
		t.Parallel()
		// Unknown BOOLEAN alternative on extensible CHOICE skips ASN1Validate.
		var unknown validatedExtChoice
		if err := ber.Unmarshal([]byte{0x01, 0x01, 0xFF}, &unknown); err != nil {
			t.Fatalf("Unmarshal(unknown extension) error = %v", err)
		}
		if unknown.A != nil {
			t.Fatalf("unknown.A = %v, want nil", unknown.A)
		}
		// Known alternative still runs ASN1Validate.
		var known validatedExtChoice
		if err := ber.Unmarshal([]byte{0x02, 0x01, 0xFF}, &known); !errors.As(err, new(*ber.StructuralError)) {
			t.Fatalf("Unmarshal(invalid known alternative) error = %v, want *ber.StructuralError", err)
		}
	})

	t.Run("BottomUpOptionalAndDefault", func(t *testing.T) {
		t.Parallel()
		var encLog []string
		in := loggedParent{
			A:   loggedChild{V: 1, log: &encLog},
			C:   7, // matches DEFAULT; omitted under DER
			log: &encLog,
		}
		data := mustMarshal(t, in, ber.DER)
		if want := []string{"child", "parent"}; !slices.Equal(encLog, want) {
			t.Fatalf("encode validate order = %v, want %v", encLog, want)
		}

		var decLog []string
		out := loggedParent{
			A:   loggedChild{log: &decLog},
			log: &decLog,
		}
		if err := ber.Unmarshal(data, &out, ber.DER); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if out.C != 7 {
			t.Fatalf("default C = %d, want 7", out.C)
		}
		if want := []string{"child", "parent"}; !slices.Equal(decLog, want) {
			t.Fatalf("decode validate order = %v, want %v", decLog, want)
		}
	})

	t.Run("SkipValidation", func(t *testing.T) {
		t.Parallel()
		var log []string
		bad := loggedParent{
			A:   loggedChild{V: -1, log: &log},
			C:   7,
			log: &log,
		}
		if _, err := ber.Marshal(bad); !errors.As(err, new(*ber.EncodeError)) {
			t.Fatalf("Marshal(invalid) error = %v, want *ber.EncodeError", err)
		}
		log = nil
		data := mustMarshal(t, bad, asn1.SkipValidation(true))
		if len(log) != 0 {
			t.Fatalf("SkipValidation encode called ASN1Validate: %v", log)
		}
		out := loggedParent{A: loggedChild{log: &log}, log: &log}
		if err := ber.Unmarshal(data, &out, asn1.SkipValidation(true)); err != nil {
			t.Fatalf("SkipValidation Unmarshal() error = %v", err)
		}
		if len(log) != 0 {
			t.Fatalf("SkipValidation decode called ASN1Validate: %v", log)
		}

		// Data constraints still run when SkipValidation(true) is set.
		opts := []asn1.Option{
			asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}}),
			asn1.SkipValidation(true),
		}
		if _, err := ber.Marshal(20, opts...); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal(constraint violation) error = %v, want EncodeError", err)
		}
		if err := ber.Unmarshal([]byte{0x02, 0x01, 0x14}, new(int), opts...); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(constraint violation) error = %v, want StructuralError", err)
		}
	})

	t.Run("ValuerAndValueSetterOrder", func(t *testing.T) {
		t.Parallel()
		var encLog []string
		lv := loggedValuer{Raw: 5, log: &encLog}
		data := mustMarshal(t, &lv)
		if want := []string{"validate", "value"}; !slices.Equal(encLog, want) {
			t.Fatalf("encode Valuer order = %v, want %v", encLog, want)
		}
		if _, err := ber.Marshal(&loggedValuer{Raw: 15}); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal(Valuer out of bounds) error = %v, want *ber.EncodeError", err)
		}

		var decLog []string
		dec := loggedValuer{log: &decLog}
		if err := ber.Unmarshal(data, &dec); err != nil {
			t.Fatalf("Unmarshal(Valuer) error = %v", err)
		}
		if want := []string{"set", "validate"}; !slices.Equal(decLog, want) {
			t.Fatalf("decode ValueSetter order = %v, want %v", decLog, want)
		}
		if err := ber.Unmarshal([]byte{0x02, 0x01, 0x0F}, &dec); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(ValueSetter out of bounds) error = %v, want *ber.StructuralError", err)
		}
	})
}
