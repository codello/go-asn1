// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"math"
	"math/big"
	"reflect"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func boundBigInt(t *testing.T, v any) *big.Int {
	t.Helper()
	if v == nil {
		return nil
	}
	if x, ok := v.(*big.Int); ok {
		return x
	}
	rv := reflect.ValueOf(v)
	switch {
	case rv.CanInt():
		return big.NewInt(rv.Int())
	case rv.CanUint():
		return new(big.Int).SetUint64(rv.Uint())
	default:
		t.Fatalf("unexpected bound type %T", v)
		return nil
	}
}

func equalBigInt(a, b *big.Int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Cmp(b) == 0
}

func equalBounds(t *testing.T, a, b asn1.Bounds) bool {
	t.Helper()
	return equalBigInt(boundBigInt(t, a.Lower), boundBigInt(t, b.Lower)) &&
		equalBigInt(boundBigInt(t, a.Upper), boundBigInt(t, b.Upper))
}

func alphabetSet(s string) []rune {
	rs := []rune(s)
	slices.Sort(rs)
	return slices.Compact(rs)
}

func equalConstraints(t *testing.T, a, b asn1.Constraints) bool {
	t.Helper()
	return equalBounds(t, a.Value, b.Value) &&
		equalBounds(t, a.EffectiveValue(), b.EffectiveValue()) &&
		equalBounds(t, a.Size, b.Size) &&
		equalBounds(t, a.EffectiveSize(), b.EffectiveSize()) &&
		a.Extensible == b.Extensible &&
		slices.Equal(alphabetSet(a.Alphabet), alphabetSet(b.Alphabet)) &&
		equalBounds(t, a.Mantissa, b.Mantissa) &&
		a.Base == b.Base &&
		equalBounds(t, a.Exponent, b.Exponent)
}

func mustMerge(t *testing.T, first asn1.Constraints, more ...asn1.Constraints) asn1.Constraints {
	t.Helper()
	cur := first
	for _, next := range more {
		var err error
		cur, err = cur.Merge(next)
		if err != nil {
			t.Fatalf("Merge() error = %v", err)
		}
	}
	return cur
}

func TestBounds_IsZero(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		b    asn1.Bounds
		want bool
	}{
		"Zero":      {b: asn1.Bounds{}, want: true},
		"LowerZero": {b: asn1.Bounds{Lower: 0}, want: false},
		"UpperZero": {b: asn1.Bounds{Upper: 0}, want: false},
		"Both":      {b: asn1.Bounds{Lower: -1, Upper: 1}, want: false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.b.IsZero(); got != tt.want {
				t.Errorf("Bounds(%#v).IsZero() = %t, want %t", tt.b, got, tt.want)
			}
		})
	}
}

func TestConstraints_Validate(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		c       asn1.Constraints
		builtin asn1.Builtin
		wantErr bool
	}{
		// Valid cases
		"EmptyInteger":  {builtin: asn1.BuiltinInteger},
		"EmptySequence": {builtin: asn1.BuiltinSequence},
		"IntegerValue": {
			c:       asn1.Constraints{Value: asn1.Bounds{Lower: -10, Upper: uint64(math.MaxUint64)}},
			builtin: asn1.BuiltinInteger,
		},
		"IntegerExtensible": {
			c:       asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			builtin: asn1.BuiltinInteger,
		},
		"IntegerNamedIntBounds": {
			c:       asn1.Constraints{Value: asn1.Bounds{Lower: color(1), Upper: color(5)}},
			builtin: asn1.BuiltinInteger,
		},
		"OctetStringSize": {
			c:       asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 16}},
			builtin: asn1.BuiltinOctetString,
		},
		"BitStringSize": {
			c:       asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 8}},
			builtin: asn1.BuiltinBitString,
		},
		"SequenceOfSizeExtensible": {
			c:       asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 4}, Extensible: true},
			builtin: asn1.BuiltinSequenceOf,
		},
		"SetOfSize": {
			c:       asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 4}},
			builtin: asn1.BuiltinSetOf,
		},
		"IA5Alphabet": {
			c:       asn1.Constraints{Alphabet: "abc123"},
			builtin: asn1.BuiltinIA5String,
		},
		"NumericAlphabet": {
			c:       asn1.Constraints{Alphabet: "0123456789 "},
			builtin: asn1.BuiltinNumericString,
		},
		"GraphicAlphabet": {
			c:       asn1.Constraints{Alphabet: "é"},
			builtin: asn1.BuiltinGraphicString,
		},
		"RealConstraints": {
			c: asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -10, Upper: 10},
				Base:     2,
				Exponent: asn1.Bounds{Lower: -5, Upper: 5},
			},
			builtin: asn1.BuiltinReal,
		},

		// Builtin validity
		"InvalidBuiltinZero": {builtin: asn1.Builtin(0), wantErr: true},
		"InvalidBuiltinHigh": {builtin: asn1.Builtin(255), wantErr: true},

		// Self-validation errors
		"InvalidBase": {
			c:       asn1.Constraints{Base: 8},
			builtin: asn1.BuiltinReal,
			wantErr: true,
		},
		"InvalidBoundFloat": {
			c:       asn1.Constraints{Value: asn1.Bounds{Lower: 1.5}},
			builtin: asn1.BuiltinInteger,
			wantErr: true,
		},
		"InvalidBoundUintptr": {
			c:       asn1.Constraints{Value: asn1.Bounds{Lower: uintptr(1)}},
			builtin: asn1.BuiltinInteger,
			wantErr: true,
		},
		"InvalidBoundNilBigInt": {
			c:       asn1.Constraints{Value: asn1.Bounds{Upper: (*big.Int)(nil)}},
			builtin: asn1.BuiltinInteger,
			wantErr: true,
		},
		"NegativeSize": {
			c:       asn1.Constraints{Size: asn1.Bounds{Lower: -1, Upper: 10}},
			builtin: asn1.BuiltinOctetString,
			wantErr: true,
		},
		"SizeExceedsMaxInt": {
			c:       asn1.Constraints{Size: asn1.Bounds{Upper: uint64(math.MaxUint64)}},
			builtin: asn1.BuiltinOctetString,
			wantErr: true,
		},
		"LowerExceedsUpperValue": {
			c:       asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 5}},
			builtin: asn1.BuiltinInteger,
			wantErr: true,
		},
		"LowerExceedsUpperExponent": {
			c:       asn1.Constraints{Exponent: asn1.Bounds{Lower: 5, Upper: -5}},
			builtin: asn1.BuiltinReal,
			wantErr: true,
		},

		// Builtin incompatibility
		"ValueOnOctetString": {
			c:       asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}},
			builtin: asn1.BuiltinOctetString,
			wantErr: true,
		},
		"SizeOnInteger": {
			c:       asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 10}},
			builtin: asn1.BuiltinInteger,
			wantErr: true,
		},
		"ExtensibleOnReal": {
			c:       asn1.Constraints{Extensible: true},
			builtin: asn1.BuiltinReal,
			wantErr: true,
		},
		"AlphabetOnOctetString": {
			c:       asn1.Constraints{Alphabet: "ab"},
			builtin: asn1.BuiltinOctetString,
			wantErr: true,
		},
		"AlphabetInvalidNumeric": {
			c:       asn1.Constraints{Alphabet: "0a"},
			builtin: asn1.BuiltinNumericString,
			wantErr: true,
		},
		"AlphabetInvalidIA5": {
			c:       asn1.Constraints{Alphabet: "é"},
			builtin: asn1.BuiltinIA5String,
			wantErr: true,
		},
		"AlphabetInvalidPrintable": {
			c:       asn1.Constraints{Alphabet: "a@b"},
			builtin: asn1.BuiltinPrintableString,
			wantErr: true,
		},
		"RealOnInteger": {
			c:       asn1.Constraints{Base: 2},
			builtin: asn1.BuiltinInteger,
			wantErr: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tt.c.Validate(tt.builtin)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate(%s) error = %v, wantErr %t", tt.builtin, err, tt.wantErr)
			}
		})
	}
}

func TestConstraints_Merge(t *testing.T) {
	t.Parallel()
	negHuge := new(big.Int).Sub(big.NewInt(math.MinInt64), big.NewInt(10))
	posHuge := new(big.Int).Add(new(big.Int).SetUint64(math.MaxUint64), big.NewInt(10))
	posHuge5 := new(big.Int).Add(new(big.Int).SetUint64(math.MaxUint64), big.NewInt(5))

	extWithLimit := mustMerge(t,
		asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}},
		asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
	)
	extSizeWithLimit := mustMerge(t,
		asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 100}},
		asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 10}, Extensible: true},
	)

	tests := map[string]struct {
		a, b       asn1.Constraints
		want       asn1.Constraints
		wantEffVal *asn1.Bounds
		wantEffSz  *asn1.Bounds
		wantErr    bool
	}{
		"EmptyLeftIdentity": {
			a:    asn1.Constraints{},
			b:    extWithLimit,
			want: extWithLimit,
		},
		"EmptyRightStripsExtensibility": {
			a:    extSizeWithLimit,
			b:    asn1.Constraints{},
			want: asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 10}},
		},
		"NonExtOntoNonExt": {
			a:    asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}},
			b:    asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 200}},
			want: asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 100}},
		},
		"ExtOntoNonExt": {
			a:          asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}},
			b:          asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			want:       extWithLimit,
			wantEffVal: &asn1.Bounds{Lower: 0, Upper: 255},
		},
		"ExtWiderThanParent": {
			a: asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}},
			b: asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			want: mustMerge(t,
				asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}},
				asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}, Extensible: true},
			),
			wantEffVal: &asn1.Bounds{Lower: 0, Upper: 5},
		},
		"ExtOntoExt": {
			a: extWithLimit,
			b: asn1.Constraints{Value: asn1.Bounds{Lower: 5, Upper: 20}, Extensible: true},
			want: mustMerge(t,
				asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}},
				asn1.Constraints{Value: asn1.Bounds{Lower: 5, Upper: 10}, Extensible: true},
			),
			wantEffVal: &asn1.Bounds{Lower: 0, Upper: 10},
		},
		"AlphabetStripsSizeExtensibility": {
			a: asn1.Constraints{
				Size:       asn1.Bounds{Lower: 1, Upper: 64},
				Extensible: true,
			},
			b: asn1.Constraints{Alphabet: "abc"},
			want: asn1.Constraints{
				Size:     asn1.Bounds{Lower: 1, Upper: 64},
				Alphabet: "abc",
			},
			wantEffSz: &asn1.Bounds{Lower: 1, Upper: 64},
		},
		"AlphabetIntersection": {
			a:    asn1.Constraints{Alphabet: "cabac"},
			b:    asn1.Constraints{Alphabet: "bcd"},
			want: asn1.Constraints{Alphabet: "bc"},
		},
		"AlphabetOntoSize": {
			a:    asn1.Constraints{Alphabet: "AB"},
			b:    asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 4}},
			want: asn1.Constraints{Alphabet: "AB", Size: asn1.Bounds{Lower: 1, Upper: 4}},
		},
		"ExtSizeOntoAlphabet": {
			a: asn1.Constraints{Alphabet: "AB"},
			b: asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 4}, Extensible: true},
			want: asn1.Constraints{
				Alphabet:   "AB",
				Size:       asn1.Bounds{Lower: 1, Upper: 4},
				Extensible: true,
			},
			wantEffSz: &asn1.Bounds{},
		},
		"MixedWidthIntegers": {
			a:    asn1.Constraints{Value: asn1.Bounds{Lower: int64(math.MinInt64), Upper: uint64(math.MaxUint64)}},
			b:    asn1.Constraints{Value: asn1.Bounds{Lower: int8(-5), Upper: uint8(10)}},
			want: asn1.Constraints{Value: asn1.Bounds{Lower: -5, Upper: 10}},
		},
		"NegativeAndUint64": {
			a:    asn1.Constraints{Value: asn1.Bounds{Lower: int64(-100), Upper: int64(100)}},
			b:    asn1.Constraints{Value: asn1.Bounds{Lower: uint64(50), Upper: uint64(math.MaxUint64)}},
			want: asn1.Constraints{Value: asn1.Bounds{Lower: 50, Upper: 100}},
		},
		"BigIntBounds": {
			a:    asn1.Constraints{Value: asn1.Bounds{Lower: negHuge, Upper: posHuge}},
			b:    asn1.Constraints{Value: asn1.Bounds{Lower: int64(math.MinInt64), Upper: posHuge5}},
			want: asn1.Constraints{Value: asn1.Bounds{Lower: int64(math.MinInt64), Upper: posHuge5}},
		},
		"RealConstraints": {
			a: asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -100, Upper: 100},
				Base:     0,
				Exponent: asn1.Bounds{Lower: -10, Upper: 10},
			},
			b: asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -50, Upper: 200},
				Base:     2,
				Exponent: asn1.Bounds{Lower: -5, Upper: 20},
			},
			want: asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -50, Upper: 100},
				Base:     2,
				Exponent: asn1.Bounds{Lower: -5, Upper: 10},
			},
		},
		"RealBaseLeftPreserved": {
			a:    asn1.Constraints{Base: 10},
			b:    asn1.Constraints{Base: 0},
			want: asn1.Constraints{Base: 10},
		},

		"ErrEmptyValue": {
			a:       asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}},
			b:       asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}},
			wantErr: true,
		},
		"ErrEmptyExtRoot": {
			a:       asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}},
			b:       asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}, Extensible: true},
			wantErr: true,
		},
		"ErrEmptyAlphabet": {
			a:       asn1.Constraints{Alphabet: "ab"},
			b:       asn1.Constraints{Alphabet: "cd"},
			wantErr: true,
		},
		"ErrIncompatibleBase": {
			a:       asn1.Constraints{Base: 2},
			b:       asn1.Constraints{Base: 10},
			wantErr: true,
		},
		"ErrInvalidLeft": {
			a:       asn1.Constraints{Base: 8},
			b:       asn1.Constraints{},
			wantErr: true,
		},
		"ErrInvalidRight": {
			a:       asn1.Constraints{},
			b:       asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 5}},
			wantErr: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.a.Merge(tt.b)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Merge() error = %v, wantErr %t", err, tt.wantErr)
			}
			if !tt.wantErr && !equalConstraints(t, got, tt.want) {
				t.Errorf("Merge() = %#v, want %#v", got, tt.want)
			}
			if !tt.wantErr && tt.wantEffVal != nil && !equalBounds(t, got.EffectiveValue(), *tt.wantEffVal) {
				t.Errorf("EffectiveValue() = %#v, want %#v", got.EffectiveValue(), *tt.wantEffVal)
			}
			if !tt.wantErr && tt.wantEffSz != nil && !equalBounds(t, got.EffectiveSize(), *tt.wantEffSz) {
				t.Errorf("EffectiveSize() = %#v, want %#v", got.EffectiveSize(), *tt.wantEffSz)
			}
		})
	}
}

func TestConstraints_MergeAssociativity(t *testing.T) {
	t.Parallel()
	extWithLimit := mustMerge(t,
		asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}},
		asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
	)
	tests := map[string][3]asn1.Constraints{
		"ValueExtExt": {
			{Value: asn1.Bounds{Lower: 0, Upper: 255}},
			{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			{Value: asn1.Bounds{Lower: 5, Upper: 20}, Extensible: true},
		},
		"ValueExtNonExt": {
			{Value: asn1.Bounds{Lower: 0, Upper: 255}},
			{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			{Value: asn1.Bounds{Lower: 3, Upper: 50}},
		},
		"SizeExtAndAlphabet": {
			{Size: asn1.Bounds{Lower: 1, Upper: 64}, Extensible: true},
			{Alphabet: "abcd"},
			{Alphabet: "bcde"},
		},
		"ExtThenEmpty": {
			{Value: asn1.Bounds{Lower: 0, Upper: 255}},
			{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			{},
		},
		"EmptyWrapExt": {
			{},
			extWithLimit,
			{},
		},
		"SizeHardExtNonExt": {
			{Size: asn1.Bounds{Lower: 1, Upper: 10}},
			{Size: asn1.Bounds{Lower: 1, Upper: 5}, Extensible: true},
			{Size: asn1.Bounds{Lower: 0, Upper: 20}},
		},
	}
	for name, tr := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ab, err := tr[0].Merge(tr[1])
			if err != nil {
				t.Fatalf("a.Merge(b) error = %v", err)
			}
			lhs, err := ab.Merge(tr[2])
			if err != nil {
				t.Fatalf("(a.Merge(b)).Merge(c) error = %v", err)
			}
			bc, err := tr[1].Merge(tr[2])
			if err != nil {
				t.Fatalf("b.Merge(c) error = %v", err)
			}
			rhs, err := tr[0].Merge(bc)
			if err != nil {
				t.Fatalf("a.Merge(b.Merge(c)) error = %v", err)
			}
			if !equalConstraints(t, lhs, rhs) {
				t.Errorf("not associative:\n  (a·b)·c = %#v\n  a·(b·c) = %#v", lhs, rhs)
			}
		})
	}
}

func TestConstraints_MergeClonesBigInt(t *testing.T) {
	t.Parallel()
	upper := new(big.Int).Add(new(big.Int).SetUint64(math.MaxUint64), big.NewInt(10))
	orig := new(big.Int).Set(upper)
	merged, err := (asn1.Constraints{}).Merge(asn1.Constraints{Value: asn1.Bounds{Upper: upper}})
	if err != nil {
		t.Fatalf("Merge() error = %v", err)
	}
	upper.SetInt64(0)
	if got := boundBigInt(t, merged.Value.Upper); !equalBigInt(got, orig) {
		t.Errorf("merged big.Int mutated to %v, want %v", got, orig)
	}
}

func TestSkipValidation(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		opts   []asn1.Option
		want   bool
		wantOK bool
	}{
		"Unset":    {opts: nil, want: false, wantOK: false},
		"True":     {opts: []asn1.Option{asn1.SkipValidation(true)}, want: true, wantOK: true},
		"False":    {opts: []asn1.Option{asn1.SkipValidation(false)}, want: false, wantOK: true},
		"Override": {opts: []asn1.Option{asn1.SkipValidation(true), asn1.SkipValidation(false)}, want: false, wantOK: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := tlv.NewDecoder(nil, tt.opts...).Options()
			if v, ok := asn1.GetOption(o, asn1.SkipValidation); v != tt.want || ok != tt.wantOK {
				t.Errorf("GetOption(SkipValidation) = (%t, %t), want (%t, %t)", v, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestWithConstraints(t *testing.T) {
	t.Parallel()
	c1 := asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}}
	c2 := asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true}
	c3 := asn1.Constraints{Value: asn1.Bounds{Lower: 2, Upper: 50}}
	want := asn1.Constraints{Value: asn1.Bounds{Lower: 2, Upper: 10}}
	intS := &asn1.Schema{Builtin: asn1.BuiltinInteger}

	t.Run("Apply", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			got  *asn1.Constraints
			want asn1.Constraints
		}{
			"SchemaVariadic": {
				got:  intS.With(asn1.WithConstraints(c1, c2, c3)).Constraints,
				want: want,
			},
			"SchemaSequential": {
				got:  intS.With(asn1.WithConstraints(c1), asn1.WithConstraints(c2), asn1.WithConstraints(c3)).Constraints,
				want: want,
			},
			"Component": {
				got:  (asn1.Component{Name: "x", Schema: intS}).With(asn1.WithConstraints(c1, c2), asn1.WithConstraints(c3)).Constraints,
				want: want,
			},
			"ComponentUnresolved": {
				got:  (asn1.Component{Name: "u", Schema: asn1.ComponentSchema[int]()}).With(asn1.WithConstraints(c1)).Constraints,
				want: c1,
			},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if tt.got == nil || !equalConstraints(t, *tt.got, tt.want) {
					t.Errorf("Constraints = %#v, want %#v", tt.got, tt.want)
				}
			})
		}
		if intS.Constraints != nil {
			t.Errorf("Schema.With mutated receiver: %#v", intS.Constraints)
		}
	})

	t.Run("Panic", func(t *testing.T) {
		t.Parallel()
		comp := asn1.Component{Name: "x", Schema: intS}
		tests := map[string]func(){
			"InvalidSelf": func() { asn1.WithConstraints(asn1.Constraints{Base: 3}) },
			"EmptyMerge": func() {
				asn1.WithConstraints(
					asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}},
					asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}},
				)
			},
			"SchemaWrongBuiltin": func() {
				(&asn1.Schema{Builtin: asn1.BuiltinOctetString}).With(asn1.WithConstraints(c1))
			},
			"SchemaEmptyMerge": func() {
				intS.With(asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}})).
					With(asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}}))
			},
			"CompWrongBuiltin": func() {
				(asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinOctetString}}).With(asn1.WithConstraints(c1))
			},
			"CompEmptyMerge": func() {
				comp.With(asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}})).
					With(asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}}))
			},
		}
		for name, fn := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				defer func() {
					if recover() == nil {
						t.Error("expected panic")
					}
				}()
				fn()
			})
		}
	})
}
