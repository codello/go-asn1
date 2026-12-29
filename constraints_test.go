// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"fmt"
	"math"
	"math/big"
	"slices"
	"testing"

	"codello.dev/asn1"
)

// describe formats c so that equal constraints have equal descriptions. The
// integer types of the bounds and the order of the alphabet have no effect.
func describe(c asn1.Constraints) string {
	alphabet := []rune(c.Alphabet)
	slices.Sort(alphabet)
	return fmt.Sprintf("value:%v size:%v extensible:%t alphabet:%q mantissa:%v base:%d exponent:%v",
		c.Value, c.Size, c.Extensible, string(alphabet), c.Mantissa, c.Base, c.Exponent)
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

	extWithLimit, err := asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}}.Merge(
		asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
	)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		a, b    asn1.Constraints
		want    asn1.Constraints
		wantErr bool

		// The effective bounds of an extensible result.
		wantEffValue, wantEffSize asn1.Bounds
	}{
		"EmptyLeftIdentity": {
			a:            asn1.Constraints{},
			b:            extWithLimit,
			want:         asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			wantEffValue: asn1.Bounds{Lower: 0, Upper: 255},
		},
		"EmptyRightStripsExtensibility": {
			a:    extWithLimit,
			b:    asn1.Constraints{},
			want: asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}},
		},
		"NonExtOntoNonExt": {
			a:    asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}},
			b:    asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 200}},
			want: asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 100}},
		},
		"ExtOntoNonExt": {
			a:            asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}},
			b:            asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			want:         extWithLimit,
			wantEffValue: asn1.Bounds{Lower: 0, Upper: 255},
		},
		"ExtWiderThanParent": {
			a:            asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}},
			b:            asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			want:         asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}, Extensible: true},
			wantEffValue: asn1.Bounds{Lower: 0, Upper: 5},
		},
		"ExtOntoExt": {
			a:            extWithLimit,
			b:            asn1.Constraints{Value: asn1.Bounds{Lower: 5, Upper: 20}, Extensible: true},
			want:         asn1.Constraints{Value: asn1.Bounds{Lower: 5, Upper: 10}, Extensible: true},
			wantEffValue: asn1.Bounds{Lower: 0, Upper: 10},
		},
		"ExtSizeOntoNonExt": {
			a:           asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 100}},
			b:           asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 10}, Extensible: true},
			want:        asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 10}, Extensible: true},
			wantEffSize: asn1.Bounds{Lower: 1, Upper: 100},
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
			if tt.wantErr {
				return
			}
			if g, w := describe(got), describe(tt.want); g != w {
				t.Errorf("Merge() = %s, want %s", g, w)
			}
			if !tt.want.Extensible {
				return
			}
			if g, w := fmt.Sprint(got.EffectiveValue()), fmt.Sprint(tt.wantEffValue); g != w {
				t.Errorf("EffectiveValue() = %s, want %s", g, w)
			}
			if g, w := fmt.Sprint(got.EffectiveSize()), fmt.Sprint(tt.wantEffSize); g != w {
				t.Errorf("EffectiveSize() = %s, want %s", g, w)
			}
		})
	}
}

func TestConstraints_MergeAssociativity(t *testing.T) {
	t.Parallel()
	extWithLimit, err := asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}}.Merge(
		asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
	)
	if err != nil {
		t.Fatal(err)
	}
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
			if l, r := describe(lhs), describe(rhs); l != r {
				t.Errorf("not associative:\n  (a·b)·c = %s\n  a·(b·c) = %s", l, r)
			}
			if l, r := fmt.Sprint(lhs.EffectiveValue(), lhs.EffectiveSize()), fmt.Sprint(rhs.EffectiveValue(), rhs.EffectiveSize()); l != r {
				t.Errorf("effective bounds not associative:\n  (a·b)·c = %s\n  a·(b·c) = %s", l, r)
			}
		})
	}
}

func TestConstraints_MergeClonesBigInt(t *testing.T) {
	t.Parallel()
	upper := new(big.Int).Add(new(big.Int).SetUint64(math.MaxUint64), big.NewInt(10))
	orig := upper.String()
	merged, err := (asn1.Constraints{}).Merge(asn1.Constraints{Value: asn1.Bounds{Upper: upper}})
	if err != nil {
		t.Fatalf("Merge() error = %v", err)
	}
	upper.SetInt64(0)
	if got := fmt.Sprint(merged.Value.Upper); got != orig {
		t.Errorf("merged big.Int mutated to %s, want %s", got, orig)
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
				if tt.got == nil || describe(*tt.got) != describe(tt.want) {
					t.Errorf("Constraints = %+v, want %+v", tt.got, tt.want)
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
