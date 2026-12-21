// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package options_test

import (
	"errors"
	"testing"

	"codello.dev/asn1/internal/options"
)

func boolSetter(f options.Flag) func(bool) options.Option {
	return func(v bool) options.Option {
		if v {
			return f | options.True
		}
		return f | options.False
	}
}

func TestFlags(t *testing.T) {
	t.Parallel()

	t.Run("DistinctBits", func(t *testing.T) {
		t.Parallel()
		flags := []options.Flag{
			options.FlagReserved,
			options.FlagASN1SkipValidation,
			options.FlagTLVMinimalLength,
			options.FlagTLVDefiniteLength,
			options.FlagTLVIndefiniteLength,
			options.FlagBERSortedSetOf,
			options.FlagBERCanonicalTimes,
			options.FlagBERCanonicalBitStrings,
			options.FlagBERNormalizedReals,
		}
		var seen options.Flag
		for _, f := range flags {
			if f == 0 || f&(f-1) != 0 {
				t.Errorf("flag %#x is not a single bit", uint64(f))
			}
			if seen&f != 0 {
				t.Errorf("flag %#x collides with another flag", uint64(f))
			}
			seen |= f
		}
	})

	t.Run("SetClearAndOverride", func(t *testing.T) {
		t.Parallel()
		setSorted := boolSetter(options.FlagBERSortedSetOf)

		var zero options.Options
		if v, ok := options.Get(zero, setSorted); v || ok || options.Test(zero, options.FlagBERSortedSetOf) {
			t.Errorf("zero Options: Get=(%v, %v), Test=%v, want (false, false), false", v, ok, options.Test(zero, options.FlagBERSortedSetOf))
		}

		o := options.New(setSorted(true))
		if v, ok := options.Get(o, setSorted); !v || !ok || !options.Test(o, options.FlagBERSortedSetOf) {
			t.Errorf("set true: Get=(%v, %v), Test=%v, want (true, true), true", v, ok, options.Test(o, options.FlagBERSortedSetOf))
		}

		// Explicitly setting false marks the option present with value false.
		o = options.New(setSorted(true), setSorted(false))
		if v, ok := options.Get(o, setSorted); v || !ok || options.Test(o, options.FlagBERSortedSetOf) {
			t.Errorf("override false: Get=(%v, %v), Test=%v, want (false, true), false", v, ok, options.Test(o, options.FlagBERSortedSetOf))
		}
	})

	t.Run("MutualExclusion", func(t *testing.T) {
		t.Parallel()
		setDef := boolSetter(options.FlagTLVDefiniteLength)
		setIndef := boolSetter(options.FlagTLVIndefiniteLength)

		tests := map[string]struct {
			opts      []options.Option
			wantDef   bool
			defOK     bool
			wantIndef bool
			indefOK   bool
		}{
			"DefiniteClearsIndefinite": {
				opts:    []options.Option{setIndef(true), setDef(true)},
				wantDef: true, defOK: true, wantIndef: false, indefOK: true,
			},
			"IndefiniteClearsDefinite": {
				opts:    []options.Option{setDef(true), setIndef(true)},
				wantDef: false, defOK: true, wantIndef: true, indefOK: true,
			},
			"FalseDoesNotTouchExclusive": {
				opts:    []options.Option{setDef(true), setIndef(false)},
				wantDef: true, defOK: true, wantIndef: false, indefOK: true,
			},
			"FalseAloneLeavesExclusiveUnset": {
				opts:    []options.Option{setDef(false)},
				wantDef: false, defOK: true, wantIndef: false, indefOK: false,
			},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				o := options.New(tc.opts...)
				if v, ok := options.Get(o, setDef); v != tc.wantDef || ok != tc.defOK {
					t.Errorf("Definite = (%v, %v), want (%v, %v)", v, ok, tc.wantDef, tc.defOK)
				}
				if v, ok := options.Get(o, setIndef); v != tc.wantIndef || ok != tc.indefOK {
					t.Errorf("Indefinite = (%v, %v), want (%v, %v)", v, ok, tc.wantIndef, tc.indefOK)
				}
			})
		}
	})
}

func TestMergeOptions(t *testing.T) {
	t.Parallel()
	setSorted := boolSetter(options.FlagBERSortedSetOf)
	setCanon := boolSetter(options.FlagBERCanonicalTimes)

	base := options.New(
		setSorted(true),
		setCanon(true),
		options.WithTrueByte(0x01),
		options.WithSetOrder[uint8](1),
		options.WithSegmentSize(500),
	)
	overlay := options.New(
		setSorted(false),
		options.WithTrueByte(0),
		options.WithSetOrder[uint8](0),
	)
	merged := options.New(base, overlay)

	// Unmentioned options in overlay keep base values; mentioned ones override.
	if v, ok := options.Get(merged, setSorted); v || !ok {
		t.Errorf("SortedSetOf = (%v, %v), want (false, true)", v, ok)
	}
	if v, ok := options.Get(merged, setCanon); !v || !ok {
		t.Errorf("CanonicalTimes = (%v, %v), want (true, true)", v, ok)
	}
	if v, ok := options.Get(merged, options.WithTrueByte); v != 0 || !ok || options.TrueByte(merged) != 0 {
		t.Errorf("TrueByte = (%#x, %v, %#x), want (0, true, 0)", v, ok, options.TrueByte(merged))
	}
	if v, ok := options.Get(merged, options.WithSetOrder[uint8]); v != 0 || !ok || options.SetOrder[uint8](merged) != 0 {
		t.Errorf("SetOrder = (%d, %v, %d), want (0, true, 0)", v, ok, options.SetOrder[uint8](merged))
	}
	if got := options.SegmentSize(merged); got != 500 {
		t.Errorf("SegmentSize = %d, want 500", got)
	}
}

func TestBEROptions(t *testing.T) {
	t.Parallel()

	t.Run("TrueByte", func(t *testing.T) {
		t.Parallel()
		var zero options.Options
		if v, ok := options.Get(zero, options.WithTrueByte); v != 0 || ok {
			t.Errorf("zero TrueByte = (%#x, %v), want (0, false)", v, ok)
		}
		o := options.New(options.WithTrueByte(0x42))
		if v, ok := options.Get(o, options.WithTrueByte); v != 0x42 || !ok || options.TrueByte(o) != 0x42 {
			t.Errorf("TrueByte = (%#x, %v, %#x), want (0x42, true, 0x42)", v, ok, options.TrueByte(o))
		}
		o = options.New[options.Option](o, options.WithTrueByte(0))
		if v, ok := options.Get(o, options.WithTrueByte); v != 0 || !ok {
			t.Errorf("cleared TrueByte = (%#x, %v), want (0, true)", v, ok)
		}
	})

	t.Run("SegmentSizeAndPrimitiveStrings", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			opts    []options.Option
			rawSize int
			segVal  int
			segOK   bool
			primVal bool
			primOK  bool
		}{
			"Unset": {},
			"SegmentSize": {
				opts:    []options.Option{options.WithSegmentSize(1000)},
				rawSize: 1000, segVal: 1000, segOK: true, primVal: false, primOK: true,
			},
			"PrimitiveTrue": {
				opts:    []options.Option{options.PrimitiveStrings(true)},
				rawSize: options.SegmentSizePrimitive, segVal: 0, segOK: false, primVal: true, primOK: true,
			},
			"PrimitiveFalseClearsPrimitive": {
				opts:   []options.Option{options.PrimitiveStrings(true), options.PrimitiveStrings(false)},
				primOK: true,
			},
			"PrimitiveFalsePreservesSegmentSize": {
				opts:    []options.Option{options.WithSegmentSize(1000), options.PrimitiveStrings(false)},
				rawSize: 1000, segVal: 1000, segOK: true, primVal: false, primOK: true,
			},
			"SegmentSizeOverridesPrimitive": {
				opts:    []options.Option{options.PrimitiveStrings(true), options.WithSegmentSize(500)},
				rawSize: 500, segVal: 500, segOK: true, primVal: false, primOK: true,
			},
			"PrimitiveOverridesSegmentSize": {
				opts:    []options.Option{options.WithSegmentSize(500), options.PrimitiveStrings(true)},
				rawSize: options.SegmentSizePrimitive, segVal: 0, segOK: false, primVal: true, primOK: true,
			},
			"SegmentSizeZeroClearsPrimitive": {
				opts:   []options.Option{options.PrimitiveStrings(true), options.WithSegmentSize(0)},
				segOK:  true,
				primOK: true,
			},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				o := options.New(tc.opts...)
				if len(tc.opts) == 2 {
					if merged := options.New(options.New(tc.opts[0]), options.New(tc.opts[1])); merged != o {
						t.Errorf("merged Options = %+v, want %+v", merged, o)
					}
				}
				if got := options.SegmentSize(o); got != tc.rawSize {
					t.Errorf("SegmentSize() = %d, want %d", got, tc.rawSize)
				}
				if v, ok := options.Get(o, options.WithSegmentSize); v != tc.segVal || ok != tc.segOK {
					t.Errorf("Get(WithSegmentSize) = (%d, %v), want (%d, %v)", v, ok, tc.segVal, tc.segOK)
				}
				if v, ok := options.Get(o, options.PrimitiveStrings); v != tc.primVal || ok != tc.primOK {
					t.Errorf("Get(PrimitiveStrings) = (%v, %v), want (%v, %v)", v, ok, tc.primVal, tc.primOK)
				}
			})
		}
	})
}

func TestTypeOptions(t *testing.T) {
	t.Parallel()
	schema1, schema2 := new(int), new(int)
	sumMerge := func(a, b any) (any, error) {
		if b.(int) < 0 {
			return nil, errors.New("negative")
		}
		return a.(int) + b.(int), nil
	}

	// TypeOptions do not affect an Options set.
	if o := options.New(options.WithSchema(schema1), options.Implicit(5), options.Explicit(6), options.WithConstraints(1, sumMerge)); o != (options.Options{}) {
		t.Errorf("New(TypeOptions...) = %+v, want zero", o)
	}

	// Non-TypeOptions are ignored, tags/schema override, and constraints merge.
	got := options.NewTypeOptions[options.Option](
		options.WithTrueByte(0xFF),
		options.WithSchema(schema1),
		options.Explicit(3),
		options.Implicit(4),
		options.WithSchema(schema2),
		options.WithConstraints(2, sumMerge),
		options.WithConstraints(3, sumMerge),
	)
	want := options.TypeOptions{Tag: 4, Explicit: false, Schema: schema2, Constraints: 5}
	if got != want {
		t.Errorf("NewTypeOptions() = %+v, want %+v", got, want)
	}

	// First merge error is preserved across subsequent constraint options.
	gotErr := options.NewTypeOptions(
		options.WithConstraints(2, sumMerge),
		options.WithConstraints(-1, sumMerge),
		options.WithConstraints(3, sumMerge),
	)
	if _, ok := gotErr.Constraints.(error); !ok {
		t.Errorf("NewTypeOptions(merge error) Constraints = %T (%v), want error", gotErr.Constraints, gotErr.Constraints)
	}

	got = options.NewTypeOptions(options.Implicit(4), options.Explicit(7))
	want = options.TypeOptions{Tag: 7, Explicit: true}
	if got != want {
		t.Errorf("NewTypeOptions(Implicit, Explicit) = %+v, want %+v", got, want)
	}
}

func TestGet_UnknownOptionPanics(t *testing.T) {
	t.Parallel()
	defer func() {
		if r := recover(); r == nil {
			t.Error("Get(unknown) did not panic")
		}
	}()
	options.Get(options.Options{}, func(uint16) options.Option { return options.Implicit(1) })
}
