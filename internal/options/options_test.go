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

func TestMergeOptions(t *testing.T) {
	t.Parallel()
	setSorted := boolSetter(options.FlagSortedSetOf)
	setCanon := boolSetter(options.FlagCanonicalTimes)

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

func TestOERFlags(t *testing.T) {
	t.Parallel()
	setMinInt := boolSetter(options.FlagMinimalIntegers)
	setSorted := boolSetter(options.FlagSortedSetOf)

	o := options.New(setMinInt(true), setSorted(true))
	if !options.Test(o, options.FlagMinimalIntegers) {
		t.Error("Test(FlagMinimalIntegers) = false, want true")
	}
	if v, ok := options.Get(o, setMinInt); !v || !ok {
		t.Errorf("Get(FlagMinimalIntegers) = (%t, %t), want (true, true)", v, ok)
	}
	o = options.New[options.Option](o, setMinInt(false))
	if options.Test(o, options.FlagMinimalIntegers) {
		t.Error("Test(FlagMinimalIntegers) after override = true, want false")
	}
	if !options.Test(o, options.FlagSortedSetOf) {
		t.Error("override clobbered FlagSortedSetOf")
	}
}
