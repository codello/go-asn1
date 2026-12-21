// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fields_test

import (
	"math"
	"reflect"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/fields"
)

func TestParse(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		str  string
		want fields.Parameters[asn1.Tag]
	}{
		"Empty":       {"", fields.Parameters[asn1.Tag]{}},
		"Ignore":      {"-", fields.Parameters[asn1.Tag]{Ignore: true}},
		"Tag":         {"tag:5", fields.Parameters[asn1.Tag]{Tag: asn1.ClassContextSpecific | 5}},
		"MaxTag":      {"tag:16383", fields.Parameters[asn1.Tag]{Tag: asn1.ClassContextSpecific | asn1.MaxTag}},
		"ClassBefore": {"application,tag:5", fields.Parameters[asn1.Tag]{Tag: asn1.ClassApplication | 5}},
		"ClassAfter":  {"tag:5,private", fields.Parameters[asn1.Tag]{Tag: asn1.ClassPrivate | 5}},
		"Universal":   {"universal,tag:16", fields.Parameters[asn1.Tag]{Tag: asn1.ClassUniversal | 16}},
		"Explicit":    {"explicit,tag:0", fields.Parameters[asn1.Tag]{Tag: asn1.ClassContextSpecific, Explicit: true}},
		"Implicit":    {"tag:0,implicit", fields.Parameters[asn1.Tag]{Tag: asn1.ClassContextSpecific, Implicit: true}},
		"All":         {"tag:1,explicit,optional", fields.Parameters[asn1.Tag]{Tag: asn1.ClassContextSpecific | 1, Explicit: true, Optional: true}},
		"Group":       {"group", fields.Parameters[asn1.Tag]{Group: true}},
		"Inline":      {"inline", fields.Parameters[asn1.Tag]{Inline: true}},
		"ValueSingle": {
			"value:3",
			fields.Parameters[asn1.Tag]{Value: fields.Bounds{Lower: 3, HasLower: true, Upper: 3, HasUpper: true}},
		},
		"ValueRange": {
			"value:-128..127",
			fields.Parameters[asn1.Tag]{Value: fields.Bounds{Lower: -128, HasLower: true, Upper: 127, HasUpper: true}},
		},
		"ValueInt64Limits": {
			"value:-9223372036854775808..9223372036854775807",
			fields.Parameters[asn1.Tag]{Value: fields.Bounds{Lower: math.MinInt64, HasLower: true, Upper: math.MaxInt64, HasUpper: true}},
		},
		"ValueMin": {
			"value:MIN..0",
			fields.Parameters[asn1.Tag]{Value: fields.Bounds{Upper: 0, HasUpper: true}},
		},
		"ValueMax": {
			"value:0..MAX",
			fields.Parameters[asn1.Tag]{Value: fields.Bounds{Lower: 0, HasLower: true}},
		},
		"ValueExtensible": {
			"tag:0,value:0..255,...",
			fields.Parameters[asn1.Tag]{
				Tag:        asn1.ClassContextSpecific,
				Value:      fields.Bounds{Lower: 0, HasLower: true, Upper: 255, HasUpper: true},
				Extensible: true,
			},
		},
		"ValueExtensibleBefore": {
			"...,value:0..255",
			fields.Parameters[asn1.Tag]{
				Value:      fields.Bounds{Lower: 0, HasLower: true, Upper: 255, HasUpper: true},
				Extensible: true,
			},
		},
		"SizeSingle": {
			"size:32",
			fields.Parameters[asn1.Tag]{Size: fields.Bounds{Lower: 32, HasLower: true, Upper: 32, HasUpper: true}},
		},
		"SizeRange": {
			"size:1..64",
			fields.Parameters[asn1.Tag]{Size: fields.Bounds{Lower: 1, HasLower: true, Upper: 64, HasUpper: true}},
		},
		"SizeMin": {
			"size:MIN..64",
			fields.Parameters[asn1.Tag]{Size: fields.Bounds{Upper: 64, HasUpper: true}},
		},
		"SizeMax": {
			"size:1..MAX",
			fields.Parameters[asn1.Tag]{Size: fields.Bounds{Lower: 1, HasLower: true}},
		},
		"SizeExtensible": {
			"tag:1,optional,size:1..64,...",
			fields.Parameters[asn1.Tag]{
				Tag:        asn1.ClassContextSpecific | 1,
				Optional:   true,
				Size:       fields.Bounds{Lower: 1, HasLower: true, Upper: 64, HasUpper: true},
				Extensible: true,
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := fields.Parse[asn1.Tag](tt.str)
			if err != nil {
				t.Fatalf("Parse(%q) error = %v", tt.str, err)
			}
			if got != tt.want {
				t.Errorf("Parse(%q) = %+v, want %+v", tt.str, got, tt.want)
			}
		})
	}
}

func TestParse_Errors(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"Unknown":              "optinal",
		"TrailingComma":        "optional,",
		"TagTooLarge":          "tag:16384",
		"TagOverflow":          "tag:18446744073709551616",
		"TagNegative":          "tag:-1",
		"TagNotNumber":         "tag:x",
		"TagEmpty":             "tag:",
		"DuplicateOption":      "optional,optional",
		"DuplicateTag":         "tag:1,tag:2",
		"TwoClasses":           "application,private,tag:1",
		"ClassWithoutTag":      "application",
		"ExplicitNoTag":        "explicit",
		"ImplicitNoTag":        "implicit",
		"ExplicitImplicit":     "tag:1,explicit,implicit",
		"UniversalZero":        "universal,tag:0",
		"IgnoreWithOthers":     "-,optional",
		"GroupWithOther":       "group,optional",
		"InlineWithOther":      "inline,optional",
		"InlineWithTag":        "inline,tag:1",
		"ValueEmpty":           "value:",
		"ValueNotNumber":       "value:x",
		"ValuePlusSign":        "value:+1",
		"ValueSpace":           "value: 1..2",
		"ValueMissingUpper":    "value:0..",
		"ValueMissingLower":    "value:..10",
		"ValueEmptyRange":      "value:..",
		"ValueSingleMin":       "value:MIN",
		"ValueSingleMax":       "value:MAX",
		"ValueMinMax":          "value:MIN..MAX",
		"ValueLowercaseMax":    "value:0..max",
		"ValueSwappedMinMax":   "value:MAX..MIN",
		"ValueLowerExceeds":    "value:10..5",
		"ValueExtraDots":       "value:1..2..3",
		"ValueOverflowPos":     "value:9223372036854775808",
		"ValueOverflowNeg":     "value:-9223372036854775809",
		"ValueDuplicate":       "value:0..10,value:0..20",
		"SizeEmpty":            "size:",
		"SizeNegative":         "size:-1",
		"SizeNegZero":          "size:-0",
		"SizeNegativeLower":    "size:-1..10",
		"SizePlusSign":         "size:+1",
		"SizeMinMax":           "size:MIN..MAX",
		"SizeLowerExceeds":     "size:10..5",
		"SizeDuplicate":        "size:1..10,size:1..20",
		"ValueAndSize":         "value:0..10,size:1..5",
		"ExtensibleAlone":      "...",
		"ExtensibleWithTag":    "tag:0,...",
		"ExtensibleDuplicate":  "value:0..10,...,...",
		"GroupWithValue":       "group,value:0..10",
		"InlineWithSize":       "inline,size:1..10",
		"IgnoreWithConstraint": "-,size:1..10",
		"FlagWithValue":        "optional:1",
		"FlagWithEmptyColon":   "explicit:",
		"IgnoreWithColon":      "-:1",
		"TagWithoutColon":      "tag",
		"ValueWithoutColon":    "value",
		"SizeWithoutColon":     "size",
	}
	for name, str := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := fields.Parse[asn1.Tag](str); err == nil {
				t.Errorf("Parse(%q) error = nil, want error", str)
			}
		})
	}
}

func TestOf(t *testing.T) {
	t.Parallel()
	type Embedded struct{ A, B int }
	type unexported struct{ A int }

	tests := map[string]struct {
		value      any
		wantNames  []string
		wantGroups []int
		set        bool
		choice     bool
		extensible bool
		extStart   int
		extEnd     int
	}{
		"Simple": {
			value:     struct{ A, B int }{},
			wantNames: []string{"A", "B"},
			extStart:  2, extEnd: 2,
		},
		"Ignored": {
			value: struct {
				A int
				B int `asn1:"-"`
				C string
			}{},
			wantNames: []string{"A", "C"},
			extStart:  2, extEnd: 2,
		},
		"Embedded": {
			value: struct {
				X string
				Embedded
			}{},
			wantNames: []string{"X", "A", "B"},
			extStart:  3, extEnd: 3,
		},
		"EmbeddedTagged": {
			value: struct {
				X        string
				Embedded `asn1:"tag:1,optional"`
			}{},
			wantNames: []string{"X", "Embedded"},
			extStart:  2, extEnd: 2,
		},
		"EmbeddedPointer": {
			value: struct {
				X string
				*Embedded
			}{},
			wantNames: []string{"X", "A", "B"},
			extStart:  3, extEnd: 3,
		},
		"EmbeddedPointerTagged": {
			value: struct {
				X         string
				*Embedded `asn1:"tag:1,optional"`
			}{},
			wantNames: []string{"X", "Embedded"},
			extStart:  2, extEnd: 2,
		},
		"Unexported": {
			value: struct {
				a int
				b int `asn1:"-"`
				C int
			}{},
			wantNames: []string{"C"},
			extStart:  1, extEnd: 1,
		},
		"UnexportedEmbedded": {
			value: struct {
				unexported
				B int
			}{},
			wantNames: []string{"A", "B"},
			extStart:  2, extEnd: 2,
		},
		"UnexportedEmbeddedIgnored": {
			value: struct {
				unexported `asn1:"-"`
				B          int
			}{},
			wantNames: []string{"B"},
			extStart:  1, extEnd: 1,
		},
		"ExtensionMarkerPair": {
			value: struct {
				A int
				_ asn1.Extensible
				B int
				_ asn1.Extensible
				C int
			}{},
			wantNames:  []string{"A", "B", "C"},
			extensible: true, extStart: 1, extEnd: 2,
		},
		"Group": {
			value: struct {
				_ asn1.Extensible
				G *Embedded `asn1:"group"`
				C int
				_ asn1.Extensible
				D int
			}{},
			wantNames:  []string{"A", "B", "C", "D"},
			wantGroups: []int{1, 1, 0, 0},
			extensible: true, extStart: 0, extEnd: 3,
		},
		"EmbeddedGroup": {
			value: struct {
				A int
				asn1.Extensible
				*Embedded `asn1:"group"`
			}{},
			wantNames:  []string{"A", "A", "B"},
			wantGroups: []int{0, 1, 1},
			extensible: true, extStart: 1, extEnd: 3,
		},
		"Inline": {
			value: struct {
				X string
				E Embedded `asn1:"inline"`
			}{},
			wantNames: []string{"X", "A", "B"},
			extStart:  3, extEnd: 3,
		},
		"InlinePointer": {
			value: struct {
				X string
				E *Embedded `asn1:"inline"`
			}{},
			wantNames: []string{"X", "A", "B"},
			extStart:  3, extEnd: 3,
		},
		"EmbeddedInline": {
			value: struct {
				X        string
				Embedded `asn1:"inline"`
			}{},
			wantNames: []string{"X", "A", "B"},
			extStart:  3, extEnd: 3,
		},
		"Choice": {
			value: struct {
				asn1.Choice
				A *int
				B []byte `asn1:"tag:0"`
				C any    `asn1:"tag:1"`
			}{},
			wantNames: []string{"A", "B", "C"},
			choice:    true,
			extStart:  3, extEnd: 3,
		},
		"ChoiceExtensible": {
			value: struct {
				_ asn1.Choice
				A *int
				asn1.Extensible
				B *string
			}{},
			wantNames:  []string{"A", "B"},
			choice:     true,
			extensible: true, extStart: 1, extEnd: 2,
		},
		"ChoiceTaggedEmbedded": {
			value: struct {
				asn1.Choice
				*Embedded `asn1:"tag:0"`
			}{},
			wantNames: []string{"Embedded"},
			choice:    true,
			extStart:  1, extEnd: 1,
		},
		"Set": {
			value: struct {
				asn1.Set
				A int
				B *string `asn1:"optional"`
				_ asn1.Extensible
				G *Embedded `asn1:"group"`
				_ asn1.Extensible
				C bool
			}{},
			wantNames:  []string{"A", "B", "A", "B", "C"},
			wantGroups: []int{0, 0, 1, 1, 0},
			set:        true,
			extensible: true, extStart: 2, extEnd: 4,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			layout, err := fields.Of[asn1.Tag](reflect.TypeOf(tt.value))
			if err != nil {
				t.Fatalf("Of() error = %v", err)
			}
			gotNames := make([]string, len(layout.Fields))
			gotGroups := make([]int, len(layout.Fields))
			for i, f := range layout.Fields {
				gotNames[i] = f.Name
				gotGroups[i] = f.Group
			}
			if !slices.Equal(gotNames, tt.wantNames) {
				t.Errorf("field names = %v, want %v", gotNames, tt.wantNames)
			}
			wantGroups := tt.wantGroups
			if wantGroups == nil {
				wantGroups = make([]int, len(tt.wantNames))
			}
			if !slices.Equal(gotGroups, wantGroups) {
				t.Errorf("field groups = %v, want %v", gotGroups, wantGroups)
			}
			if layout.Set != tt.set {
				t.Errorf("Set = %t, want %t", layout.Set, tt.set)
			}
			if layout.Choice != tt.choice {
				t.Errorf("Choice = %t, want %t", layout.Choice, tt.choice)
			}
			if layout.Extensible != tt.extensible || layout.ExtStart != tt.extStart || layout.ExtEnd != tt.extEnd {
				t.Errorf("ext = (%t, %d, %d), want (%t, %d, %d)",
					layout.Extensible, layout.ExtStart, layout.ExtEnd,
					tt.extensible, tt.extStart, tt.extEnd)
			}
		})
	}
}

func TestOf_Errors(t *testing.T) {
	t.Parallel()
	type badTag struct {
		A int `asn1:"optinal"`
	}
	type A struct{ X int }
	type ext struct {
		A int
		asn1.Extensible
	}
	type G struct{ A, B int }
	type empty struct{}
	type withGroup struct {
		G *G `asn1:"group"`
	}
	type CycleA struct {
		X int
		*CycleA
	}
	type CycleB struct{ *CycleA }
	type choiceStruct struct {
		asn1.Choice
		A *int
	}
	type setStruct struct {
		asn1.Set
		A int
	}
	type unexported struct{ A int }

	tests := map[string]any{
		"Tag/BadFieldTag": struct {
			A int `asn1:"tag:99999"`
		}{},
		"Tag/EmbeddedBadTag": struct{ badTag }{},
		"Tag/EmbeddedOptional": struct {
			A `asn1:"optional"`
		}{},
		"Tag/ExtensibleWithOpt": struct {
			A asn1.Extensible `asn1:"optional"`
		}{},
		"Unexported/WithTag": struct {
			a int `asn1:"optional"`
		}{},
		"Unexported/EmptyTag": struct {
			a int `asn1:""`
		}{},
		"Unexported/EmbeddedTag": struct {
			unexported `asn1:"tag:1"`
		}{},

		"Extensible/ThreeMarkers": struct {
			_ asn1.Extensible
			A int
			_ asn1.Extensible
			B int
			_ asn1.Extensible
		}{},
		"Extensible/Embedded":        struct{ ext }{},
		"Extensible/EmbeddedPointer": struct{ *ext }{},
		"Extensible/Pointer":         struct{ *asn1.Extensible }{},
		"Extensible/NamedPointer":    struct{ E *asn1.Extensible }{},
		"Extensible/Ignored": struct {
			A int
			_ asn1.Extensible `asn1:"-"`
		}{},

		"Group/NotPointer": struct {
			asn1.Extensible
			G G `asn1:"group"`
		}{},
		"Group/PointerNonStruct": struct {
			asn1.Extensible
			G *int `asn1:"group"`
		}{},
		"Group/InRoot": struct {
			G *G `asn1:"group"`
			asn1.Extensible
		}{},
		"Group/AfterSecondMarker": struct {
			_ asn1.Extensible
			_ asn1.Extensible
			G *G `asn1:"group"`
		}{},
		"Group/Nested": struct {
			asn1.Extensible
			G *withGroup `asn1:"group"`
		}{},
		"Group/InEmbedded": struct {
			asn1.Extensible
			withGroup
		}{},
		"Group/Empty": struct {
			asn1.Extensible
			G *empty `asn1:"group"`
		}{},
		"Group/OtherOption": struct {
			asn1.Extensible
			G *G `asn1:"group,optional"`
		}{},

		"Inline/NotStruct": struct {
			A int `asn1:"inline"`
		}{},
		"Inline/DoublePointer": struct {
			A **struct{ B int } `asn1:"inline"`
		}{},
		"Inline/Extensible": struct {
			A asn1.Extensible `asn1:"inline"`
		}{},
		"Inline/OtherOption": struct {
			A struct{ B int } `asn1:"inline,optional"`
		}{},
		"Inline/Tag": struct {
			A struct{ B int } `asn1:"inline,tag:1"`
		}{},
		"Inline/ExtensionMarker": struct {
			A ext `asn1:"inline"`
		}{},
		"Inline/Group": struct {
			asn1.Extensible
			A withGroup `asn1:"inline"`
		}{},

		"Cycle/Direct":   CycleA{},
		"Cycle/Indirect": CycleB{},

		"Choice/Pointer":      struct{ *asn1.Choice }{},
		"Choice/NamedPointer": struct{ C *asn1.Choice }{},
		"Choice/Duplicate": struct {
			_ asn1.Choice
			_ asn1.Choice
			A *int
		}{},
		"Choice/WithOption": struct {
			C asn1.Choice `asn1:"optional"`
			A *int
		}{},
		"Choice/Ignored": struct {
			_ asn1.Choice `asn1:"-"`
			A *int
		}{},
		"Choice/EmbeddedInSeq": struct{ choiceStruct }{},
		"Choice/InlineInSeq": struct {
			C choiceStruct `asn1:"inline"`
		}{},
		"Choice/GroupInSeq": struct {
			asn1.Extensible
			C *choiceStruct `asn1:"group"`
		}{},
		"Choice/NonNilable": struct {
			asn1.Choice
			A int
		}{},
		"Choice/NonNilableBeforeMarker": struct {
			A int
			asn1.Choice
		}{},
		"Choice/Optional": struct {
			asn1.Choice
			A *int `asn1:"optional"`
		}{},
		"Choice/Group": struct {
			asn1.Choice
			A *int
			asn1.Extensible
			G *G `asn1:"group"`
		}{},
		"Choice/EmbeddedStruct": struct {
			asn1.Choice
			*A
		}{},
		"Choice/InlineStruct": struct {
			asn1.Choice
			A *A `asn1:"inline"`
		}{},
		"Choice/SecondExtensible": struct {
			asn1.Choice
			A *int
			_ asn1.Extensible
			B *int
			_ asn1.Extensible
			C *int
		}{},
		"Set/Pointer": struct {
			*asn1.Set
			A int
		}{},
		"Set/Duplicate": struct {
			asn1.Set
			_ asn1.Set
			A int
		}{},
		"Set/WithTag": struct {
			_ asn1.Set `asn1:"tag:0"`
			A int
		}{},
		"Set/EmbeddedInSeq": struct{ setStruct }{},
		"Set/InlineInSeq": struct {
			S setStruct `asn1:"inline"`
		}{},
		"Set/GroupInSeq": struct {
			asn1.Extensible
			S *setStruct `asn1:"group"`
		}{},
		"Set/WithChoice": struct {
			asn1.Set
			asn1.Choice
			A *int
		}{},
		"Set/ChoiceThenSet": struct {
			asn1.Choice
			asn1.Set
			A *int
		}{},
		"ConstraintOnMarker": struct {
			_ asn1.Extensible `asn1:"value:0..10"`
			A int
		}{},
		"ConstraintOnEmbeddedNoTag": struct {
			A `asn1:"size:1..5"`
		}{},
	}
	for name, v := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := fields.Of[asn1.Tag](reflect.TypeOf(v)); err == nil {
				t.Error("Of() error = nil, want error")
			}
		})
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	type Sub struct{ Y int }
	type Group struct {
		*Sub
		X int
	}
	type unexported struct{ Z int }
	type S struct {
		A int
		*Sub
		asn1.Extensible
		G *Group `asn1:"group"`
	}
	type BadUnexported struct{ *unexported }

	layoutS, err := fields.Of[asn1.Tag](reflect.TypeFor[S]())
	if err != nil {
		t.Fatalf("Of(S) error = %v", err)
	}
	layoutBad, err := fields.Of[asn1.Tag](reflect.TypeFor[BadUnexported]())
	if err != nil {
		t.Fatalf("Of(BadUnexported) error = %v", err)
	}

	t.Run("Direct", func(t *testing.T) {
		t.Parallel()
		s := S{A: 3}
		fv, err := fields.Lookup(reflect.ValueOf(s), &layoutS.Fields[0], false)
		if err != nil || fv.Int() != 3 {
			t.Errorf("Lookup(A) = (%v, %v), want (3, nil)", fv, err)
		}
	})

	t.Run("NilEmbedded", func(t *testing.T) {
		t.Parallel()
		var s S
		if _, err := fields.Lookup(reflect.ValueOf(s), &layoutS.Fields[1], false); err == nil {
			t.Error("Lookup(alloc=false) on nil embedded pointer succeeded, want error")
		}
		fv, err := fields.Lookup(reflect.ValueOf(&s).Elem(), &layoutS.Fields[1], true)
		if err != nil || s.Sub == nil {
			t.Fatalf("Lookup(alloc=true) error = %v", err)
		}
		fv.SetInt(7)
		if s.Y != 7 {
			t.Errorf("s.Y = %d, want 7", s.Y)
		}
	})

	t.Run("UnexportedEmbedded", func(t *testing.T) {
		t.Parallel()
		var bu BadUnexported
		if _, err := fields.Lookup(reflect.ValueOf(&bu).Elem(), &layoutBad.Fields[0], true); err == nil {
			t.Error("Lookup(alloc=true) on unexported embedded pointer succeeded, want error")
		}
	})

	t.Run("Group", func(t *testing.T) {
		t.Parallel()
		var s S
		if fv, err := fields.Lookup(reflect.ValueOf(s), &layoutS.Fields[2], false); err != nil || fv.IsValid() {
			t.Errorf("Lookup nil group = (%v, %v), want (invalid, nil)", fv, err)
		}
		s.G = &Group{X: 9}
		if fv, err := fields.Lookup(reflect.ValueOf(s), &layoutS.Fields[2], false); err == nil || fv.IsValid() {
			t.Errorf("Lookup nil embedded inside group = (%v, %v), want (invalid, err)", fv, err)
		}
		fv, err := fields.Lookup(reflect.ValueOf(s), &layoutS.Fields[3], false)
		if err != nil || !fv.IsValid() || fv.Int() != 9 {
			t.Errorf("Lookup present group field = (%v, %v), want (9, nil)", fv, err)
		}
	})
}

func TestFindChoiceStruct(t *testing.T) {
	t.Parallel()
	type alts struct {
		asn1.Choice
		A *int
	}
	type goodIface interface {
		Name() string
		isGood(_ asn1.ChoiceOf[alts])
	}
	type multiIface interface {
		isA(_ asn1.ChoiceOf[alts])
		isB(_ asn1.ChoiceOf[alts])
	}
	type extraArgIface interface {
		isBad(_ asn1.ChoiceOf[alts], _ int)
	}
	type returnIface interface {
		isBad() asn1.ChoiceOf[alts]
	}
	type nonStructIface interface {
		isBad(_ asn1.ChoiceOf[int])
	}
	type ptrSpecIface interface {
		isBad(_ *asn1.ChoiceOf[alts])
	}
	type wrappedSpec struct{ asn1.ChoiceOf[alts] }
	type wrappedSpecIface interface {
		isBad(_ wrappedSpec)
	}

	got, err := fields.FindChoiceStruct(reflect.TypeFor[goodIface]())
	if err != nil || got != reflect.TypeFor[alts]() {
		t.Errorf("FindChoiceStruct(goodIface) = (%v, %v), want (%v, nil)", got, err, reflect.TypeFor[alts]())
	}
	if got, err := fields.FindChoiceStruct(reflect.TypeFor[any]()); err != nil || got != nil {
		t.Errorf("FindChoiceStruct(any) = (%v, %v), want (nil, nil)", got, err)
	}
	if got, err := fields.FindChoiceStruct(reflect.TypeFor[int]()); err != nil || got != nil {
		t.Errorf("FindChoiceStruct(int) = (%v, %v), want (nil, nil)", got, err)
	}
	for name, typ := range map[string]reflect.Type{
		"Multiple":  reflect.TypeFor[multiIface](),
		"ExtraArg":  reflect.TypeFor[extraArgIface](),
		"Returns":   reflect.TypeFor[returnIface](),
		"NonStruct": reflect.TypeFor[nonStructIface](),
		"Pointer":   reflect.TypeFor[ptrSpecIface](),
		"Wrapped":   reflect.TypeFor[wrappedSpecIface](),
	} {
		t.Run("Error/"+name, func(t *testing.T) {
			t.Parallel()
			if _, err := fields.FindChoiceStruct(typ); err == nil {
				t.Errorf("FindChoiceStruct(%s) error = nil, want error", typ)
			}
		})
	}
}
