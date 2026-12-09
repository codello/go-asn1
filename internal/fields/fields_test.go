// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fields_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/fields"
)

func TestStruct(t *testing.T) {
	t.Parallel()
	type Embedded struct{ A, B int }
	tests := map[string]struct {
		value any
		want  int
	}{
		"Simple": {struct{ A, B int }{}, 2},
		"Ignored": {struct {
			A int
			B int `asn1:"-"`
			C string
		}{}, 2},
		"Embedded": {
			struct {
				X string
				Embedded
			}{}, 3,
		},
		"EmbeddedTag": {
			struct {
				X        string
				Embedded `asn1:"tag:1,optional"`
			}{}, 2,
		},
		"EmbeddedPointer": {
			struct {
				X string
				*Embedded
			}{}, 3,
		},
		"EmbeddedPointerTag": {
			struct {
				X         string
				*Embedded `asn1:"tag:1,optional"`
			}{}, 2,
		},
		"ExtensionMarkerPair": {
			struct {
				A int
				_ asn1.Extensible
				B int
				_ asn1.Extensible
				C int
			}{}, 3,
		},
		"Group": {
			struct {
				A int
				_ asn1.Extensible
				G *Embedded `asn1:"group"`
				_ asn1.Extensible
				C int
			}{}, 4,
		},
		"EmbeddedGroup": {
			struct {
				A int
				asn1.Extensible
				*Embedded `asn1:"group"`
			}{}, 3,
		},
		"Inline": {
			struct {
				X string
				E Embedded `asn1:"inline"`
			}{}, 3,
		},
		"InlinePointer": {
			struct {
				X string
				E *Embedded `asn1:"inline"`
			}{}, 3,
		},
		"EmbeddedInline": {
			struct {
				X        string
				Embedded `asn1:"inline"`
			}{}, 3,
		},
		"IgnoredExtensionMarker": {
			struct {
				A int
				_ asn1.Extensible `asn1:"-"`
			}{}, 1,
		},
		"NonExported": {
			struct {
				a int
				B int
			}{}, 1,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			layout, err := fields.Struct[asn1.Tag](reflect.TypeOf(tt.value))
			if err != nil {
				t.Fatalf("fields.Struct[asn1.Tag]() returned an unexpected error: %q", err)
			}
			if got := len(layout.Fields); got != tt.want {
				t.Errorf("len(fields.Struct[asn1.Tag]().Fields) = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStruct_Index(t *testing.T) {
	t.Parallel()
	type Embedded struct{ A, B int }
	type outer struct {
		X string
		Embedded
	}
	v := reflect.ValueOf(outer{"x", Embedded{1, 2}})
	layout, err := fields.Struct[asn1.Tag](v.Type())
	if err != nil {
		t.Fatalf("fields.Struct[asn1.Tag]() returned an unexpected error: %q", err)
	}
	var got []any
	for _, f := range layout.Fields {
		got = append(got, v.FieldByIndex(f.Index).Interface())
	}
	if want := []any{"x", 1, 2}; !reflect.DeepEqual(got, want) {
		t.Errorf("fs = %v, want %v", got, want)
	}
}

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
		"All": {"tag:1,explicit,optional", fields.Parameters[asn1.Tag]{
			Tag: asn1.ClassContextSpecific | 1, Explicit: true, Optional: true}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := fields.Parse[asn1.Tag](tt.str)
			if err != nil {
				t.Fatalf("fields.Parse[asn1.Tag](%q) returned an unexpected error: %q", tt.str, err)
			}
			if got != tt.want {
				t.Errorf("fields.Parse[asn1.Tag](%q) = %+v, want %+v", tt.str, got, tt.want)
			}
		})
	}
}

func TestParse_Errors(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		str  string
		want string
	}{
		"Unknown":          {"optinal", "unknown option"},
		"EmptyOption":      {"optional,", "unknown option"},
		"TagTooLarge":      {"tag:16384", "invalid tag number"},
		"TagOverflow":      {"tag:18446744073709551616", "invalid tag number"},
		"TagNegative":      {"tag:-1", "invalid tag number"},
		"TagNotNumber":     {"tag:x", "invalid tag number"},
		"TagEmpty":         {"tag:", "invalid tag number"},
		"DuplicateOption":  {"optional,optional", "duplicate option"},
		"DuplicateTag":     {"tag:1,tag:2", "duplicate option"},
		"TwoClasses":       {"application,private,tag:1", "more than one class"},
		"ClassWithoutTag":  {"application", "class without tag number"},
		"ExplicitNoTag":    {"explicit", "explicit without tag number"},
		"UniversalZero":    {"universal,tag:0", "reserved"},
		"IgnoreWithOthers": {"-,optional", `option "-"`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := fields.Parse[asn1.Tag](tt.str)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("fields.Parse[asn1.Tag](%q) error = %v, want %q", tt.str, err, tt.want)
			}
		})
	}
}

func TestStruct_Error(t *testing.T) {
	t.Parallel()
	type Embedded struct {
		A int `asn1:"optinal"`
	}
	type A struct{ X int }
	tests := map[string]any{
		"Field": struct {
			A int `asn1:"tag:99999"`
		}{},
		"Embedded": struct{ Embedded }{},
		"EmbeddedOptional": struct {
			A `asn1:"optional"`
		}{},
		"Extensible": struct {
			B int
			A asn1.Extensible `asn1:"optional"`
		}{},
	}
	for name, v := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := fields.Struct[asn1.Tag](reflect.TypeOf(v)); err == nil || !strings.Contains(err.Error(), "struct field A") {
				t.Errorf("fields.Struct[asn1.Tag]() error = %v, want error for struct field A", err)
			}
		})
	}
}

func TestStruct_ExtensionMarkers(t *testing.T) {
	t.Parallel()
	type Ext struct {
		A int
		asn1.Extensible
	}
	tests := map[string]any{
		"Three": struct {
			_ asn1.Extensible
			A int
			_ asn1.Extensible
			B int
			_ asn1.Extensible
		}{},
		"Embedded":        struct{ Ext }{},
		"EmbeddedPointer": struct{ *Ext }{},
		"Pointer": struct {
			A int
			*asn1.Extensible
		}{},
		"NamedPointer": struct {
			A int
			E *asn1.Extensible
		}{},
	}
	for name, v := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := fields.Struct[asn1.Tag](reflect.TypeOf(v)); err == nil {
				t.Errorf("fields.Struct[asn1.Tag]() error = nil, want error")
			}
		})
	}
}

func TestStruct_Group(t *testing.T) {
	t.Parallel()
	type G struct{ A, B int }
	type Empty struct{}
	type Nested struct {
		A int
		G *G `asn1:"group"`
	}
	type Embedded struct {
		G *G `asn1:"group"`
	}
	tests := map[string]any{
		"NotPointer": struct {
			asn1.Extensible
			G G `asn1:"group"`
		}{},
		"PointerToNonStruct": struct {
			asn1.Extensible
			G *int `asn1:"group"`
		}{},
		"Root": struct {
			G *G `asn1:"group"`
			asn1.Extensible
		}{},
		"AfterSecondMarker": struct {
			_ asn1.Extensible
			_ asn1.Extensible
			G *G `asn1:"group"`
		}{},
		"Nested": struct {
			asn1.Extensible
			G *Nested `asn1:"group"`
		}{},
		"InEmbeddedStruct": struct {
			asn1.Extensible
			Embedded
		}{},
		"Empty": struct {
			asn1.Extensible
			G *Empty `asn1:"group"`
		}{},
		"OtherOption": struct {
			asn1.Extensible
			G *G `asn1:"group,optional"`
		}{},
	}
	for name, v := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := fields.Struct[asn1.Tag](reflect.TypeOf(v)); err == nil {
				t.Errorf("fields.Struct[asn1.Tag]() error = nil, want error")
			}
		})
	}
}

func TestStruct_GroupLayout(t *testing.T) {
	t.Parallel()
	type G struct{ A, B int }
	layout, err := fields.Struct[asn1.Tag](reflect.TypeFor[struct {
		_ asn1.Extensible
		G *G `asn1:"group"`
		C int
		_ asn1.Extensible
		D int
	}]())
	if err != nil {
		t.Fatalf("fields.Struct[asn1.Tag]() error = %v", err)
	}
	if !layout.Extensible {
		t.Error("layout.Extensible = false, want true")
	}
	if len(layout.Fields) != 4 {
		t.Fatalf("len(layout.Fields) = %d, want 4", len(layout.Fields))
	}
	if f := layout.Fields[0]; f.Name != "A" || f.Extension != 1 || f.GroupDepth != 1 || !slices.Equal(f.Index, []int{1, 0}) {
		t.Errorf("Fields[0] = %+v, want A in group 1 depth 1 index [1 0]", f)
	}
	if f := layout.Fields[1]; f.Name != "B" || f.Extension != 1 || f.GroupDepth != 1 || !slices.Equal(f.Index, []int{1, 1}) {
		t.Errorf("Fields[1] = %+v, want B in group 1 depth 1 index [1 1]", f)
	}
	if f := layout.Fields[2]; f.Name != "C" || f.Extension != int(asn1.ExtensionAddition) || f.GroupDepth != 0 {
		t.Errorf("Fields[2] = %+v, want C standalone addition", f)
	}
	if f := layout.Fields[3]; f.Name != "D" || f.Extension != int(asn1.ExtensionRoot2) || f.GroupDepth != 0 {
		t.Errorf("Fields[3] = %+v, want D root2", f)
	}
}

func TestStruct_Inline(t *testing.T) {
	t.Parallel()
	type Ext struct {
		A int
		asn1.Extensible
	}
	type G struct{ A int }
	type WithGroup struct {
		G *G `asn1:"group"`
	}
	tests := map[string]any{
		"NotStruct": struct {
			A int `asn1:"inline"`
		}{},
		"PointerToPointer": struct {
			A **struct{ B int } `asn1:"inline"`
		}{},
		"Extensible": struct {
			A asn1.Extensible `asn1:"inline"`
		}{},
		"OtherOption": struct {
			A struct{ B int } `asn1:"inline,optional"`
		}{},
		"Tag": struct {
			A struct{ B int } `asn1:"inline,tag:1"`
		}{},
		"ExtensionMarker": struct {
			A Ext `asn1:"inline"`
		}{},
		"Group": struct {
			asn1.Extensible
			A WithGroup `asn1:"inline"`
		}{},
	}
	for name, v := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := fields.Struct[asn1.Tag](reflect.TypeOf(v)); err == nil {
				t.Errorf("fields.Struct[asn1.Tag]() error = nil, want error")
			}
		})
	}
}

func TestStruct_Cycle(t *testing.T) {
	t.Parallel()
	type A struct {
		X int
		*A
	}
	type B struct{ *A }
	for name, v := range map[string]any{"Direct": A{}, "Indirect": B{}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := fields.Struct[asn1.Tag](reflect.TypeOf(v)); err == nil || !strings.Contains(err.Error(), "cycle") {
				t.Errorf("fields.Struct[asn1.Tag]() error = %v, want cycle error", err)
			}
		})
	}
}

func TestStruct_Unexported(t *testing.T) {
	t.Parallel()
	type embedded struct{ A int }
	tests := map[string]struct {
		value any
		want  int // number of fs, -1 for an error
	}{
		"NoTag": {struct {
			a int
			B int
		}{}, 1},
		"Ignored": {struct {
			a int `asn1:"-"`
			B int
		}{}, 1},
		"Tag": {struct {
			a int `asn1:"optional"`
			B int
		}{}, -1},
		"EmptyTag": {struct {
			a int `asn1:""`
			B int
		}{}, -1},
		"Embedded": {struct {
			embedded
			B int
		}{}, 2},
		"EmbeddedIgnored": {struct {
			embedded `asn1:"-"`
			B        int
		}{}, 1},
		"EmbeddedTag": {struct {
			embedded `asn1:"tag:1"`
			B        int
		}{}, -1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			layout, err := fields.Struct[asn1.Tag](reflect.TypeOf(tt.value))
			if tt.want < 0 {
				if err == nil {
					t.Errorf("fields.Struct[asn1.Tag]() returned no error")
				}
				return
			}
			if err != nil || len(layout.Fields) != tt.want {
				t.Errorf("fields.Struct[asn1.Tag]() = (%d fs, %v), want (%d fs, nil)", len(layout.Fields), err, tt.want)
			}
		})
	}
}

func TestByIndexAndLookup(t *testing.T) {
	t.Parallel()
	type Sub struct{ Y int }
	type Group struct {
		*Sub
		X int
	}
	type unexported struct{ Z int }
	type S struct {
		*Sub
		asn1.Extensible
		G *Group `asn1:"group"`
	}
	type BadUnexported struct {
		*unexported
	}

	var s S
	// Nil embedded pointer errors when alloc=false, allocates when alloc=true.
	if _, err := fields.ByIndex(reflect.ValueOf(s), []int{0, 0}, false); err == nil {
		t.Error("ByIndex(alloc=false) on nil embedded pointer succeeded, want error")
	}
	fv, err := fields.ByIndex(reflect.ValueOf(&s).Elem(), []int{0, 0}, true)
	if err != nil || s.Sub == nil {
		t.Fatalf("ByIndex(alloc=true) error = %v", err)
	}
	fv.SetInt(7)
	if s.Y != 7 {
		t.Errorf("s.Y = %d, want 7", s.Y)
	}

	// Unexported embedded pointer cannot be allocated.
	var bu BadUnexported
	if _, err := fields.ByIndex(reflect.ValueOf(&bu).Elem(), []int{0, 0}, true); err == nil {
		t.Error("ByIndex(alloc=true) on unexported embedded pointer succeeded, want error")
	}

	// Lookup returns an invalid reflect.Value for a nil group pointer at groupDepth,
	// and an error for a nil embedded pointer inside a non-nil group.
	if gfv, err := fields.Lookup(reflect.ValueOf(s), []int{2, 0, 0}, 1); err != nil || gfv.IsValid() {
		t.Errorf("Lookup nil group = (%v, %v), want (invalid, nil)", gfv, err)
	}
	s.G = &Group{X: 9}
	if gfv, err := fields.Lookup(reflect.ValueOf(s), []int{2, 0, 0}, 1); err == nil || gfv.IsValid() {
		t.Errorf("Lookup nil embedded inside group = (%v, %v), want (invalid, err)", gfv, err)
	}
	gfv, err := fields.Lookup(reflect.ValueOf(s), []int{2, 1}, 1)
	if err != nil || !gfv.IsValid() || gfv.Int() != 9 {
		t.Errorf("Lookup present group field = (%v, %v), want (9, nil)", gfv, err)
	}
}
