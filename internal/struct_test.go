// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package internal

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"codello.dev/asn1"
)

func TestStructFields(t *testing.T) {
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
			}{}, 5,
		},
		"Group": {
			struct {
				A int
				_ asn1.Extensible
				G *Embedded `asn1:"group"`
				_ asn1.Extensible
				C int
			}{}, 7,
		},
		"EmbeddedGroup": {
			struct {
				A int
				asn1.Extensible
				*Embedded `asn1:"group"`
			}{}, 5,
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
			fields, err := StructFields(reflect.TypeOf(tt.value))
			if err != nil {
				t.Fatalf("StructFields() returned an unexpected error: %q", err)
			}
			if got := len(fields); got != tt.want {
				t.Errorf("len(StructFields()) = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStructFields_Index(t *testing.T) {
	t.Parallel()
	type Embedded struct{ A, B int }
	type outer struct {
		X string
		Embedded
	}
	v := reflect.ValueOf(outer{"x", Embedded{1, 2}})
	fields, err := StructFields(v.Type())
	if err != nil {
		t.Fatalf("StructFields() returned an unexpected error: %q", err)
	}
	var got []any
	for _, f := range fields {
		got = append(got, v.FieldByIndex(f.Index).Interface())
	}
	if want := []any{"x", 1, 2}; !reflect.DeepEqual(got, want) {
		t.Errorf("fields = %v, want %v", got, want)
	}
}

func TestParseFieldParameters(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		str  string
		want FieldParameters
	}{
		"Empty":       {"", FieldParameters{}},
		"Ignore":      {"-", FieldParameters{Ignore: true}},
		"Tag":         {"tag:5", FieldParameters{Tag: asn1.ClassContextSpecific | 5}},
		"MaxTag":      {"tag:16383", FieldParameters{Tag: asn1.ClassContextSpecific | asn1.MaxTag}},
		"ClassBefore": {"application,tag:5", FieldParameters{Tag: asn1.ClassApplication | 5}},
		"ClassAfter":  {"tag:5,private", FieldParameters{Tag: asn1.ClassPrivate | 5}},
		"Universal":   {"universal,tag:16", FieldParameters{Tag: asn1.ClassUniversal | 16}},
		"Explicit":    {"explicit,tag:0", FieldParameters{Tag: asn1.ClassContextSpecific, Explicit: true}},
		"All": {"tag:1,explicit,optional,omitzero,nullable", FieldParameters{
			Tag: asn1.ClassContextSpecific | 1, Explicit: true, Optional: true, OmitZero: true, Nullable: true}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseFieldParameters(tt.str)
			if err != nil {
				t.Fatalf("ParseFieldParameters(%q) returned an unexpected error: %q", tt.str, err)
			}
			if got != tt.want {
				t.Errorf("ParseFieldParameters(%q) = %+v, want %+v", tt.str, got, tt.want)
			}
		})
	}
}

func TestParseFieldParameters_Errors(t *testing.T) {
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
		"NullableImplicit": {"tag:0,nullable", "nullable with implicit tag"},
		"IgnoreWithOthers": {"-,optional", `option "-"`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseFieldParameters(tt.str)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("ParseFieldParameters(%q) error = %v, want %q", tt.str, err, tt.want)
			}
		})
	}
}

func TestStructFields_Error(t *testing.T) {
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
		"EmbeddedNullable": struct {
			A `asn1:"nullable"`
		}{},
		"Extensible": struct {
			B int
			A asn1.Extensible `asn1:"omitzero"`
		}{},
	}
	for name, v := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := StructFields(reflect.TypeOf(v)); err == nil || !strings.Contains(err.Error(), "struct field A") {
				t.Errorf("StructFields() error = %v, want error for struct field A", err)
			}
		})
	}
}

func TestStructFields_ExtensionMarkers(t *testing.T) {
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
			if _, err := StructFields(reflect.TypeOf(v)); err == nil {
				t.Errorf("StructFields() error = nil, want error")
			}
		})
	}
}

func TestStructFields_Group(t *testing.T) {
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
			if _, err := StructFields(reflect.TypeOf(v)); err == nil {
				t.Errorf("StructFields() error = nil, want error")
			}
		})
	}
}

func TestStructFields_GroupLen(t *testing.T) {
	t.Parallel()
	type G struct{ A, B int }
	fields, err := StructFields(reflect.TypeFor[struct {
		_ asn1.Extensible
		G *G `asn1:"group"`
		C int
	}]())
	if err != nil {
		t.Fatalf("StructFields() error = %v", err)
	}
	if g := fields[1]; !g.Params.Group || g.GroupLen != 2 {
		t.Errorf("StructFields()[1] = %+v, want group with Len 2", g)
	}
	if got, want := fields[3].Index, []int{1, 1}; !slices.Equal(got, want) {
		t.Errorf("StructFields()[3].Index = %v, want %v", got, want)
	}
}

func TestStructFields_Inline(t *testing.T) {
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
			if _, err := StructFields(reflect.TypeOf(v)); err == nil {
				t.Errorf("StructFields() error = nil, want error")
			}
		})
	}
}

func TestStructFields_Cycle(t *testing.T) {
	t.Parallel()
	type A struct {
		X int
		*A
	}
	type B struct{ *A }
	for name, v := range map[string]any{"Direct": A{}, "Indirect": B{}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := StructFields(reflect.TypeOf(v)); err == nil || !strings.Contains(err.Error(), "cycle") {
				t.Errorf("StructFields() error = %v, want cycle error", err)
			}
		})
	}
}

func TestStructFields_Unexported(t *testing.T) {
	t.Parallel()
	type embedded struct{ A int }
	tests := map[string]struct {
		value any
		want  int // number of fields, -1 for an error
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
			fields, err := StructFields(reflect.TypeOf(tt.value))
			if tt.want < 0 {
				if err == nil {
					t.Errorf("StructFields() returned no error")
				}
				return
			}
			if err != nil || len(fields) != tt.want {
				t.Errorf("StructFields() = (%d fields, %v), want (%d fields, nil)", len(fields), err, tt.want)
			}
		})
	}
}
