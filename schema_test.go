// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"slices"
	"strings"
	"testing"

	"codello.dev/asn1"
)

const (
	app0 = asn1.ClassApplication | 0
	ctx1 = asn1.ClassContextSpecific | 1
	ctx2 = asn1.ClassContextSpecific | 2
)

type plain struct{ A int }

func TestBuiltin(t *testing.T) {
	t.Parallel()
	if asn1.Builtin(0).IsValid() {
		t.Error("Builtin(0).IsValid() = true, want false")
	}
	if got := asn1.Builtin(0).Tag(); got != 0 {
		t.Errorf("Builtin(0).Tag() = %v, want 0", got)
	}
	if got := asn1.Builtin(255).String(); got != "Builtin(255)" {
		t.Errorf("Builtin(255).String() = %q, want %q", got, "Builtin(255)")
	}
	tests := []struct {
		b    asn1.Builtin
		tag  asn1.Tag
		name string
	}{
		{asn1.BuiltinBoolean, asn1.TagBoolean, "BOOLEAN"},
		{asn1.BuiltinSequence, asn1.TagSequence, "SEQUENCE"},
		{asn1.BuiltinSequenceOf, asn1.TagSequence, "SEQUENCE OF"},
		{asn1.BuiltinSet, asn1.TagSet, "SET"},
		{asn1.BuiltinSetOf, asn1.TagSet, "SET OF"},
		{asn1.BuiltinUTCTime, asn1.TagUTCTime, "UTCTime"},
		{asn1.BuiltinChoice, 0, "CHOICE"},
		{asn1.BuiltinOpen, 0, "open type"},
	}
	for _, tt := range tests {
		if !tt.b.IsValid() {
			t.Errorf("%v.IsValid() = false, want true", tt.b)
		}
		if tt.b.Tag() != tt.tag {
			t.Errorf("%v.Tag() = %v, want %v", tt.b, tt.b.Tag(), tt.tag)
		}
		if tt.b.String() != tt.name {
			t.Errorf("%v.String() = %q, want %q", tt.b, tt.b.String(), tt.name)
		}
	}
}

func TestTagging(t *testing.T) {
	t.Parallel()
	tests := []struct {
		t    asn1.Tagging
		want string
	}{
		{asn1.Tagging{Tag: ctx1}, "[1] IMPLICIT"},
		{asn1.Tagging{Tag: ctx1, Explicit: true}, "[1] EXPLICIT"},
		{asn1.Tagging{Tag: app0}, "[APPLICATION 0] IMPLICIT"},
	}
	for _, tt := range tests {
		if got := tt.t.String(); got != tt.want {
			t.Errorf("%#v.String() = %q, want %q", tt.t, got, tt.want)
		}
	}
}

func TestSchema_With(t *testing.T) {
	t.Parallel()
	base := &asn1.Schema{Builtin: asn1.BuiltinIA5String}
	open := &asn1.Schema{Builtin: asn1.BuiltinOpen}
	imp1 := asn1.Tagging{Tag: ctx1}
	exp1 := asn1.Tagging{Tag: ctx1, Explicit: true}
	imp2 := asn1.Tagging{Tag: ctx2}
	exp2 := asn1.Tagging{Tag: ctx2, Explicit: true}
	tests := map[string]struct {
		got  *asn1.Schema
		want []asn1.Tagging
	}{
		"None":            {base.With(), nil},
		"Implicit":        {base.With(asn1.Implicit(ctx1)), []asn1.Tagging{imp1}},
		"Explicit":        {base.With(asn1.Explicit(ctx1)), []asn1.Tagging{exp1}},
		"ImplicitOnto":    {base.With(asn1.Explicit(ctx1)).With(asn1.Implicit(ctx2)), []asn1.Tagging{imp2, exp1}},
		"ExplicitOnto":    {base.With(asn1.Implicit(ctx1)).With(asn1.Explicit(ctx2)), []asn1.Tagging{exp2, imp1}},
		"Sequential":      {base.With(asn1.Explicit(ctx1), asn1.Implicit(ctx2)), []asn1.Tagging{imp2, exp1}},
		"SequentialStack": {base.With(asn1.Implicit(ctx1), asn1.Explicit(ctx2)), []asn1.Tagging{exp2, imp1}},
		"ExplicitOnOpen":  {open.With(asn1.Explicit(ctx1)), []asn1.Tagging{exp1}},
		"ImplicitOnOpen2": {open.With(asn1.Explicit(ctx1), asn1.Implicit(ctx2)), []asn1.Tagging{imp2, exp1}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !slices.Equal(tt.got.Taggings, tt.want) {
				t.Errorf("With() taggings = %v, want %v", tt.got.Taggings, tt.want)
			}
		})
	}
	if len(base.Taggings) != 0 {
		t.Errorf("With() modified its receiver: %v", base.Taggings)
	}
	var nilSchema *asn1.Schema
	if got := nilSchema.Tag(); got != 0 {
		t.Errorf("(*Schema)(nil).Tag() = %v, want 0", got)
	}
	for name, f := range map[string]func(){
		"Nil":             func() { nilSchema.With(asn1.Explicit(ctx1)) },
		"ComponentSchema": func() { asn1.ComponentSchema[int]().With(asn1.Explicit(ctx1)) },
		"ImplicitOnOpen":  func() { open.With(asn1.Implicit(ctx1)) },
		"ComponentOpen":   func() { (asn1.Component{Schema: open}).With(asn1.Implicit(ctx1)) },
		"Derive":          func() { asn1.ReflectSchema[chan int]() },
		"DeriveOpt":       func() { asn1.ReflectSchema[any](asn1.Implicit(ctx1)) },
		"DeriveTag": func() {
			asn1.ReflectSchema[struct {
				A int `asn1:"bad"`
			}]()
		},
	} {
		t.Run("Panic/"+name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			f()
		})
	}
}

func TestComponent_With(t *testing.T) {
	t.Parallel()
	base := asn1.Component{Name: "x", Schema: &asn1.Schema{Builtin: asn1.BuiltinIA5String}}
	got := base.With(asn1.Implicit(ctx1), asn1.Explicit(ctx2))
	want := []asn1.Tagging{{Tag: ctx2, Explicit: true}, {Tag: ctx1}}
	if !slices.Equal(got.Taggings, want) {
		t.Errorf("Component.With() taggings = %v, want %v", got.Taggings, want)
	}
	if len(base.Taggings) != 0 {
		t.Errorf("Component.With() modified its receiver: %v", base.Taggings)
	}
}

func TestSchema_Validate(t *testing.T) {
	t.Parallel()
	intSchema := &asn1.Schema{Builtin: asn1.BuiltinInteger}

	// Valid cyclic pure-data schema (no reflection).
	cyclic := &asn1.Schema{Builtin: asn1.BuiltinSequence}
	cyclic.Components = []asn1.Component{{Name: "next", Schema: cyclic, Optional: true}}
	if err := cyclic.Validate(); err != nil {
		t.Errorf("cyclic.Validate() error = %v", err)
	}

	// Valid extensible CHOICE with an extension addition group (X.680 29.1).
	choiceWithGroup := &asn1.Schema{
		Builtin:    asn1.BuiltinChoice,
		Extensible: true,
		Components: []asn1.Component{
			{Name: "a", Schema: intSchema},
		},
		Extensions: []asn1.Component{
			{Name: "b", Schema: intSchema, ExtensionGroup: 1},
		},
	}
	if err := choiceWithGroup.Validate(); err != nil {
		t.Errorf("choiceWithGroup.Validate() error = %v", err)
	}

	// Valid extensible SEQUENCE with all three sections and a group.
	seqFull := &asn1.Schema{
		Builtin:    asn1.BuiltinSequence,
		Extensible: true,
		Components: []asn1.Component{{Name: "a", Schema: intSchema}},
		Extensions: []asn1.Component{
			{Name: "b", Schema: intSchema},
			{Name: "g1", Schema: intSchema, ExtensionGroup: 1},
			{Name: "g2", Schema: intSchema, ExtensionGroup: 1},
		},
		Components2: []asn1.Component{{Name: "c", Schema: intSchema}},
	}
	if err := seqFull.Validate(); err != nil {
		t.Errorf("seqFull.Validate() error = %v", err)
	}

	tests := map[string]struct {
		s    *asn1.Schema
		want string
	}{
		"Nil":         {nil, "nil schema"},
		"Zero":        {&asn1.Schema{}, "invalid built-in type"},
		"ReservedTag": {&asn1.Schema{Builtin: asn1.BuiltinInteger, Taggings: []asn1.Tagging{{Tag: asn1.TagReserved}}}, "reserved tag"},
		"Extensible":  {&asn1.Schema{Builtin: asn1.BuiltinInteger, Extensible: true}, "extensible schema"},
		"NamedNums":   {&asn1.Schema{Builtin: asn1.BuiltinBoolean, NamedNumbers: []asn1.NamedNumber{{Name: "a"}}}, "named numbers"},
		"NamedExt": {&asn1.Schema{
			Builtin:      asn1.BuiltinInteger,
			NamedNumbers: []asn1.NamedNumber{{Name: "a", Extension: true}},
		}, "extensible ENUMERATED"},
		"ElemOptional": {&asn1.Schema{
			Builtin: asn1.BuiltinSequenceOf,
			Elem:    &asn1.Component{Schema: intSchema, Optional: true},
		}, "element cannot be optional"},
		"ElemExtGroup": {&asn1.Schema{
			Builtin: asn1.BuiltinSequenceOf,
			Elem:    &asn1.Component{Schema: intSchema, ExtensionGroup: 1},
		}, "element cannot be optional"},
		"UnresolvedRef":  {asn1.ComponentSchema[int](), "unresolved reference"},
		"UnresolvedComp": {asn1.ReflectSchema[plain](), "unresolved reference"},
		"UnresolvedExt": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Extensions: []asn1.Component{{Name: "a", Schema: asn1.ComponentSchema[int]()}},
		}, "unresolved reference"},
		"UnresolvedComp2": {&asn1.Schema{
			Builtin:     asn1.BuiltinSequence,
			Extensible:  true,
			Components2: []asn1.Component{{Name: "a", Schema: asn1.ComponentSchema[int]()}},
		}, "unresolved reference"},
		"UnresolvedElem": {asn1.ReflectSchema[[]int](), "unresolved reference"},
		"ExtNotComponent": {&asn1.Schema{
			Builtin:    asn1.BuiltinInteger,
			Extensions: []asn1.Component{{Name: "a", Schema: intSchema}},
		}, "schema has extension additions"},
		"AddNoMarker": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensions: []asn1.Component{{Name: "a", Schema: intSchema}},
		}, "non-extensible"},
		"Root2NoMarker": {&asn1.Schema{
			Builtin:     asn1.BuiltinSequence,
			Components2: []asn1.Component{{Name: "a", Schema: intSchema}},
		}, "non-extensible"},
		"ChoiceNoRoot": {&asn1.Schema{
			Builtin:    asn1.BuiltinChoice,
			Extensible: true,
			Extensions: []asn1.Component{{Name: "a", Schema: intSchema}},
		}, "CHOICE schema has no root alternatives"},
		"ChoiceRoot2": {&asn1.Schema{
			Builtin:     asn1.BuiltinChoice,
			Extensible:  true,
			Components:  []asn1.Component{{Name: "a", Schema: intSchema}},
			Components2: []asn1.Component{{Name: "b", Schema: intSchema}},
		}, "root components after extension marker"},
		"RootExtGroup": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Components: []asn1.Component{{Name: "a", Schema: intSchema, ExtensionGroup: 1}},
		}, "extension group is only valid in Extensions"},
		"Root2ExtGroup": {&asn1.Schema{
			Builtin:     asn1.BuiltinSequence,
			Extensible:  true,
			Components2: []asn1.Component{{Name: "a", Schema: intSchema, ExtensionGroup: 1}},
		}, "extension group is only valid in Extensions"},
		"NegExtGroup": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Extensions: []asn1.Component{{Name: "a", Schema: intSchema, ExtensionGroup: -1}},
		}, "invalid extension group"},
		"NonContigGroup": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Extensions: []asn1.Component{
				{Name: "g1", Schema: intSchema, ExtensionGroup: 1},
				{Name: "mid", Schema: intSchema},
				{Name: "g2", Schema: intSchema, ExtensionGroup: 1},
			},
		}, "not contiguous"},
		"ChoiceOptional": {&asn1.Schema{
			Builtin:    asn1.BuiltinChoice,
			Components: []asn1.Component{{Name: "a", Schema: intSchema, Optional: true}},
		}, "CHOICE alternative cannot be optional"},
		"ChoiceExtOptional": {&asn1.Schema{
			Builtin:    asn1.BuiltinChoice,
			Extensible: true,
			Components: []asn1.Component{{Name: "a", Schema: intSchema}},
			Extensions: []asn1.Component{{Name: "b", Schema: intSchema, Optional: true}},
		}, "CHOICE alternative cannot be optional"},
		"OptionalAndDefault": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Components: []asn1.Component{{Name: "a", Schema: intSchema, Optional: true, Default: 1}},
		}, "cannot be both optional and have a default"},
		"Root2OptionalAndDefault": {&asn1.Schema{
			Builtin:     asn1.BuiltinSequence,
			Extensible:  true,
			Components2: []asn1.Component{{Name: "a", Schema: intSchema, Optional: true, Default: 1}},
		}, "cannot be both optional and have a default"},
		"ImplicitOpen": {&asn1.Schema{
			Builtin:  asn1.BuiltinOpen,
			Taggings: []asn1.Tagging{{Tag: ctx1}},
		}, "IMPLICIT tag for an untagged CHOICE or open type"},
		"ImplicitChoice": {&asn1.Schema{
			Builtin:    asn1.BuiltinChoice,
			Taggings:   []asn1.Tagging{{Tag: ctx1}},
			Components: []asn1.Component{{Name: "a", Schema: intSchema}},
		}, "IMPLICIT tag for an untagged CHOICE or open type"},
		"ImplicitCompOpen": {&asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{{
				Name:     "a",
				Taggings: []asn1.Tagging{{Tag: ctx1}},
				Schema:   &asn1.Schema{Builtin: asn1.BuiltinOpen},
			}},
		}, "IMPLICIT tag for an untagged CHOICE or open type"},
		"ImplicitElemOpen": {&asn1.Schema{
			Builtin: asn1.BuiltinSequenceOf,
			Elem: &asn1.Component{
				Taggings: []asn1.Tagging{{Tag: ctx1}},
				Schema:   &asn1.Schema{Builtin: asn1.BuiltinOpen},
			},
		}, "IMPLICIT tag for an untagged CHOICE or open type"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := tt.s.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate() error = %v, want %q", err, tt.want)
			}
		})
	}
}
