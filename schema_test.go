// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"iter"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"codello.dev/asn1"
)

const (
	app0 = asn1.ClassApplication | 0
	ctx1 = asn1.ClassContextSpecific | 1
	ctx2 = asn1.ClassContextSpecific | 2
)

type (
	dnsName  string // [2] IMPLICIT IA5String
	bindReq  struct{ Version int }
	myTime   struct{ time.Time } // [1] EXPLICIT UTCTime
	stacked  string              // [1] EXPLICIT [2] IMPLICIT IA5String
	replaced struct{ A int }     // a struct that is not a SEQUENCE
	color    int
	plain    struct{ A int }
	byteEnum uint8
	taggedOf []dnsName // SET OF [1] IMPLICIT dnsName
)

func (dnsName) ASN1Schema() *asn1.Schema {
	return (&asn1.Schema{Builtin: asn1.BuiltinIA5String}).With(asn1.Implicit(ctx2))
}

func (bindReq) ASN1Schema() *asn1.Schema {
	return asn1.ReflectSchema[bindReq](asn1.Implicit(app0))
}

func (myTime) ASN1Schema() *asn1.Schema {
	return (&asn1.Schema{Builtin: asn1.BuiltinUTCTime}).With(asn1.Explicit(ctx1))
}

func (stacked) ASN1Schema() *asn1.Schema {
	return dnsName("").ASN1Schema().With(asn1.Explicit(ctx1))
}

func (replaced) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Name: "Other", Builtin: asn1.BuiltinOctetString}
}

func (color) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:    asn1.BuiltinEnumerated,
		Extensible: true,
		NamedNumbers: []asn1.NamedNumber{
			{Name: "red"},
			{Name: "blue", Value: 1, Extension: true},
		},
	}
}

func (taggedOf) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSetOf,
		Elem:    new(asn1.Component{Schema: asn1.ComponentSchema[dnsName]()}.With(asn1.Implicit(ctx1))),
	}
}

// schemaFor returns the schema of T.
func schemaFor[T any](t *testing.T) *asn1.Schema {
	t.Helper()
	s, err := asn1.SchemaFor[T]()
	if err != nil {
		t.Fatalf("SchemaFor[%s]() error = %v", reflect.TypeFor[T](), err)
	}
	return s
}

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

func TestExtension(t *testing.T) {
	t.Parallel()
	if !asn1.ExtensionRoot.IsValid() || asn1.ExtensionRoot.IsAddition() || asn1.ExtensionRoot.IsGroup() {
		t.Error("ExtensionRoot should be valid and neither addition nor group")
	}
	if !asn1.ExtensionRoot2.IsValid() || asn1.ExtensionRoot2.IsAddition() || asn1.ExtensionRoot2.IsGroup() {
		t.Error("ExtensionRoot2 should be valid and neither addition nor group")
	}
	if !asn1.ExtensionAddition.IsValid() || !asn1.ExtensionAddition.IsAddition() || asn1.ExtensionAddition.IsGroup() {
		t.Error("ExtensionAddition should be valid addition and not group")
	}
	if g := asn1.Extension(1); !g.IsValid() || !g.IsAddition() || !g.IsGroup() {
		t.Error("Extension(1) should be valid, addition, and group")
	}
	if bad := asn1.Extension(-3); bad.IsValid() || bad.IsAddition() || bad.IsGroup() {
		t.Error("Extension(-3) should be invalid")
	}
}

func TestSchemaFor(t *testing.T) {
	t.Parallel()
	type test struct {
		s       *asn1.Schema
		builtin asn1.Builtin
		tags    []asn1.Tag
	}
	check := func(s *asn1.Schema, b asn1.Builtin, tags ...asn1.Tag) test { return test{s, b, tags} }
	tests := map[string]test{
		"Bool":           check(schemaFor[bool](t), asn1.BuiltinBoolean, asn1.TagBoolean),
		"Int":            check(schemaFor[int](t), asn1.BuiltinInteger, asn1.TagInteger),
		"BigInt":         check(schemaFor[*big.Int](t), asn1.BuiltinInteger, asn1.TagInteger),
		"DefinedInt":     check(schemaFor[reflect.Kind](t), asn1.BuiltinEnumerated, asn1.TagEnumerated),
		"String":         check(schemaFor[string](t), asn1.BuiltinUTF8String, asn1.TagUTF8String),
		"Bytes":          check(schemaFor[[]byte](t), asn1.BuiltinOctetString, asn1.TagOctetString),
		"ByteEnumSlice":  check(schemaFor[[]byteEnum](t), asn1.BuiltinSequenceOf, asn1.TagSequence),
		"Time":           check(schemaFor[time.Time](t), asn1.BuiltinTime, asn1.TagTime),
		"Pointer":        check(schemaFor[**int](t), asn1.BuiltinInteger, asn1.TagInteger),
		"Interface":      check(schemaFor[any](t), asn1.BuiltinOpen),
		"Slice":          check(schemaFor[[]int](t), asn1.BuiltinSequenceOf, asn1.TagSequence),
		"Seq":            check(schemaFor[iter.Seq[int]](t), asn1.BuiltinSequenceOf, asn1.TagSequence),
		"Struct":         check(schemaFor[plain](t), asn1.BuiltinSequence, asn1.TagSequence),
		"UTCTime":        check(schemaFor[asn1.UTCTime](t), asn1.BuiltinUTCTime, asn1.TagUTCTime),
		"SetOf":          check(schemaFor[asn1.SetOf[int]](t), asn1.BuiltinSetOf, asn1.TagSet),
		"SetOfByte":      check(schemaFor[asn1.SetOf[byte]](t), asn1.BuiltinSetOf, asn1.TagSet),
		"Implicit":       check(schemaFor[dnsName](t), asn1.BuiltinIA5String, ctx2),
		"ImplicitStruct": check(schemaFor[bindReq](t), asn1.BuiltinSequence, app0),
		"Explicit":       check(schemaFor[myTime](t), asn1.BuiltinUTCTime, ctx1, asn1.TagUTCTime),
		"Stacked":        check(schemaFor[stacked](t), asn1.BuiltinIA5String, ctx1, ctx2),
		"Replaced":       check(schemaFor[replaced](t), asn1.BuiltinOctetString, asn1.TagOctetString),
		"Enumerated":     check(schemaFor[color](t), asn1.BuiltinEnumerated, asn1.TagEnumerated),
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.s.Builtin != tt.builtin || !slices.Equal(tt.s.Tags(), tt.tags) {
				t.Errorf("schema = %v %v, want %v %v", tt.s.Builtin, tt.s.Tags(), tt.builtin, tt.tags)
			}
			var wantTag asn1.Tag
			if len(tt.tags) > 0 {
				wantTag = tt.tags[0]
			}
			if got := tt.s.Tag(); got != wantTag {
				t.Errorf("Tag() = %v, want %v", got, wantTag)
			}
		})
	}
}

// TestSchemaFor_Level tests the fields of a schema that are not the type or the
// tags.
func TestSchemaFor_Level(t *testing.T) {
	t.Parallel()
	if s := schemaFor[replaced](t); s.Name != "Other" || len(s.Components) != 0 {
		t.Errorf("schema of replaced = %+v, want the name Other and no components", s)
	}
	if s := schemaFor[bindReq](t); s.Name != "bindReq" || len(s.Components) != 1 {
		t.Errorf("schema of bindReq = %+v, want the name bindReq and 1 component", s)
	}
	if s := schemaFor[int](t); s.Name != "" {
		t.Errorf("schema of int has the name %q", s.Name)
	}
	if s := schemaFor[color](t); !s.Extensible || len(s.NamedNumbers) != 2 || !s.NamedNumbers[1].Extension {
		t.Errorf("schema of color = %+v, want 2 items and an extension marker", s)
	}
	if a, b := schemaFor[bindReq](t), schemaFor[*bindReq](t); a != b {
		t.Error("SchemaFor() returns different schemas for a type and its pointer type")
	}
	for name, s := range map[string]*asn1.Schema{"Slice": schemaFor[[]dnsName](t), "SetOf": schemaFor[asn1.SetOf[dnsName]](t)} {
		if s.Elem == nil || s.Elem.Schema != schemaFor[dnsName](t) || !slices.Equal(s.Elem.Tags(), []asn1.Tag{ctx2}) {
			t.Errorf("%s: element = %+v, want the schema of dnsName", name, s.Elem)
		}
	}
	if s := schemaFor[asn1.SetOf[byte]](t); s.Elem == nil || s.Elem.Schema != schemaFor[byte](t) {
		t.Errorf("SetOf[byte]: element = %+v, want schema of byte", s.Elem)
	}
	if s := schemaFor[taggedOf](t); s.Elem == nil || s.Elem.Schema != schemaFor[dnsName](t) || !slices.Equal(s.Elem.Tags(), []asn1.Tag{ctx1}) {
		t.Errorf("taggedOf: element = %+v, want dnsName with tag [1]", s.Elem)
	}
}

func TestSchemaFor_Components(t *testing.T) {
	t.Parallel()
	type group struct{ G1, G2 int }
	type T struct {
		Plain    int
		Implicit dnsName `asn1:"tag:1"`
		Explicit dnsName `asn1:"explicit,tag:1"`
		Onto     myTime  `asn1:"tag:2"`
		Open     any     `asn1:"explicit,tag:1"`
		Untagged myTime
		Optional *int `asn1:"optional"`
		_        asn1.Extensible
		Added    int
		Group    *group `asn1:"group"`
		_        asn1.Extensible
		Root     int
		skipped  int //nolint:unused // tests that unexported fields are not components
	}
	want := []struct {
		c       asn1.Component
		encoded []asn1.Tag
	}{
		{asn1.Component{Name: "Plain", Schema: schemaFor[int](t)}, []asn1.Tag{asn1.TagInteger}},
		{asn1.Component{Name: "Implicit", Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: schemaFor[dnsName](t)}, []asn1.Tag{ctx1}},
		{asn1.Component{Name: "Explicit", Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}, Schema: schemaFor[dnsName](t)}, []asn1.Tag{ctx1, ctx2}},
		{asn1.Component{Name: "Onto", Taggings: []asn1.Tagging{{Tag: ctx2}}, Schema: schemaFor[myTime](t)}, []asn1.Tag{ctx2, asn1.TagUTCTime}},
		{asn1.Component{Name: "Open", Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}, Schema: schemaFor[any](t)}, []asn1.Tag{ctx1}},
		{asn1.Component{Name: "Untagged", Schema: schemaFor[myTime](t)}, []asn1.Tag{ctx1, asn1.TagUTCTime}},
		{asn1.Component{Name: "Optional", Schema: schemaFor[int](t), Optional: true}, []asn1.Tag{asn1.TagInteger}},
		{asn1.Component{Name: "Added", Schema: schemaFor[int](t), Extension: asn1.ExtensionAddition}, []asn1.Tag{asn1.TagInteger}},
		{asn1.Component{Name: "G1", Schema: schemaFor[int](t), Extension: 1}, []asn1.Tag{asn1.TagInteger}},
		{asn1.Component{Name: "G2", Schema: schemaFor[int](t), Extension: 1}, []asn1.Tag{asn1.TagInteger}},
		{asn1.Component{Name: "Root", Schema: schemaFor[int](t), Extension: asn1.ExtensionRoot2}, []asn1.Tag{asn1.TagInteger}},
	}
	s := schemaFor[T](t)
	if !s.Extensible {
		t.Error("schema is not extensible")
	}
	if len(s.Components) != len(want) {
		t.Fatalf("schema has %d components, want %d", len(s.Components), len(want))
	}
	for i, c := range s.Components {
		if !reflect.DeepEqual(c, want[i].c) {
			t.Errorf("component %d = %+v, want %+v", i, c, want[i].c)
		}
		if got := c.Tags(); !slices.Equal(got, want[i].encoded) {
			t.Errorf("component %d: Tags() = %v, want %v", i, got, want[i].encoded)
		}
		if got := c.Tag(); got != want[i].encoded[0] {
			t.Errorf("component %d: Tag() = %v, want %v", i, got, want[i].encoded[0])
		}
	}
}

func TestSchema_With(t *testing.T) {
	t.Parallel()
	base := &asn1.Schema{Builtin: asn1.BuiltinIA5String}
	open := &asn1.Schema{Builtin: asn1.BuiltinOpen}
	tests := map[string]struct {
		got  *asn1.Schema
		want []asn1.Tag
	}{
		"None":            {base.With(), []asn1.Tag{asn1.TagIA5String}},
		"Implicit":        {base.With(asn1.Implicit(ctx1)), []asn1.Tag{ctx1}},
		"Explicit":        {base.With(asn1.Explicit(ctx1)), []asn1.Tag{ctx1, asn1.TagIA5String}},
		"ImplicitOnto":    {base.With(asn1.Explicit(ctx1)).With(asn1.Implicit(ctx2)), []asn1.Tag{ctx2, asn1.TagIA5String}},
		"ExplicitOnto":    {base.With(asn1.Implicit(ctx1)).With(asn1.Explicit(ctx2)), []asn1.Tag{ctx2, ctx1}},
		"Sequential":      {base.With(asn1.Explicit(ctx1), asn1.Implicit(ctx2)), []asn1.Tag{ctx2, asn1.TagIA5String}},
		"SequentialStack": {base.With(asn1.Implicit(ctx1), asn1.Explicit(ctx2)), []asn1.Tag{ctx2, ctx1}},
		"ExplicitOnOpen":  {open.With(asn1.Explicit(ctx1)), []asn1.Tag{ctx1}},
		"ImplicitOnOpen2": {open.With(asn1.Explicit(ctx1), asn1.Implicit(ctx2)), []asn1.Tag{ctx2}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !slices.Equal(tt.got.Tags(), tt.want) {
				t.Errorf("With() tags = %v, want %v", tt.got.Tags(), tt.want)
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
	if got := nilSchema.Tags(); got != nil {
		t.Errorf("(*Schema)(nil).Tags() = %v, want nil", got)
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
	if want := []asn1.Tag{ctx2, ctx1}; !slices.Equal(got.Tags(), want) {
		t.Errorf("Component.With() tags = %v, want %v", got.Tags(), want)
	}
	if len(base.Taggings) != 0 {
		t.Errorf("Component.With() modified its receiver: %v", base.Taggings)
	}
}

// ReflectSchema does not use the method of its type argument, but the methods
// of the components.
func TestReflectSchema(t *testing.T) {
	t.Parallel()
	s := asn1.ReflectSchema[*bindReq]()
	if s.Builtin != asn1.BuiltinSequence || len(s.Taggings) != 0 || len(s.Components) != 1 {
		t.Errorf("asn1.ReflectSchema[*bindReq]() = %+v, want an untagged SEQUENCE with 1 component", s)
	}
	tagged := asn1.ReflectSchema[plain](asn1.Implicit(ctx1), asn1.Explicit(ctx2))
	if want := []asn1.Tag{ctx2, ctx1}; !slices.Equal(tagged.Tags(), want) {
		t.Errorf("ReflectSchema[plain](opts).Tags() = %v, want %v", tagged.Tags(), want)
	}
	type outer struct{ Req bindReq }
	if got := schemaFor[outer](t).Components[0].Tags(); !slices.Equal(got, []asn1.Tag{app0}) {
		t.Errorf("component tags = %v, want %v", got, app0)
	}
	if s := asn1.ReflectSchema[any](); s.Builtin != asn1.BuiltinOpen || len(s.Taggings) != 0 {
		t.Errorf("asn1.ReflectSchema[any]() = %+v, want an open type", s)
	}
}

type (
	recA struct {
		B *recB `asn1:"tag:1"`
	}
	recB struct {
		A  *recA `asn1:"explicit,tag:2"`
		As []recA
	}
	recList []recList
	recS    struct{ X *recX }
	recX    recS // [2] EXPLICIT recS
)

func (recA) ASN1Schema() *asn1.Schema { return asn1.ReflectSchema[recA](asn1.Implicit(app0)) }
func (recX) ASN1Schema() *asn1.Schema { return recS{}.ASN1Schema().With(asn1.Explicit(ctx2)) }
func (recS) ASN1Schema() *asn1.Schema { return asn1.ReflectSchema[recS]() }

func TestSchemaFor_Recursive(t *testing.T) {
	t.Parallel()
	a, b := schemaFor[recA](t), schemaFor[recB](t)
	if c := a.Components[0]; c.Schema != b || !slices.Equal(c.Tags(), []asn1.Tag{ctx1}) {
		t.Errorf("recA.B = %+v, want the schema of recB with the tag [1]", c)
	}
	if c := b.Components[0]; c.Schema != a || !slices.Equal(c.Tags(), []asn1.Tag{ctx2, app0}) {
		t.Errorf("recB.A = %+v, want the schema of recA with the tags [2] [APPLICATION 0]", c)
	}
	if c := b.Components[1].Schema.Elem; c.Schema != a || !slices.Equal(c.Tags(), []asn1.Tag{app0}) {
		t.Errorf("element of recB.As = %+v, want the schema of recA", c)
	}
	if l := schemaFor[recList](t); l.Elem.Schema != l {
		t.Error("the element of recList is not recList")
	}
	// recX references recS, and recS contains recX.
	x, s := schemaFor[recX](t), schemaFor[recS](t)
	if !slices.Equal(x.Tags(), []asn1.Tag{ctx2, asn1.TagSequence}) || len(x.Components) != 1 || x.Components[0].Schema != x {
		t.Errorf("schema of recX = %+v, want the tags [2] SEQUENCE and the component X of type recX", x)
	}
	if c := s.Components[0]; c.Schema != x || !slices.Equal(c.Tags(), x.Tags()) {
		t.Errorf("recS.X = %+v, want the schema of recX", c)
	}
}

type (
	selfPointer     *selfPointer
	nilDefiner      int
	directRef       int
	badElem         struct{ Elem int }
	badType         int
	badElemType     string
	badListNoElem   []int
	badChoiceEmpty  struct{}
	badChoiceType   string
	noSchema        struct{ C asn1.Component }
	modifiedCompRef struct{ A int }
	modifiedElemRef []int
	badForeignChild struct{ A int }
	panics          int
	foreign         struct{ A int }
)

var (
	foreignSchema    = &asn1.Schema{Builtin: asn1.BuiltinBoolean, Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}}
	badForeignSchema = &asn1.Schema{Builtin: asn1.Builtin(0)}
)

func (nilDefiner) ASN1Schema() *asn1.Schema { return nil }

func (directRef) ASN1Schema() *asn1.Schema { return asn1.ComponentSchema[int]() }

func (badElem) ASN1Schema() *asn1.Schema {
	s := asn1.ReflectSchema[badElem]()
	s.Elem = &s.Components[0]
	return s
}

func (badType) ASN1Schema() *asn1.Schema { return &asn1.Schema{} }

func (badElemType) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinIA5String, Elem: &asn1.Component{Schema: foreignSchema}}
}

func (badListNoElem) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinSequenceOf}
}

func (badChoiceEmpty) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinChoice}
}

func (badChoiceType) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinIA5String, Components: []asn1.Component{{Name: "a", Schema: foreignSchema}}}
}

func (noSchema) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinSet, Components: []asn1.Component{{Name: "c"}}}
}

func (modifiedCompRef) ASN1Schema() *asn1.Schema {
	r := asn1.ComponentSchema[int]()
	r.Name = "mutated"
	return &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a", Schema: r}}}
}

func (modifiedElemRef) ASN1Schema() *asn1.Schema {
	r := asn1.ComponentSchema[int]()
	r.Builtin = asn1.BuiltinBoolean
	return &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: r}}
}

func (badForeignChild) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "bad", Schema: badForeignSchema}}}
}

func (panics) ASN1Schema() *asn1.Schema { panic("test") }

func (foreign) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{
		{Name: "a", Schema: foreignSchema},
		{Name: "b", Taggings: []asn1.Tagging{{Tag: ctx2}}, Schema: foreignSchema},
	}}
}

func schemaError[T any]() error {
	_, err := asn1.SchemaFor[T]()
	return err
}

func TestSchemaFor_Error(t *testing.T) {
	t.Parallel()
	type inner struct{ Bad chan int }
	type outer struct{ List []inner }
	_, nilErr := asn1.SchemaForType(nil)
	tests := map[string]struct {
		err  error
		want string
	}{
		"NilType": {nilErr, "nil type"},
		"Chan":    {schemaError[chan int](), "type chan int: has no ASN.1 type"},
		"Map":     {schemaError[map[string]int](), "has no ASN.1 type"},
		"Func":    {schemaError[func()](), "has no ASN.1 type"},
		"Path":    {schemaError[outer](), "outer: type []asn1_test.inner: type asn1_test.inner: type chan int"},
		"StructTag": {schemaError[struct {
			A int `asn1:"bad"`
		}](), "invalid asn1 tag"},
		"ImplicitOnOpen": {schemaError[struct {
			A any `asn1:"tag:0"`
		}](), "IMPLICIT tag for an untagged CHOICE or open type"},
		"SelfPointer":       {schemaError[selfPointer](), "the type points to itself"},
		"NilDefiner":        {schemaError[nilDefiner](), "ASN1Schema returned nil"},
		"DirectRef":         {schemaError[directRef](), "ASN1Schema cannot return ComponentSchema directly"},
		"ElemAndComponents": {schemaError[badElem](), "is not a SEQUENCE OF or SET OF"},
		"ZeroBuiltin":       {schemaError[badType](), "invalid built-in type"},
		"ElemType":          {schemaError[badElemType](), "is not a SEQUENCE OF or SET OF"},
		"ListNoElem":        {schemaError[badListNoElem](), "has no element"},
		"ChoiceEmpty":       {schemaError[badChoiceEmpty](), "CHOICE schema has no alternatives"},
		"ComponentsType":    {schemaError[badChoiceType](), "is not a SEQUENCE, SET, or CHOICE"},
		"NoSchema":          {schemaError[noSchema](), "component c has no schema"},
		"ModifiedCompRef":   {schemaError[modifiedCompRef](), "component a: ComponentSchema must not be modified"},
		"ModifiedElemRef":   {schemaError[modifiedElemRef](), "element: ComponentSchema must not be modified"},
		"ForeignInvalid":    {schemaError[badForeignChild](), "component bad: invalid built-in type"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.err == nil || !strings.Contains(tt.err.Error(), tt.want) {
				t.Errorf("SchemaFor() error = %v, want %q", tt.err, tt.want)
			}
		})
	}
	if a, b := schemaError[outer](), schemaError[outer](); a == nil || b == nil || a.Error() != b.Error() {
		t.Errorf("SchemaFor() errors differ: %v, %v", a, b)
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
			{Name: "b", Schema: intSchema, Extension: 1},
		},
	}
	if err := choiceWithGroup.Validate(); err != nil {
		t.Errorf("choiceWithGroup.Validate() error = %v", err)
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
		"UnresolvedRef":  {asn1.ComponentSchema[int](), "unresolved reference"},
		"UnresolvedComp": {asn1.ReflectSchema[plain](), "unresolved reference"},
		"UnresolvedElem": {asn1.ReflectSchema[[]int](), "unresolved reference"},
		"AddNoMarker": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Components: []asn1.Component{{Name: "a", Schema: intSchema, Extension: asn1.ExtensionAddition}},
		}, "non-extensible"},
		"BadExtVal": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Components: []asn1.Component{{Name: "a", Schema: intSchema, Extension: -3}},
		}, "invalid extension"},
		"ChoiceRoot2": {&asn1.Schema{
			Builtin:    asn1.BuiltinChoice,
			Extensible: true,
			Components: []asn1.Component{{Name: "a", Schema: intSchema, Extension: asn1.ExtensionRoot2}},
		}, "CHOICE cannot have root components after extension marker"},
		"Root2BeforeAdd": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Components: []asn1.Component{
				{Name: "a", Schema: intSchema, Extension: asn1.ExtensionRoot2},
				{Name: "b", Schema: intSchema, Extension: asn1.ExtensionAddition},
			},
		}, "invalid extension section order"},
		"Root2BeforeRoot": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Components: []asn1.Component{
				{Name: "a", Schema: intSchema, Extension: asn1.ExtensionRoot2},
				{Name: "b", Schema: intSchema, Extension: asn1.ExtensionRoot},
			},
		}, "invalid extension section order"},
		"RootAfterAdd": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Components: []asn1.Component{
				{Name: "a", Schema: intSchema, Extension: asn1.ExtensionAddition},
				{Name: "b", Schema: intSchema, Extension: asn1.ExtensionRoot},
			},
		}, "invalid extension section order"},
		"NonContigGroup": {&asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Components: []asn1.Component{
				{Name: "g1", Schema: intSchema, Extension: 1},
				{Name: "mid", Schema: intSchema, Extension: asn1.ExtensionAddition},
				{Name: "g2", Schema: intSchema, Extension: 1},
			},
		}, "not contiguous"},
		"ChoiceOptional": {&asn1.Schema{
			Builtin:    asn1.BuiltinChoice,
			Components: []asn1.Component{{Name: "a", Schema: intSchema, Optional: true}},
		}, "CHOICE alternative cannot be optional"},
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

// A panic in an ASN1Schema method does not leave an empty schema.
func TestSchemaFor_Panic(t *testing.T) {
	t.Parallel()
	func() {
		defer func() { _ = recover() }()
		_, _ = asn1.SchemaFor[panics]()
		t.Error("SchemaFor() did not panic")
	}()
	if err := schemaError[panics](); err == nil || !strings.Contains(err.Error(), "ASN1Schema panicked: test") {
		t.Errorf("SchemaFor() error = %v after a panic", err)
	}
}

// A component can have a schema that does not come from a Go type.
func TestSchemaFor_ForeignSchema(t *testing.T) {
	t.Parallel()
	c := schemaFor[foreign](t).Components[0]
	if c.Schema != foreignSchema || !slices.Equal(c.Tags(), foreignSchema.Tags()) {
		t.Errorf("component = %+v, want the foreign schema and its tags", c)
	}
	if c := schemaFor[foreign](t).Components[1]; !slices.Equal(c.Tags(), []asn1.Tag{ctx2, asn1.TagBoolean}) {
		t.Errorf("component tags = %v, want the tag of the component on the tags of the schema", c.Tags())
	}
}

type (
	sharedSeq   struct{ A int }
	sharedSeqOf []int
)

var sharedComponents = []asn1.Component{{Name: "a", Schema: foreignSchema}}

func (sharedSeq) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: sharedComponents}
}

func (sharedSeqOf) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &sharedComponents[0]}
}

// SchemaFor does not modify the components that an ASN1Schema method returns.
func TestSchemaFor_SharedComponents(t *testing.T) {
	t.Parallel()
	seq, seqOf := schemaFor[sharedSeq](t), schemaFor[sharedSeqOf](t)
	if got := seq.Components[0].Tags(); !slices.Equal(got, foreignSchema.Tags()) {
		t.Errorf("component tags = %v, want %v", got, foreignSchema.Tags())
	}
	if got := seqOf.Elem.Tags(); !slices.Equal(got, foreignSchema.Tags()) {
		t.Errorf("element tags = %v, want %v", got, foreignSchema.Tags())
	}
	if sharedComponents[0].Taggings != nil {
		t.Errorf("SchemaFor() modified the components of the method: %v", sharedComponents[0].Taggings)
	}
}

type (
	nestedChoice            struct{}
	nestedChoiceBadRef      struct{}
	nestedChoiceModifiedRef struct{}
)

var nestedChoiceElem = asn1.Component{Schema: asn1.ComponentSchema[dnsName]()}

func (nestedChoice) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{
			{
				Name: "names",
				Schema: &asn1.Schema{
					Builtin: asn1.BuiltinSequenceOf,
					Elem:    &nestedChoiceElem,
				},
			},
			{
				Name: "pair",
				Schema: &asn1.Schema{
					Builtin: asn1.BuiltinSequence,
					Components: []asn1.Component{
						{Name: "name", Schema: asn1.ComponentSchema[dnsName]()},
						{Name: "child", Schema: asn1.ComponentSchema[nestedChoice]()},
					},
				},
			},
		},
	}
}

func (nestedChoiceBadRef) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{
			{
				Name: "badList",
				Schema: &asn1.Schema{
					Builtin: asn1.BuiltinSequenceOf,
					Elem:    &asn1.Component{Schema: asn1.ComponentSchema[chan int]()},
				},
			},
		},
	}
}

func (nestedChoiceModifiedRef) ASN1Schema() *asn1.Schema {
	r := asn1.ComponentSchema[int]()
	r.Name = "mutated"
	return &asn1.Schema{
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{
			{
				Name: "items",
				Schema: &asn1.Schema{
					Builtin: asn1.BuiltinSequenceOf,
					Elem:    &asn1.Component{Schema: r},
				},
			},
		},
	}
}

// ComponentSchema references inside nested anonymous schemas are resolved
// recursively without mutating the caller's schema values.
func TestSchemaFor_NestedComponentSchema(t *testing.T) {
	t.Parallel()
	s := schemaFor[nestedChoice](t)
	dns := schemaFor[dnsName](t)
	if got := s.Components[0].Schema.Elem.Schema; got != dns {
		t.Errorf("names.Elem.Schema = %p, want %p", got, dns)
	}
	if nestedChoiceElem.Schema.Builtin != 0 {
		t.Errorf("SchemaFor() mutated caller's nested ComponentSchema: Builtin = %v", nestedChoiceElem.Schema.Builtin)
	}
	pair := s.Components[1].Schema
	if got := pair.Components[0].Schema; got != dns {
		t.Errorf("pair.name.Schema = %p, want %p", got, dns)
	}
	if got := pair.Components[1].Schema; got != s {
		t.Errorf("pair.child.Schema = %p, want recursive %p", got, s)
	}
	if err := schemaError[nestedChoiceBadRef](); err == nil || !strings.Contains(err.Error(), "nestedChoiceBadRef: type chan int") {
		t.Errorf("nestedChoiceBadRef error = %v, want type path", err)
	}
	if err := schemaError[nestedChoiceModifiedRef](); err == nil || !strings.Contains(err.Error(), "component items: element: ComponentSchema must not be modified") {
		t.Errorf("nestedChoiceModifiedRef error = %v, want modified error", err)
	}
}

func TestSchemaFor_Concurrent(t *testing.T) {
	t.Parallel()
	type leaf struct{ V dnsName }
	type node struct {
		Next  *node
		Leafs []leaf `asn1:"tag:1"`
	}
	schemas := make([]*asn1.Schema, 16)
	var wg sync.WaitGroup
	// Concurrently inspect ReflectSchema / ComponentSchema while resolving.
	wg.Go(func() {
		for range 32 {
			if b := asn1.ReflectSchema[node]().Components[0].Schema.Builtin; b != 0 {
				t.Errorf("ReflectSchema component Schema.Builtin = %v, want 0", b)
			}
			if b := asn1.ComponentSchema[leaf]().Builtin; b != 0 {
				t.Errorf("ComponentSchema.Builtin = %v, want 0", b)
			}
		}
	})
	for i := range schemas {
		wg.Go(func() {
			s, err := asn1.SchemaFor[node]()
			if err != nil {
				t.Errorf("SchemaFor() error = %v", err)
				return
			}
			// The schema is complete when SchemaFor returns.
			if got := s.Components[1].Schema.Elem.Schema.Components[0].Tags(); !slices.Equal(got, []asn1.Tag{ctx2}) {
				t.Errorf("tags of leaf.V = %v, want %v", got, ctx2)
			}
			schemas[i] = s
		})
	}
	wg.Wait()
	for _, s := range schemas {
		if s != schemas[0] {
			t.Fatal("SchemaFor() returned different schemas")
		}
	}
}
