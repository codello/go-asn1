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

type (
	dnsName  string // [2] IMPLICIT IA5String
	bindReq  struct{ Version int }
	myTime   struct{ time.Time } // [1] EXPLICIT UTCTime
	stacked  string              // [1] EXPLICIT [2] IMPLICIT IA5String
	replaced struct{ A int }     // a struct that is not a SEQUENCE
	color    int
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

func TestSchemaFor(t *testing.T) {
	t.Parallel()
	type test struct {
		s        *asn1.Schema
		builtin  asn1.Builtin
		tag      asn1.Tag
		taggings []asn1.Tagging
	}
	check := func(s *asn1.Schema, b asn1.Builtin, tag asn1.Tag, taggings ...asn1.Tagging) test {
		return test{s, b, tag, taggings}
	}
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
		"Interface":      check(schemaFor[any](t), asn1.BuiltinOpen, 0),
		"Slice":          check(schemaFor[[]int](t), asn1.BuiltinSequenceOf, asn1.TagSequence),
		"Seq":            check(schemaFor[iter.Seq[int]](t), asn1.BuiltinSequenceOf, asn1.TagSequence),
		"Struct":         check(schemaFor[plain](t), asn1.BuiltinSequence, asn1.TagSequence),
		"UTCTime":        check(schemaFor[asn1.UTCTime](t), asn1.BuiltinUTCTime, asn1.TagUTCTime),
		"SetOf":          check(schemaFor[asn1.SetOf[int]](t), asn1.BuiltinSetOf, asn1.TagSet),
		"SetOfByte":      check(schemaFor[asn1.SetOf[byte]](t), asn1.BuiltinSetOf, asn1.TagSet),
		"Implicit":       check(schemaFor[dnsName](t), asn1.BuiltinIA5String, ctx2, asn1.Tagging{Tag: ctx2}),
		"ImplicitStruct": check(schemaFor[bindReq](t), asn1.BuiltinSequence, app0, asn1.Tagging{Tag: app0}),
		"Explicit":       check(schemaFor[myTime](t), asn1.BuiltinUTCTime, ctx1, asn1.Tagging{Tag: ctx1, Explicit: true}),
		"Stacked":        check(schemaFor[stacked](t), asn1.BuiltinIA5String, ctx1, asn1.Tagging{Tag: ctx1, Explicit: true}, asn1.Tagging{Tag: ctx2}),
		"Replaced":       check(schemaFor[replaced](t), asn1.BuiltinOctetString, asn1.TagOctetString),
		"Enumerated":     check(schemaFor[color](t), asn1.BuiltinEnumerated, asn1.TagEnumerated),
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.s.Builtin != tt.builtin || !slices.Equal(tt.s.Taggings, tt.taggings) {
				t.Errorf("schema = %v %v, want %v %v", tt.s.Builtin, tt.s.Taggings, tt.builtin, tt.taggings)
			}
			if got := tt.s.Tag(); got != tt.tag {
				t.Errorf("Tag() = %v, want %v", got, tt.tag)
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
		if s.Elem == nil || s.Elem.Schema != schemaFor[dnsName](t) || s.Elem.Tag() != ctx2 {
			t.Errorf("%s: element = %+v, want the schema of dnsName", name, s.Elem)
		}
	}
	if s := schemaFor[asn1.SetOf[byte]](t); s.Elem == nil || s.Elem.Schema != schemaFor[byte](t) {
		t.Errorf("SetOf[byte]: element = %+v, want schema of byte", s.Elem)
	}
	if s := schemaFor[taggedOf](t); s.Elem == nil || s.Elem.Schema != schemaFor[dnsName](t) || s.Elem.Tag() != ctx1 {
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
	type wantComp struct {
		c   asn1.Component
		tag asn1.Tag
	}
	wantRoot := []wantComp{
		{asn1.Component{Name: "Plain", Schema: schemaFor[int](t)}, asn1.TagInteger},
		{asn1.Component{Name: "Implicit", Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: schemaFor[dnsName](t)}, ctx1},
		{asn1.Component{Name: "Explicit", Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}, Schema: schemaFor[dnsName](t)}, ctx1},
		{asn1.Component{Name: "Onto", Taggings: []asn1.Tagging{{Tag: ctx2}}, Schema: schemaFor[myTime](t)}, ctx2},
		{asn1.Component{Name: "Open", Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}, Schema: schemaFor[any](t)}, ctx1},
		{asn1.Component{Name: "Untagged", Schema: schemaFor[myTime](t)}, ctx1},
		{asn1.Component{Name: "Optional", Schema: schemaFor[int](t), Optional: true}, asn1.TagInteger},
	}
	wantExt := []wantComp{
		{asn1.Component{Name: "Added", Schema: schemaFor[int](t)}, asn1.TagInteger},
		{asn1.Component{Name: "G1", Schema: schemaFor[int](t), ExtensionGroup: 1}, asn1.TagInteger},
		{asn1.Component{Name: "G2", Schema: schemaFor[int](t), ExtensionGroup: 1}, asn1.TagInteger},
	}
	wantRoot2 := []wantComp{
		{asn1.Component{Name: "Root", Schema: schemaFor[int](t)}, asn1.TagInteger},
	}
	s := schemaFor[T](t)
	if !s.Extensible {
		t.Error("schema is not extensible")
	}
	checkSection := func(name string, got []asn1.Component, want []wantComp) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s has %d components, want %d", name, len(got), len(want))
		}
		for i, c := range got {
			if !reflect.DeepEqual(c, want[i].c) {
				t.Errorf("%s[%d] = %+v, want %+v", name, i, c, want[i].c)
			}
			if tag := c.Tag(); tag != want[i].tag {
				t.Errorf("%s[%d]: Tag() = %v, want %v", name, i, tag, want[i].tag)
			}
		}
	}
	checkSection("Components", s.Components, wantRoot)
	checkSection("Extensions", s.Extensions, wantExt)
	checkSection("Components2", s.Components2, wantRoot2)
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
	if want := []asn1.Tagging{{Tag: ctx2, Explicit: true}, {Tag: ctx1}}; !slices.Equal(tagged.Taggings, want) {
		t.Errorf("ReflectSchema[plain](opts).Taggings = %v, want %v", tagged.Taggings, want)
	}
	type outer struct{ Req bindReq }
	if got := schemaFor[outer](t).Components[0].Tag(); got != app0 {
		t.Errorf("component tag = %v, want %v", got, app0)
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
	if c := a.Components[0]; c.Schema != b || !slices.Equal(c.Taggings, []asn1.Tagging{{Tag: ctx1}}) {
		t.Errorf("recA.B = %+v, want the schema of recB with the tag [1]", c)
	}
	if c := b.Components[0]; c.Schema != a || !slices.Equal(c.Taggings, []asn1.Tagging{{Tag: ctx2, Explicit: true}}) {
		t.Errorf("recB.A = %+v, want the schema of recA with [2] EXPLICIT", c)
	}
	if c := b.Components[1].Schema.Elem; c.Schema != a || c.Tag() != app0 {
		t.Errorf("element of recB.As = %+v, want the schema of recA", c)
	}
	if l := schemaFor[recList](t); l.Elem.Schema != l {
		t.Error("the element of recList is not recList")
	}
	// recX references recS, and recS contains recX.
	x, s := schemaFor[recX](t), schemaFor[recS](t)
	if !slices.Equal(x.Taggings, []asn1.Tagging{{Tag: ctx2, Explicit: true}}) || len(x.Components) != 1 || x.Components[0].Schema != x {
		t.Errorf("schema of recX = %+v, want [2] EXPLICIT SEQUENCE and the component X of type recX", x)
	}
	if c := s.Components[0]; c.Schema != x || c.Tag() != x.Tag() {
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
		"ChoiceEmpty":       {schemaError[badChoiceEmpty](), "CHOICE schema has no root alternatives"},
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
	if c.Schema != foreignSchema || c.Tag() != foreignSchema.Tag() {
		t.Errorf("component = %+v, want the foreign schema and its tag", c)
	}
	if c := schemaFor[foreign](t).Components[1]; !slices.Equal(c.Taggings, []asn1.Tagging{{Tag: ctx2}}) {
		t.Errorf("component taggings = %v, want [2] IMPLICIT", c.Taggings)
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
	if got := seq.Components[0].Tag(); got != foreignSchema.Tag() {
		t.Errorf("component tag = %v, want %v", got, foreignSchema.Tag())
	}
	if got := seqOf.Elem.Tag(); got != foreignSchema.Tag() {
		t.Errorf("element tag = %v, want %v", got, foreignSchema.Tag())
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
					Builtin:    asn1.BuiltinSequence,
					Extensible: true,
					Components: []asn1.Component{
						{Name: "name", Schema: asn1.ComponentSchema[dnsName]()},
					},
					Extensions: []asn1.Component{
						{Name: "child", Schema: asn1.ComponentSchema[nestedChoice]()},
					},
					Components2: []asn1.Component{
						{Name: "tail", Schema: asn1.ComponentSchema[dnsName]()},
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
	if got := pair.Extensions[0].Schema; got != s {
		t.Errorf("pair.child.Schema = %p, want recursive %p", got, s)
	}
	if got := pair.Components2[0].Schema; got != dns {
		t.Errorf("pair.tail.Schema = %p, want %p", got, dns)
	}
	if err := schemaError[nestedChoiceBadRef](); err == nil || !strings.Contains(err.Error(), "nestedChoiceBadRef: type chan int") {
		t.Errorf("nestedChoiceBadRef error = %v, want type path", err)
	}
	if err := schemaError[nestedChoiceModifiedRef](); err == nil || !strings.Contains(err.Error(), "component items: element: ComponentSchema must not be modified") {
		t.Errorf("nestedChoiceModifiedRef error = %v, want modified error", err)
	}
}

func TestSchemaFor_SamePointer(t *testing.T) {
	t.Parallel()
	if a, b := schemaFor[plain](t), schemaFor[plain](t); a != b {
		t.Error("SchemaFor() returns different schemas for a reflected type")
	}
	if a, b := schemaFor[dnsName](t), schemaFor[dnsName](t); a != b {
		t.Error("SchemaFor() returns different schemas for a SchemaDefiner")
	}
	s, err := asn1.SchemaForType(reflect.TypeFor[dnsName]())
	if err != nil {
		t.Fatalf("SchemaForType() error = %v", err)
	}
	if s != schemaFor[dnsName](t) {
		t.Error("SchemaForType() and SchemaFor() return different schemas")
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
			if got := s.Components[1].Schema.Elem.Schema.Components[0].Tag(); got != ctx2 {
				t.Errorf("tag of leaf.V = %v, want %v", got, ctx2)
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
