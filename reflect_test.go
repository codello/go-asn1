// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"iter"
	"math"
	"math/big"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"codello.dev/asn1"
)

type (
	dnsName     string
	bindReq     struct{ Version int }
	myTime      struct{ time.Time }
	stacked     string
	replaced    struct{ A int }
	color       int
	taggedOf    []dnsName
	ptrDefiner  int
	binValue    struct{}
	binAppender struct{}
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

func (*ptrDefiner) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinOctetString}
}

func (binValue) MarshalBinary() ([]byte, error) { return nil, nil }

func (binAppender) AppendBinary(b []byte) ([]byte, error) { return b, nil }

// schemaFor returns the resolved schema of T, failing t on error.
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
	type byteEnum uint8
	type plain struct{ A int }
	type test struct {
		s        *asn1.Schema
		builtin  asn1.Builtin
		tag      asn1.Tag
		taggings []asn1.Tagging
		elem     *asn1.Schema
		elemTag  asn1.Tag
	}
	tests := map[string]test{
		"Bool":            {s: schemaFor[bool](t), builtin: asn1.BuiltinBoolean, tag: asn1.TagBoolean},
		"Int":             {s: schemaFor[int](t), builtin: asn1.BuiltinInteger, tag: asn1.TagInteger},
		"BigInt":          {s: schemaFor[*big.Int](t), builtin: asn1.BuiltinInteger, tag: asn1.TagInteger},
		"DefinedInt":      {s: schemaFor[reflect.Kind](t), builtin: asn1.BuiltinEnumerated, tag: asn1.TagEnumerated},
		"Float32":         {s: schemaFor[float32](t), builtin: asn1.BuiltinReal, tag: asn1.TagReal},
		"Float64":         {s: schemaFor[float64](t), builtin: asn1.BuiltinReal, tag: asn1.TagReal},
		"BigFloat":        {s: schemaFor[*big.Float](t), builtin: asn1.BuiltinReal, tag: asn1.TagReal},
		"String":          {s: schemaFor[string](t), builtin: asn1.BuiltinUTF8String, tag: asn1.TagUTF8String},
		"Bytes":           {s: schemaFor[[]byte](t), builtin: asn1.BuiltinOctetString, tag: asn1.TagOctetString},
		"ByteArray":       {s: schemaFor[[4]byte](t), builtin: asn1.BuiltinOctetString, tag: asn1.TagOctetString},
		"BinaryMarshaler": {s: schemaFor[binValue](t), builtin: asn1.BuiltinOctetString, tag: asn1.TagOctetString},
		"BinaryAppender":  {s: schemaFor[binAppender](t), builtin: asn1.BuiltinOctetString, tag: asn1.TagOctetString},
		"ByteEnumSlice":   {s: schemaFor[[]byteEnum](t), builtin: asn1.BuiltinSequenceOf, tag: asn1.TagSequence, elem: schemaFor[byteEnum](t), elemTag: asn1.TagEnumerated},
		"Time":            {s: schemaFor[time.Time](t), builtin: asn1.BuiltinTime, tag: asn1.TagTime},
		"Duration":        {s: schemaFor[time.Duration](t), builtin: asn1.BuiltinDuration, tag: asn1.TagDuration},
		"Pointer":         {s: schemaFor[**int](t), builtin: asn1.BuiltinInteger, tag: asn1.TagInteger},
		"Interface":       {s: schemaFor[any](t), builtin: asn1.BuiltinOpen, tag: 0},
		"Slice":           {s: schemaFor[[]dnsName](t), builtin: asn1.BuiltinSequenceOf, tag: asn1.TagSequence, elem: schemaFor[dnsName](t), elemTag: ctx2},
		"Array":           {s: schemaFor[[3]int](t), builtin: asn1.BuiltinSequenceOf, tag: asn1.TagSequence, elem: schemaFor[int](t), elemTag: asn1.TagInteger},
		"Seq":             {s: schemaFor[iter.Seq[int]](t), builtin: asn1.BuiltinSequenceOf, tag: asn1.TagSequence, elem: schemaFor[int](t), elemTag: asn1.TagInteger},
		"Struct":          {s: schemaFor[plain](t), builtin: asn1.BuiltinSequence, tag: asn1.TagSequence},
		"SetOf":           {s: schemaFor[asn1.SetOf[dnsName]](t), builtin: asn1.BuiltinSetOf, tag: asn1.TagSet, elem: schemaFor[dnsName](t), elemTag: ctx2},
		"SetOfByte":       {s: schemaFor[asn1.SetOf[byte]](t), builtin: asn1.BuiltinSetOf, tag: asn1.TagSet, elem: schemaFor[byte](t), elemTag: asn1.TagInteger},
		"TaggedElem":      {s: schemaFor[taggedOf](t), builtin: asn1.BuiltinSetOf, tag: asn1.TagSet, elem: schemaFor[dnsName](t), elemTag: ctx1},
		"Implicit":        {s: schemaFor[dnsName](t), builtin: asn1.BuiltinIA5String, tag: ctx2, taggings: []asn1.Tagging{{Tag: ctx2}}},
		"ImplicitStruct":  {s: schemaFor[bindReq](t), builtin: asn1.BuiltinSequence, tag: app0, taggings: []asn1.Tagging{{Tag: app0}}},
		"Explicit":        {s: schemaFor[myTime](t), builtin: asn1.BuiltinUTCTime, tag: ctx1, taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}},
		"Stacked":         {s: schemaFor[stacked](t), builtin: asn1.BuiltinIA5String, tag: ctx1, taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}, {Tag: ctx2}}},
		"Replaced":        {s: schemaFor[replaced](t), builtin: asn1.BuiltinOctetString, tag: asn1.TagOctetString},
		"PtrDefiner":      {s: schemaFor[ptrDefiner](t), builtin: asn1.BuiltinOctetString, tag: asn1.TagOctetString},
		"Enumerated":      {s: schemaFor[color](t), builtin: asn1.BuiltinEnumerated, tag: asn1.TagEnumerated},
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
			if tt.elem != nil {
				if tt.s.Elem == nil || tt.s.Elem.Schema != tt.elem || tt.s.Elem.Tag() != tt.elemTag {
					t.Errorf("Elem = %+v, want schema %p with tag %v", tt.s.Elem, tt.elem, tt.elemTag)
				}
			}
		})
	}
	if s := schemaFor[int](t); s.Name != "" {
		t.Errorf("int Name = %q, want empty", s.Name)
	}
	if s := schemaFor[bindReq](t); s.Name != "bindReq" || len(s.Components) != 1 {
		t.Errorf("bindReq = %+v, want name bindReq and 1 component", s)
	}
	if s := schemaFor[replaced](t); s.Name != "Other" || len(s.Components) != 0 {
		t.Errorf("replaced = %+v, want name Other and 0 components", s)
	}
	if s := schemaFor[color](t); !s.Extensible || len(s.NamedNumbers) != 2 || !s.NamedNumbers[1].Extension {
		t.Errorf("color = %+v, want 2 items and an extension marker", s)
	}
	wantSize := func(n int) *asn1.Constraints {
		return &asn1.Constraints{Size: asn1.Bounds{Lower: n, Upper: n}}
	}
	if got := schemaFor[[4]byte](t).Constraints; !reflect.DeepEqual(got, wantSize(4)) {
		t.Errorf("[4]byte Constraints = %#v, want %#v", got, wantSize(4))
	}
	if got := schemaFor[[3]int](t).Constraints; !reflect.DeepEqual(got, wantSize(3)) {
		t.Errorf("[3]int Constraints = %#v, want %#v", got, wantSize(3))
	}
	if got := schemaFor[[]byte](t).Constraints; got != nil {
		t.Errorf("[]byte Constraints = %#v, want nil", got)
	}
	if got := schemaFor[[]dnsName](t).Constraints; got != nil {
		t.Errorf("[]dnsName Constraints = %#v, want nil", got)
	}
}

func TestSchemaFor_Components(t *testing.T) {
	t.Parallel()
	type embedded struct{ Emb int }
	type inlined struct{ Inl int }
	type group struct{ G1, G2 int }
	type T struct {
		Plain    int
		Implicit dnsName `asn1:"tag:1"`
		Explicit dnsName `asn1:"explicit,tag:1"`
		App      int     `asn1:"application,tag:0"`
		Priv     int     `asn1:"private,tag:3"`
		Univ     int     `asn1:"universal,tag:4"`
		Onto     myTime  `asn1:"tag:2"`
		Open     any     `asn1:"explicit,tag:1"`
		Untagged myTime
		Optional *int `asn1:"optional"`
		embedded
		Inl     inlined `asn1:"inline"`
		Ignored int     `asn1:"-"`
		asn1.Extensible
		Added   int
		Group   *group `asn1:"group"`
		_       asn1.Extensible
		Root    int
		skipped int //nolint:unused // tests that unexported fields are not components
	}
	type wantComp struct {
		c   asn1.Component
		tag asn1.Tag
	}
	intS := schemaFor[int](t)
	dnsS := schemaFor[dnsName](t)
	timeS := schemaFor[myTime](t)
	wantRoot := []wantComp{
		{asn1.Component{Name: "Plain", Schema: intS}, asn1.TagInteger},
		{asn1.Component{Name: "Implicit", Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: dnsS}, ctx1},
		{asn1.Component{Name: "Explicit", Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}, Schema: dnsS}, ctx1},
		{asn1.Component{Name: "App", Taggings: []asn1.Tagging{{Tag: app0}}, Schema: intS}, app0},
		{asn1.Component{Name: "Priv", Taggings: []asn1.Tagging{{Tag: asn1.ClassPrivate | 3}}, Schema: intS}, asn1.ClassPrivate | 3},
		{asn1.Component{Name: "Univ", Taggings: []asn1.Tagging{{Tag: asn1.ClassUniversal | 4}}, Schema: intS}, asn1.ClassUniversal | 4},
		{asn1.Component{Name: "Onto", Taggings: []asn1.Tagging{{Tag: ctx2}}, Schema: timeS}, ctx2},
		{asn1.Component{Name: "Open", Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}, Schema: schemaFor[any](t)}, ctx1},
		{asn1.Component{Name: "Untagged", Schema: timeS}, ctx1},
		{asn1.Component{Name: "Optional", Schema: intS, Optional: true}, asn1.TagInteger},
		{asn1.Component{Name: "Emb", Schema: intS}, asn1.TagInteger},
		{asn1.Component{Name: "Inl", Schema: intS}, asn1.TagInteger},
	}
	wantExt := []wantComp{
		{asn1.Component{Name: "Added", Schema: intS}, asn1.TagInteger},
		{asn1.Component{Name: "G1", Schema: intS, ExtensionGroup: 1}, asn1.TagInteger},
		{asn1.Component{Name: "G2", Schema: intS, ExtensionGroup: 1}, asn1.TagInteger},
	}
	wantRoot2 := []wantComp{
		{asn1.Component{Name: "Root", Schema: intS}, asn1.TagInteger},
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

// ReflectSchema ignores ASN1Schema on T itself, while components still resolve
// via SchemaDefiner.
func TestReflectSchema(t *testing.T) {
	t.Parallel()
	type plain struct{ A int }
	if s := asn1.ReflectSchema[*bindReq](); s.Builtin != asn1.BuiltinSequence || len(s.Taggings) != 0 || len(s.Components) != 1 {
		t.Errorf("ReflectSchema[*bindReq]() = %+v, want untagged SEQUENCE with 1 component", s)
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
		t.Errorf("ReflectSchema[any]() = %+v, want open type", s)
	}

	intS := schemaFor[int](t)
	for name, fn := range map[string]func(){
		"Unsupported":    func() { asn1.ReflectSchema[chan int]() },
		"ImplicitOnOpen": func() { asn1.ReflectSchema[any](asn1.Implicit(ctx1)) },
		"WithSchema":     func() { asn1.ReflectSchema[int](asn1.WithSchema(intS)) },
		"BadStructTag": func() {
			asn1.ReflectSchema[struct {
				A int `asn1:"bad"`
			}]()
		},
	} {
		t.Run("Panic/"+name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("expected panic")
				}
			}()
			fn()
		})
	}
}

type (
	shade int
	usage uint16
)

const (
	shadeLight shade = iota
	shadeDark
	shadeBlack
)

const (
	usageSign usage = 1 << iota
	usageEncrypt
	usageAgree usage = 1 << 8
)

func (s shade) String() string { return [...]string{"light", "dark", "black"}[s] }

func (shade) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:      asn1.BuiltinEnumerated,
		Extensible:   true,
		NamedNumbers: asn1.NamedNumbers(shadeLight, shadeDark, asn1.Extensible{}, shadeBlack),
	}
}

func (u usage) String() string {
	return map[usage]string{usageSign: "sign", usageEncrypt: "encrypt", usageAgree: "agree"}[u]
}

func (usage) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:      asn1.BuiltinBitString,
		NamedNumbers: asn1.NamedBits(usageSign, usageEncrypt, usageAgree),
	}
}

func TestNamedNumbers(t *testing.T) {
	t.Parallel()
	want := []asn1.NamedNumber{{Name: "light"}, {Name: "dark", Value: 1}, {Name: "black", Value: 2, Extension: true}}
	if got := schemaFor[shade](t).NamedNumbers; !slices.Equal(got, want) {
		t.Errorf("shade NamedNumbers = %+v, want %+v", got, want)
	}
	want = []asn1.NamedNumber{{Value: -1}, {Value: math.MaxInt64}}
	if got := asn1.NamedNumbers(int8(-1), uint64(math.MaxInt64)); !slices.Equal(got, want) {
		t.Errorf("NamedNumbers(-1, MaxInt64) = %+v, want %+v", got, want)
	}

	for name, fn := range map[string]func(){
		"NotInteger":     func() { asn1.NamedNumbers("a") },
		"Nil":            func() { asn1.NamedNumbers(nil) },
		"Uintptr":        func() { asn1.NamedNumbers(uintptr(1)) },
		"Overflow":       func() { asn1.NamedNumbers(uint64(math.MaxInt64 + 1)) },
		"SecondMarker":   func() { asn1.NamedNumbers(1, asn1.Extensible{}, 2, asn1.Extensible{}, 3) },
		"TrailingMarker": func() { asn1.NamedNumbers(1, asn1.Extensible{}) },
		"OnlyMarker":     func() { asn1.NamedNumbers(asn1.Extensible{}) },
	} {
		t.Run("Panic/"+name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("expected panic")
				}
			}()
			fn()
		})
	}
}

func TestNamedBits(t *testing.T) {
	t.Parallel()
	want := []asn1.NamedNumber{{Name: "sign"}, {Name: "encrypt", Value: 1}, {Name: "agree", Value: 8}}
	if got := schemaFor[usage](t).NamedNumbers; !slices.Equal(got, want) {
		t.Errorf("usage NamedNumbers = %+v, want %+v", got, want)
	}
	if got := asn1.NamedBits(uint64(1) << 63); !slices.Equal(got, []asn1.NamedNumber{{Value: 63}}) {
		t.Errorf("NamedBits(1 << 63) = %+v, want bit 63", got)
	}

	for name, fn := range map[string]func(){
		"NoBit":   func() { asn1.NamedBits(usage(0)) },
		"TwoBits": func() { asn1.NamedBits(usageSign | usageEncrypt) },
	} {
		t.Run("Panic/"+name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("expected panic")
				}
			}()
			fn()
		})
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
	recX    recS
)

func (recA) ASN1Schema() *asn1.Schema { return asn1.ReflectSchema[recA](asn1.Implicit(app0)) }
func (recX) ASN1Schema() *asn1.Schema { return recS{}.ASN1Schema().With(asn1.Explicit(ctx2)) }
func (recS) ASN1Schema() *asn1.Schema { return asn1.ReflectSchema[recS]() }

func TestSchemaFor_Recursive(t *testing.T) {
	t.Parallel()
	a, b := schemaFor[recA](t), schemaFor[recB](t)
	if c := a.Components[0]; c.Schema != b || !slices.Equal(c.Taggings, []asn1.Tagging{{Tag: ctx1}}) {
		t.Errorf("recA.B = %+v, want schema of recB with [1] IMPLICIT", c)
	}
	if c := b.Components[0]; c.Schema != a || !slices.Equal(c.Taggings, []asn1.Tagging{{Tag: ctx2, Explicit: true}}) {
		t.Errorf("recB.A = %+v, want schema of recA with [2] EXPLICIT", c)
	}
	if c := b.Components[1].Schema.Elem; c.Schema != a || c.Tag() != app0 {
		t.Errorf("recB.As elem = %+v, want schema of recA", c)
	}
	if l := schemaFor[recList](t); l.Elem.Schema != l {
		t.Error("elem of recList is not recList")
	}
	x, s := schemaFor[recX](t), schemaFor[recS](t)
	if !slices.Equal(x.Taggings, []asn1.Tagging{{Tag: ctx2, Explicit: true}}) || len(x.Components) != 1 || x.Components[0].Schema != x {
		t.Errorf("recX = %+v, want [2] EXPLICIT SEQUENCE referencing recX", x)
	}
	if c := s.Components[0]; c.Schema != x || c.Tag() != x.Tag() {
		t.Errorf("recS.X = %+v, want schema of recX", c)
	}
}

type (
	nestedChoice            struct{}
	nestedChoiceBadRef      struct{}
	nestedChoiceModifiedRef struct{}
	nilDefiner              int
	directRef               int
	invalidDefiner          int
	modifiedCompRef         struct{ A int }
	modifiedCompRefConstr   struct{ A int }
	modifiedElemRef         []int
	badForeignChild         struct{ A int }
	panickingDefiner        int
	clonedConstraints       struct{ A int }
	clonedSchemaConstraints int
)

var (
	clonedSchemaUpper = new(big.Int).Add(new(big.Int).SetUint64(1<<63), big.NewInt(100))
	clonedCompUpper   = new(big.Int).Add(new(big.Int).SetUint64(1<<63), big.NewInt(50))
)

var (
	foreignSchema    = &asn1.Schema{Builtin: asn1.BuiltinBoolean, Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}}
	nestedChoiceElem = asn1.Component{Schema: asn1.ComponentSchema[dnsName]()}
)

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
				Name:     "pair",
				Taggings: []asn1.Tagging{{Tag: ctx1}},
				Schema: &asn1.Schema{
					Builtin:    asn1.BuiltinSequence,
					Extensible: true,
					Components: []asn1.Component{
						{Name: "name", Schema: asn1.ComponentSchema[dnsName]()},
						{Name: "foreign", Taggings: []asn1.Tagging{{Tag: ctx2}}, Schema: foreignSchema},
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
		Components: []asn1.Component{{
			Name:   "badList",
			Schema: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: asn1.ComponentSchema[chan int]()}},
		}},
	}
}

func (nestedChoiceModifiedRef) ASN1Schema() *asn1.Schema {
	r := asn1.ComponentSchema[int]()
	r.Name = "mutated"
	return &asn1.Schema{
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{{
			Name:   "items",
			Schema: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: r}},
		}},
	}
}

func (nilDefiner) ASN1Schema() *asn1.Schema       { return nil }
func (directRef) ASN1Schema() *asn1.Schema        { return asn1.ComponentSchema[int]() }
func (invalidDefiner) ASN1Schema() *asn1.Schema   { return &asn1.Schema{} }
func (panickingDefiner) ASN1Schema() *asn1.Schema { panic("test") }

func (modifiedCompRef) ASN1Schema() *asn1.Schema {
	r := asn1.ComponentSchema[int]()
	r.Name = "mutated"
	return &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a", Schema: r}}}
}

func (modifiedCompRefConstr) ASN1Schema() *asn1.Schema {
	r := asn1.ComponentSchema[int]()
	r.Constraints = &asn1.Constraints{}
	return &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a", Schema: r}}}
}

func (modifiedElemRef) ASN1Schema() *asn1.Schema {
	r := asn1.ComponentSchema[int]()
	r.Builtin = asn1.BuiltinBoolean
	return &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: r}}
}

func (badForeignChild) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:    asn1.BuiltinSequence,
		Components: []asn1.Component{{Name: "bad", Schema: &asn1.Schema{}}},
	}
}

func (clonedConstraints) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{{
			Name:        "a",
			Schema:      &asn1.Schema{Builtin: asn1.BuiltinInteger},
			Constraints: &asn1.Constraints{Value: asn1.Bounds{Upper: clonedCompUpper}},
		}},
	}
}

func (clonedSchemaConstraints) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{Value: asn1.Bounds{Upper: clonedSchemaUpper}},
	}
}

// ComponentSchema references inside nested anonymous schemas and foreign
// schemas are resolved without mutating the caller's schema values.
func TestSchemaFor_CustomSchema(t *testing.T) {
	t.Parallel()
	s := schemaFor[nestedChoice](t)
	dns := schemaFor[dnsName](t)
	if got := s.Components[0].Schema.Elem.Schema; got != dns {
		t.Errorf("names.Elem.Schema = %p, want %p", got, dns)
	}
	if err := nestedChoiceElem.Schema.Validate(); err == nil {
		t.Error("SchemaFor() mutated caller's unresolved ComponentSchema into a valid schema")
	}
	pair := s.Components[1].Schema
	if got := pair.Components[0].Schema; got != dns {
		t.Errorf("pair.name.Schema = %p, want %p", got, dns)
	}
	if c := pair.Components[1]; c.Schema.Tag() != foreignSchema.Tag() || !slices.Equal(c.Taggings, []asn1.Tagging{{Tag: ctx2}}) {
		t.Errorf("pair.foreign = %+v, want foreign schema with [2] IMPLICIT", c)
	}
	if got := pair.Extensions[0].Schema; got != s {
		t.Errorf("pair.child.Schema = %p, want recursive %p", got, s)
	}
	if got := pair.Components2[0].Schema; got != dns {
		t.Errorf("pair.tail.Schema = %p, want %p", got, dns)
	}

	origComp := new(big.Int).Set(clonedCompUpper)
	cc := schemaFor[clonedConstraints](t)
	clonedCompUpper.SetInt64(0)
	if got := cc.Components[0].Constraints.Value.Upper.(*big.Int); got.Cmp(origComp) != 0 {
		t.Errorf("component Constraints big.Int mutated to %v, want %v", got, origComp)
	}

	origSchema := new(big.Int).Set(clonedSchemaUpper)
	cs := schemaFor[clonedSchemaConstraints](t)
	clonedSchemaUpper.SetInt64(0)
	if got := cs.Constraints.Value.Upper.(*big.Int); got.Cmp(origSchema) != 0 {
		t.Errorf("schema Constraints big.Int mutated to %v, want %v", got, origSchema)
	}
}

func schemaError[T any]() error {
	_, err := asn1.SchemaFor[T]()
	return err
}

func TestSchemaFor_Error(t *testing.T) {
	t.Parallel()
	type selfPointer *selfPointer
	type inner struct{ Bad chan int }
	type outer struct{ List []inner }
	_, nilErr := asn1.SchemaForType(nil)

	tests := map[string]error{
		"NilType":           nilErr,
		"Chan":              schemaError[chan int](),
		"Map":               schemaError[map[string]int](),
		"Func":              schemaError[func()](),
		"Uintptr":           schemaError[uintptr](),
		"IterSeq2":          schemaError[iter.Seq2[int, int]](),
		"NestedUnsupported": schemaError[outer](),
		"StructTag": schemaError[struct {
			A int `asn1:"bad"`
		}](),
		"SelfPointer":           schemaError[selfPointer](),
		"NilDefiner":            schemaError[nilDefiner](),
		"DirectRef":             schemaError[directRef](),
		"InvalidDefiner":        schemaError[invalidDefiner](),
		"ForeignInvalid":        schemaError[badForeignChild](),
		"ModifiedCompRef":       schemaError[modifiedCompRef](),
		"ModifiedCompRefConstr": schemaError[modifiedCompRefConstr](),
		"ModifiedElemRef":       schemaError[modifiedElemRef](),
		"NestedBadRef":          schemaError[nestedChoiceBadRef](),
		"NestedModifiedRef":     schemaError[nestedChoiceModifiedRef](),
	}
	for name, err := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err == nil {
				t.Error("SchemaFor() returned nil error, want error")
			}
		})
	}
	if a, b := schemaError[outer](), schemaError[outer](); a == nil || b == nil || a.Error() != b.Error() {
		t.Errorf("SchemaFor() errors differ: %v, %v", a, b)
	}
}

// A panic in ASN1Schema occurs again in each SchemaFor call.
func TestSchemaFor_Panic(t *testing.T) {
	t.Parallel()
	for range 2 {
		func() {
			defer func() {
				if r := recover(); r != "test" {
					t.Errorf("SchemaFor() panic = %v, want %q", r, "test")
				}
			}()
			_, _ = asn1.SchemaFor[panickingDefiner]()
		}()
	}
}

func TestSchemaFor_Caching(t *testing.T) {
	t.Parallel()
	type plain struct{ A int }
	if a, b := schemaFor[plain](t), schemaFor[plain](t); a != b {
		t.Error("SchemaFor() returned different pointers for reflected type")
	}
	if a, b := schemaFor[bindReq](t), schemaFor[*bindReq](t); a != b {
		t.Error("SchemaFor() returned different pointers for T and *T")
	}
	s, err := asn1.SchemaForType(reflect.TypeFor[dnsName]())
	if err != nil {
		t.Fatalf("SchemaForType() error = %v", err)
	}
	if s != schemaFor[dnsName](t) {
		t.Error("SchemaForType() and SchemaFor() returned different pointers")
	}

	type leaf struct{ V dnsName }
	type node struct {
		Next  *node
		Leafs []leaf `asn1:"tag:1"`
	}
	schemas := make([]*asn1.Schema, 16)
	var wg sync.WaitGroup
	for i := range schemas {
		wg.Go(func() {
			s, err := asn1.SchemaFor[node]()
			if err != nil {
				t.Errorf("SchemaFor() error = %v", err)
				return
			}
			if got := s.Components[1].Schema.Elem.Schema.Components[0].Tag(); got != ctx2 {
				t.Errorf("leaf.V tag = %v, want %v", got, ctx2)
			}
			schemas[i] = s
		})
	}
	wg.Wait()
	for _, got := range schemas {
		if got != schemas[0] {
			t.Fatal("concurrent SchemaFor() returned different pointers")
		}
	}
}

type (
	taggedChoiceAlts struct {
		asn1.Choice
		A *int    `asn1:"tag:0"`
		B *string `asn1:"tag:1"`
	}
	taggedChoiceIface interface {
		isTaggedChoice(_ asn1.ChoiceOf[taggedChoiceAlts])
	}
	plainDefinerAlts struct {
		A int
		B string
	}
	plainDefinerChoiceIface interface {
		isPlainDefiner(_ asn1.ChoiceOf[plainDefinerAlts])
	}
	badChoiceBuiltinAlts struct {
		asn1.Choice
		A *int
	}
	badChoiceBuiltinIface interface {
		isBadBuiltin(_ asn1.ChoiceOf[badChoiceBuiltinAlts])
	}
)

func (taggedChoiceAlts) ASN1Schema() *asn1.Schema {
	return asn1.ReflectSchema[taggedChoiceAlts](asn1.Explicit(app0))
}
func (plainDefinerAlts) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{
			{Name: "a", Schema: asn1.ComponentSchema[int]()},
			{Name: "b", Schema: asn1.ComponentSchema[string]()},
		},
	}
}
func (badChoiceBuiltinAlts) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinSequence}
}

func TestSchemaFor_Choice(t *testing.T) {
	t.Parallel()
	type filter struct {
		asn1.Choice
		And []filter `asn1:"tag:0"`
		Not *filter  `asn1:"tag:2"`
		asn1.Extensible
		Eq *string `asn1:"tag:3"`
	}
	type opAlts struct {
		asn1.Choice
		Bind   *bindReq `asn1:"application,tag:0"`
		Search *string  `asn1:"tag:3"`
	}
	type protocolOp interface {
		isProtocolOp(_ asn1.ChoiceOf[opAlts])
	}
	type wrapper struct {
		TaggedCh taggedChoiceIface `asn1:"tag:3"`
	}

	fs := schemaFor[filter](t)
	if fs.Builtin != asn1.BuiltinChoice || fs.Tag() != 0 || !fs.Extensible {
		t.Fatalf("filter = %+v, want untagged extensible CHOICE", fs)
	}
	if len(fs.Components) != 2 || len(fs.Extensions) != 1 {
		t.Fatalf("filter components=%d extensions=%d, want 2, 1", len(fs.Components), len(fs.Extensions))
	}
	if not := fs.Components[1]; not.Schema != fs || !slices.Equal(not.Taggings, []asn1.Tagging{{Tag: ctx2, Explicit: true}}) {
		t.Errorf("filter.Not = %+v, want recursive [2] EXPLICIT", not)
	}

	op := schemaFor[protocolOp](t)
	if op.Builtin != asn1.BuiltinChoice || op.Name != "protocolOp" || len(op.Components) != 2 {
		t.Errorf("protocolOp = %+v", op)
	}

	tc := schemaFor[taggedChoiceIface](t)
	if tc.Builtin != asn1.BuiltinChoice || !slices.Equal(tc.Taggings, []asn1.Tagging{{Tag: app0, Explicit: true}}) {
		t.Errorf("taggedChoiceIface = %+v, want [APPLICATION 0] EXPLICIT CHOICE", tc)
	}
	// ReflectSchema ignores SchemaDefiner on the alternatives struct.
	if rs := asn1.ReflectSchema[taggedChoiceIface](); rs.Builtin != asn1.BuiltinChoice || len(rs.Taggings) != 0 {
		t.Errorf("ReflectSchema[taggedChoiceIface] = %+v, want untagged CHOICE", rs)
	}
	// SchemaDefiner on T does not require asn1.Choice or nilable fields on T.
	if pd := schemaFor[plainDefinerChoiceIface](t); pd.Builtin != asn1.BuiltinChoice || len(pd.Components) != 2 {
		t.Errorf("plainDefinerChoiceIface = %+v, want 2-alternative CHOICE", pd)
	}
	if ws := schemaFor[wrapper](t); ws.Components[0].Taggings[0].Explicit {
		t.Errorf("TaggedCh tagging = %v, want IMPLICIT (replaces outer tag)", ws.Components[0].Taggings)
	}

	type nonChoiceStruct struct{ A *int }
	type missingMarkerIface interface {
		isBad(_ asn1.ChoiceOf[nonChoiceStruct])
	}
	for name, err := range map[string]error{
		"MissingChoice": schemaError[missingMarkerIface](),
		"AltsWrongType": schemaError[badChoiceBuiltinIface](),
	} {
		t.Run("Error/"+name, func(t *testing.T) {
			t.Parallel()
			if err == nil {
				t.Error("SchemaFor() error = nil, want error")
			}
		})
	}
}

type (
	tagModeChoice struct {
		asn1.Choice
		A *int `asn1:"tag:0"`
	}
	tagModeIface interface {
		isTagMode(_ asn1.ChoiceOf[tagModeChoice])
	}
	tagModeFields struct {
		Choice tagModeChoice     `asn1:"tag:0"`
		Iface  tagModeIface      `asn1:"tag:1"`
		Open   any               `asn1:"tag:2"`
		Tagged taggedChoiceIface `asn1:"tag:3"`
		Int    int               `asn1:"tag:4"`
	}
	tagModeNested   struct{}
	tagModeReplaced struct{}
	tagModeManual   struct{}
)

func (tagModeNested) ASN1Schema() *asn1.Schema {
	inner := asn1.ReflectSchema[tagModeFields]()
	inner.Components[0] = inner.Components[0].With(asn1.Explicit(ctx1))
	inner.Components[4] = inner.Components[4].With(asn1.Explicit(ctx1))
	return &asn1.Schema{
		Builtin:    asn1.BuiltinSequence,
		Components: []asn1.Component{{Name: "inner", Taggings: []asn1.Tagging{{Tag: ctx2}}, Schema: inner}},
	}
}

func (tagModeReplaced) ASN1Schema() *asn1.Schema {
	inner := asn1.ReflectSchema[tagModeFields]()
	inner.Components = inner.Components[4:]
	inner.Components[0].Schema = &asn1.Schema{Builtin: asn1.BuiltinOpen}
	return &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: inner}}
}

func (tagModeManual) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "choice", Taggings: []asn1.Tagging{{Tag: ctx0}}, Schema: asn1.ComponentSchema[tagModeChoice]()},
		},
	}
}

// A struct tag without "explicit" or "implicit" uses EXPLICIT tagging only for
// an untagged CHOICE or open type.
func TestSchemaFor_TagMode(t *testing.T) {
	t.Parallel()
	imp := func(tag asn1.Tag) asn1.Tagging { return asn1.Tagging{Tag: tag} }
	exp := func(tag asn1.Tag) asn1.Tagging { return asn1.Tagging{Tag: tag, Explicit: true} }
	ctx3, ctx4 := asn1.ClassContextSpecific|3, asn1.ClassContextSpecific|4
	check := func(name string, cs []asn1.Component, want [][]asn1.Tagging) {
		t.Helper()
		if len(cs) != len(want) {
			t.Fatalf("%s has %d components, want %d", name, len(cs), len(want))
		}
		for i, c := range cs {
			if !slices.Equal(c.Taggings, want[i]) {
				t.Errorf("%s.%s taggings = %v, want %v", name, c.Name, c.Taggings, want[i])
			}
		}
	}
	check("tagModeFields", schemaFor[tagModeFields](t).Components, [][]asn1.Tagging{
		{exp(ctx0)}, {exp(ctx1)}, {exp(ctx2)}, {imp(ctx3)}, {imp(ctx4)},
	})

	nested := schemaFor[tagModeNested](t).Components[0]
	if !slices.Equal(nested.Taggings, []asn1.Tagging{imp(ctx2)}) {
		t.Errorf("tagModeNested.inner taggings = %v, want [2] IMPLICIT", nested.Taggings)
	}
	check("tagModeNested.inner", nested.Schema.Components, [][]asn1.Tagging{
		{exp(ctx1), exp(ctx0)}, {exp(ctx1)}, {exp(ctx2)}, {imp(ctx3)}, {exp(ctx1), imp(ctx4)},
	})

	check("tagModeReplaced", schemaFor[tagModeReplaced](t).Elem.Schema.Components, [][]asn1.Tagging{{exp(ctx4)}})

	// The unresolved result of ReflectSchema is not changed by SchemaFor.
	if got := asn1.ReflectSchema[tagModeFields]().Components[0].Taggings[0].String(); got != ctx0.String() {
		t.Errorf("unresolved tagging = %q, want %q", got, ctx0.String())
	}
	unresolved := asn1.ReflectSchema[tagModeFields]()
	unresolved.Components = unresolved.Components[4:]
	unresolved.Components[0].Schema = &asn1.Schema{Builtin: asn1.BuiltinInteger}
	if err := unresolved.Validate(); err == nil {
		t.Error("Validate() with an unresolved tagging = nil, want error")
	}
	if err := schemaError[tagModeManual](); err == nil {
		t.Error("SchemaFor[tagModeManual]() error = nil, want error for IMPLICIT tag on a CHOICE")
	}

	type implicit struct {
		Int    int               `asn1:"implicit,tag:0"`
		Tagged taggedChoiceIface `asn1:"tag:1,implicit"`
	}
	check("implicit", schemaFor[implicit](t).Components, [][]asn1.Tagging{{imp(ctx0)}, {imp(ctx1)}})
	type implicitChoice struct {
		F tagModeChoice `asn1:"implicit,tag:0"`
	}
	type implicitIface struct {
		F tagModeIface `asn1:"implicit,tag:0"`
	}
	type implicitOpen struct {
		F any `asn1:"implicit,tag:0"`
	}
	for name, err := range map[string]error{
		"ImplicitChoice": schemaError[implicitChoice](),
		"ImplicitIface":  schemaError[implicitIface](),
		"ImplicitOpen":   schemaError[implicitOpen](),
	} {
		if err == nil {
			t.Errorf("%s: SchemaFor() error = nil, want error", name)
		}
	}
}

func TestSchemaFor_Set(t *testing.T) {
	t.Parallel()
	type extGroup struct {
		X int `asn1:"tag:10"`
	}
	type person struct {
		asn1.Set
		Name   string
		Age    *int `asn1:"optional"`
		_      asn1.Extensible
		Ext    *extGroup `asn1:"group"`
		_      asn1.Extensible
		Active bool
	}

	ps := schemaFor[person](t)
	if ps.Builtin != asn1.BuiltinSet || ps.Tag() != asn1.TagSet || !ps.Extensible {
		t.Fatalf("person = %+v, want extensible SET", ps)
	}
	if len(ps.Components) != 2 || len(ps.Extensions) != 1 || len(ps.Components2) != 1 {
		t.Fatalf("person counts = (%d, %d, %d), want (2, 1, 1)", len(ps.Components), len(ps.Extensions), len(ps.Components2))
	}
}

type tagByteInt int

func (tagByteInt) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}},
	}
}

func TestSchemaFor_TagConstraints(t *testing.T) {
	t.Parallel()
	type tagged struct {
		Version int        `asn1:"value:3"`
		Offset  int        `asn1:"value:-128..127"`
		Count   int        `asn1:"value:0..MAX"`
		Port    int        `asn1:"tag:0,value:0..65535,..."`
		Name    string     `asn1:"size:1..64"`
		Hash    []byte     `asn1:"size:32"`
		Items   []int      `asn1:"size:1..MAX,..."`
		Narrow  tagByteInt `asn1:"value:0..10,..."`
	}
	want := []*asn1.Constraints{
		{Value: asn1.Bounds{Lower: int64(3), Upper: int64(3)}},
		{Value: asn1.Bounds{Lower: int64(-128), Upper: int64(127)}},
		{Value: asn1.Bounds{Lower: int64(0)}},
		{Value: asn1.Bounds{Lower: int64(0), Upper: int64(65535)}, Extensible: true},
		{Size: asn1.Bounds{Lower: int64(1), Upper: int64(64)}},
		{Size: asn1.Bounds{Lower: int64(32), Upper: int64(32)}},
		{Size: asn1.Bounds{Lower: int64(1)}, Extensible: true},
		{Value: asn1.Bounds{Lower: int64(0), Upper: int64(10)}, Extensible: true},
	}

	s := schemaFor[tagged](t)
	if len(s.Components) != len(want) {
		t.Fatalf("len(Components) = %d, want %d", len(s.Components), len(want))
	}
	for i, c := range s.Components {
		if c.Constraints == nil || *c.Constraints != *want[i] {
			t.Errorf("component %s constraints = %+v, want %+v", c.Name, c.Constraints, want[i])
		}
	}

	type choiceTagged struct {
		asn1.Choice
		ID   *int    `asn1:"tag:0,value:1..100"`
		Name *string `asn1:"tag:1,size:1..32"`
	}
	cs := schemaFor[choiceTagged](t)
	wantChoice := []*asn1.Constraints{
		{Value: asn1.Bounds{Lower: int64(1), Upper: int64(100)}},
		{Size: asn1.Bounds{Lower: int64(1), Upper: int64(32)}},
	}
	for i, c := range cs.Components {
		if c.Constraints == nil || *c.Constraints != *wantChoice[i] {
			t.Errorf("choice %s constraints = %+v, want %+v", c.Name, c.Constraints, wantChoice[i])
		}
	}

	type valueOnString struct {
		S string `asn1:"value:0..10"`
	}
	type sizeOnInt struct {
		N int `asn1:"size:1..10"`
	}
	type disjointSerial struct {
		X tagByteInt `asn1:"value:300..400"`
	}
	type badTagSyntax struct {
		N int `asn1:"value:10..5"`
	}
	for name, err := range map[string]error{
		"ValueOnString":  schemaError[valueOnString](),
		"SizeOnInt":      schemaError[sizeOnInt](),
		"DisjointSerial": schemaError[disjointSerial](),
		"BadTagSyntax":   schemaError[badTagSyntax](),
	} {
		if err == nil {
			t.Errorf("%s: SchemaFor() error = nil, want error", name)
		}
	}
}
