package asn1_test

import (
	"fmt"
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
	dnsName    string
	bindReq    struct{ Version int }
	replaced   struct{ A int }
	ptrDefiner int

	taggedChoiceAlts struct {
		asn1.Choice
		A *int    `asn1:"tag:0"`
		B *string `asn1:"tag:1"`
	}
	taggedChoiceIface interface {
		isTaggedChoice(_ asn1.ChoiceOf[taggedChoiceAlts])
	}

	binMarshaler   struct{}
	binUnmarshaler struct{}
	binAppender    struct{}
)

func (dnsName) ASN1Schema() *asn1.Schema {
	return (&asn1.Schema{Builtin: asn1.BuiltinIA5String}).With(asn1.Implicit(ctx2))
}

func (bindReq) ASN1Schema() *asn1.Schema {
	return asn1.ReflectSchema[bindReq](asn1.Implicit(app0))
}

func (replaced) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinOctetString}
}

func (*ptrDefiner) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinOctetString}
}

func (taggedChoiceAlts) ASN1Schema() *asn1.Schema {
	return asn1.ReflectSchema[taggedChoiceAlts](asn1.Explicit(app0))
}

func (binMarshaler) MarshalBinary() ([]byte, error)       { return nil, nil }
func (*binUnmarshaler) UnmarshalBinary([]byte) error      { return nil }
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
	type sequence struct{ A int }
	type set struct {
		asn1.Set
		A int
	}
	type choice struct {
		asn1.Choice
		A *int
	}
	type choiceIface interface {
		isChoice(_ asn1.ChoiceOf[choice])
	}
	tests := map[string]struct {
		s           *asn1.Schema
		builtin     asn1.Builtin
		elemBuiltin asn1.Builtin
	}{
		"Bool":              {s: schemaFor[bool](t), builtin: asn1.BuiltinBoolean},
		"Int":               {s: schemaFor[int](t), builtin: asn1.BuiltinInteger},
		"BigInt":            {s: schemaFor[*big.Int](t), builtin: asn1.BuiltinInteger},
		"DefinedInt":        {s: schemaFor[reflect.Kind](t), builtin: asn1.BuiltinEnumerated},
		"Float32":           {s: schemaFor[float32](t), builtin: asn1.BuiltinReal},
		"Float64":           {s: schemaFor[float64](t), builtin: asn1.BuiltinReal},
		"BigFloat":          {s: schemaFor[*big.Float](t), builtin: asn1.BuiltinReal},
		"String":            {s: schemaFor[string](t), builtin: asn1.BuiltinUTF8String},
		"Time":              {s: schemaFor[time.Time](t), builtin: asn1.BuiltinTime},
		"Duration":          {s: schemaFor[time.Duration](t), builtin: asn1.BuiltinDuration},
		"Bytes":             {s: schemaFor[[]byte](t), builtin: asn1.BuiltinOctetString},
		"ByteArray":         {s: schemaFor[[4]byte](t), builtin: asn1.BuiltinOctetString},
		"BinaryAppender":    {s: schemaFor[binAppender](t), builtin: asn1.BuiltinOctetString},
		"BinaryMarshaler":   {s: schemaFor[binMarshaler](t), builtin: asn1.BuiltinOctetString},
		"BinaryUnmarshaler": {s: schemaFor[binUnmarshaler](t), builtin: asn1.BuiltinOctetString},
		"ByteEnumSlice":     {s: schemaFor[[]byteEnum](t), builtin: asn1.BuiltinSequenceOf, elemBuiltin: asn1.BuiltinEnumerated},
		"Slice":             {s: schemaFor[[]dnsName](t), builtin: asn1.BuiltinSequenceOf, elemBuiltin: asn1.BuiltinIA5String},
		"Array":             {s: schemaFor[[3]int](t), builtin: asn1.BuiltinSequenceOf, elemBuiltin: asn1.BuiltinInteger},
		"Seq":               {s: schemaFor[iter.Seq[int]](t), builtin: asn1.BuiltinSequenceOf, elemBuiltin: asn1.BuiltinInteger},
		"SetOfByte":         {s: schemaFor[asn1.SetOf[byte]](t), builtin: asn1.BuiltinSetOf, elemBuiltin: asn1.BuiltinInteger},
		"Struct":            {s: schemaFor[sequence](t), builtin: asn1.BuiltinSequence},
		"Set":               {s: schemaFor[set](t), builtin: asn1.BuiltinSet},
		"Choice":            {s: schemaFor[choice](t), builtin: asn1.BuiltinChoice},
		"ChoiceInterface":   {s: schemaFor[choiceIface](t), builtin: asn1.BuiltinChoice},
		"Interface":         {s: schemaFor[any](t), builtin: asn1.BuiltinOpen},
		"Pointer":           {s: schemaFor[**int](t), builtin: asn1.BuiltinInteger},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.s.Builtin != tt.builtin {
				t.Errorf("Builtin = %v, want %v", tt.s.Builtin, tt.builtin)
			}
			if tt.elemBuiltin != 0 && (tt.s.Elem == nil || tt.s.Elem.Schema.Builtin != tt.elemBuiltin) {
				t.Errorf("Elem = %+v, want %v", tt.s.Elem, tt.elemBuiltin)
			}
		})
	}
}

func TestSchemaFor_SchemaDefiner(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		s        *asn1.Schema
		builtin  asn1.Builtin
		taggings []asn1.Tagging
	}{
		"Tagged":          {schemaFor[dnsName](t), asn1.BuiltinIA5String, []asn1.Tagging{{Tag: ctx2}}},
		"ReflectSchema":   {schemaFor[bindReq](t), asn1.BuiltinSequence, []asn1.Tagging{{Tag: app0}}},
		"Replaced":        {schemaFor[replaced](t), asn1.BuiltinOctetString, nil},
		"PointerReceiver": {schemaFor[ptrDefiner](t), asn1.BuiltinOctetString, nil},
		"ChoiceInterface": {schemaFor[taggedChoiceIface](t), asn1.BuiltinChoice, []asn1.Tagging{{Tag: app0, Explicit: true}}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.s.Builtin != tt.builtin || !slices.Equal(tt.s.Taggings, tt.taggings) {
				t.Errorf("schema = %v %v, want %v %v", tt.s.Taggings, tt.s.Builtin, tt.taggings, tt.builtin)
			}
		})
	}
}

func TestSchemaFor_Components(t *testing.T) {
	t.Parallel()
	type group struct{ G1, G2 int }
	type sequence struct {
		Plain    int
		Implicit dnsName `asn1:"application,tag:0"`
		Explicit dnsName `asn1:"explicit,tag:1"`
		Optional *int    `asn1:"optional"`
		asn1.Extensible
		Added int
		Group *group `asn1:"group"`
		_     asn1.Extensible
		Root  int
	}
	type choice struct {
		asn1.Choice
		A *int `asn1:"tag:0"`
		asn1.Extensible
		B *dnsName `asn1:"tag:1"`
	}
	type choiceIface interface {
		isChoice(_ asn1.ChoiceOf[choice])
	}
	intS, dnsS := schemaFor[int](t), schemaFor[dnsName](t)
	alternatives := []asn1.Component{{Name: "A", Taggings: []asn1.Tagging{{Tag: ctx0}}, Schema: intS}}
	extAlternatives := []asn1.Component{{Name: "B", Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: dnsS}}
	tests := map[string]struct {
		s                 *asn1.Schema
		root, ext, second []asn1.Component
	}{
		"Sequence": {
			s: schemaFor[sequence](t),
			root: []asn1.Component{
				{Name: "Plain", Schema: intS},
				{Name: "Implicit", Taggings: []asn1.Tagging{{Tag: app0}}, Schema: dnsS},
				{Name: "Explicit", Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}, Schema: dnsS},
				{Name: "Optional", Schema: intS, Optional: true},
			},
			ext: []asn1.Component{
				{Name: "Added", Schema: intS},
				{Name: "G1", Schema: intS, ExtensionGroup: 1},
				{Name: "G2", Schema: intS, ExtensionGroup: 1},
			},
			second: []asn1.Component{{Name: "Root", Schema: intS}},
		},
		"Choice":          {s: schemaFor[choice](t), root: alternatives, ext: extAlternatives},
		"ChoiceInterface": {s: schemaFor[choiceIface](t), root: alternatives, ext: extAlternatives},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !tt.s.Extensible {
				t.Error("schema is not extensible")
			}
			if !reflect.DeepEqual(tt.s.Components, tt.root) {
				t.Errorf("Components = %+v, want %+v", tt.s.Components, tt.root)
			}
			if !reflect.DeepEqual(tt.s.Extensions, tt.ext) {
				t.Errorf("Extensions = %+v, want %+v", tt.s.Extensions, tt.ext)
			}
			if !reflect.DeepEqual(tt.s.Components2, tt.second) {
				t.Errorf("Components2 = %+v, want %+v", tt.s.Components2, tt.second)
			}
		})
	}
}

func TestSchemaFor_Constraints(t *testing.T) {
	t.Parallel()
	type tagged struct {
		Value   int    `asn1:"value:-128..127"`
		NoUpper int    `asn1:"value:0..MAX,..."`
		Size    string `asn1:"size:1..64"`
	}
	components := schemaFor[tagged](t).Components
	tests := map[string]struct {
		got  *asn1.Constraints
		want asn1.Constraints
	}{
		"ByteArray":  {schemaFor[[4]byte](t).Constraints, asn1.Constraints{Size: asn1.Bounds{Lower: 4, Upper: 4}}},
		"Array":      {schemaFor[[3]int](t).Constraints, asn1.Constraints{Size: asn1.Bounds{Lower: 3, Upper: 3}}},
		"Value":      {components[0].Constraints, asn1.Constraints{Value: asn1.Bounds{Lower: -128, Upper: 127}}},
		"Extensible": {components[1].Constraints, asn1.Constraints{Value: asn1.Bounds{Lower: 0}, Extensible: true}},
		"Size":       {components[2].Constraints, asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 64}}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.got == nil || describe(*tt.got) != describe(tt.want) {
				t.Errorf("Constraints = %+v, want %+v", tt.got, tt.want)
			}
		})
	}
}

func TestReflectSchema(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		s        *asn1.Schema
		taggings []asn1.Tagging
	}{
		"IgnoresSchemaDefiner": {asn1.ReflectSchema[*bindReq](), nil},
		"Options":              {asn1.ReflectSchema[bindReq](asn1.Implicit(ctx1), asn1.Explicit(ctx2)), []asn1.Tagging{{Tag: ctx2, Explicit: true}, {Tag: ctx1}}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.s.Builtin != asn1.BuiltinSequence || len(tt.s.Components) != 1 || !slices.Equal(tt.s.Taggings, tt.taggings) {
				t.Errorf("ReflectSchema() = %+v, want SEQUENCE with 1 component and tags %v", tt.s, tt.taggings)
			}
		})
	}

	testPanics(t, map[string]func(){
		"Unsupported":    func() { asn1.ReflectSchema[chan int]() },
		"ImplicitOnOpen": func() { asn1.ReflectSchema[any](asn1.Implicit(ctx1)) },
		"WithSchema":     func() { asn1.ReflectSchema[int](asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinInteger})) },
	})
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

func (u usage) String() string {
	return map[usage]string{usageSign: "sign", usageEncrypt: "encrypt", usageAgree: "agree"}[u]
}

func TestNamedNumbers(t *testing.T) {
	t.Parallel()
	want := []asn1.NamedNumber{{Name: "light"}, {Name: "dark", Value: 1}, {Name: "black", Value: 2, Extension: true}}
	if got := asn1.NamedNumbers(shadeLight, shadeDark, asn1.Extensible{}, shadeBlack); !slices.Equal(got, want) {
		t.Errorf("NamedNumbers(shades) = %+v, want %+v", got, want)
	}
	want = []asn1.NamedNumber{{Value: -1}, {Value: math.MaxInt64}}
	if got := asn1.NamedNumbers(int8(-1), uint64(math.MaxInt64)); !slices.Equal(got, want) {
		t.Errorf("NamedNumbers(-1, MaxInt64) = %+v, want %+v", got, want)
	}

	testPanics(t, map[string]func(){
		"NotInteger":     func() { asn1.NamedNumbers("a") },
		"Nil":            func() { asn1.NamedNumbers(nil) },
		"Uintptr":        func() { asn1.NamedNumbers(uintptr(1)) },
		"Overflow":       func() { asn1.NamedNumbers(uint64(math.MaxInt64 + 1)) },
		"SecondMarker":   func() { asn1.NamedNumbers(1, asn1.Extensible{}, 2, asn1.Extensible{}, 3) },
		"TrailingMarker": func() { asn1.NamedNumbers(1, asn1.Extensible{}) },
	})
}

func TestNamedBits(t *testing.T) {
	t.Parallel()
	want := []asn1.NamedNumber{{Name: "sign"}, {Name: "encrypt", Value: 1}, {Name: "agree", Value: 8}}
	if got := asn1.NamedBits(usageSign, usageEncrypt, usageAgree); !slices.Equal(got, want) {
		t.Errorf("NamedBits(usages) = %+v, want %+v", got, want)
	}
	if got := asn1.NamedBits(uint64(1) << 63); !slices.Equal(got, []asn1.NamedNumber{{Value: 63}}) {
		t.Errorf("NamedBits(1 << 63) = %+v, want bit 63", got)
	}

	testPanics(t, map[string]func(){
		"NoBit":   func() { asn1.NamedBits(usage(0)) },
		"TwoBits": func() { asn1.NamedBits(usageSign | usageEncrypt) },
	})
}

type (
	recA struct {
		B *recB `asn1:"tag:1"`
	}
	recB struct {
		A  *recA `asn1:"explicit,tag:2"`
		As []recA
	}
	recList   []recList
	recChoice struct {
		asn1.Choice
		And []recChoice `asn1:"tag:0"`
		Not *recChoice  `asn1:"tag:2"`
	}
)

func (recA) ASN1Schema() *asn1.Schema { return asn1.ReflectSchema[recA](asn1.Implicit(app0)) }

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
	choice := schemaFor[recChoice](t)
	if c := choice.Components[1]; c.Schema != choice || !slices.Equal(c.Taggings, []asn1.Tagging{{Tag: ctx2, Explicit: true}}) {
		t.Errorf("recChoice.Not = %+v, want schema of recChoice with [2] EXPLICIT", c)
	}
}

type (
	nestedRefs       struct{}
	nilDefiner       int
	directRef        int
	invalidDefiner   int
	invalidNested    struct{ A int }
	modifiedRef      struct{ A int }
	panickingDefiner int

	nonChoiceAlts  struct{ A *int }
	nonChoiceIface interface {
		isNonChoice(_ asn1.ChoiceOf[nonChoiceAlts])
	}
	wrongBuiltinAlts  struct{ A *int }
	wrongBuiltinIface interface {
		isWrongBuiltin(_ asn1.ChoiceOf[wrongBuiltinAlts])
	}
)

var nestedRefsElem = asn1.Component{Schema: asn1.ComponentSchema[dnsName]()}

func (nestedRefs) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "names", Schema: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &nestedRefsElem}},
			{Name: "pair", Schema: &asn1.Schema{
				Builtin: asn1.BuiltinSequence,
				Components: []asn1.Component{
					{Name: "name", Schema: asn1.ComponentSchema[dnsName]()},
					{Name: "child", Schema: asn1.ComponentSchema[nestedRefs](), Optional: true},
				},
			}},
		},
	}
}

func (nilDefiner) ASN1Schema() *asn1.Schema       { return nil }
func (directRef) ASN1Schema() *asn1.Schema        { return asn1.ComponentSchema[int]() }
func (invalidDefiner) ASN1Schema() *asn1.Schema   { return &asn1.Schema{} }
func (panickingDefiner) ASN1Schema() *asn1.Schema { panic("test") }
func (wrongBuiltinAlts) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinSequence} }

func (invalidNested) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:    asn1.BuiltinSequence,
		Components: []asn1.Component{{Name: "bad", Schema: &asn1.Schema{}}},
	}
}

func (modifiedRef) ASN1Schema() *asn1.Schema {
	r := asn1.ComponentSchema[int]()
	r.Name = "mutated"
	return &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a", Schema: r}}}
}

// ComponentSchema references inside nested anonymous schemas are resolved
// without mutating the schema values of the SchemaDefiner.
func TestSchemaFor_NestedReferences(t *testing.T) {
	t.Parallel()
	s, dns := schemaFor[nestedRefs](t), schemaFor[dnsName](t)
	if got := s.Components[0].Schema.Elem.Schema; got != dns {
		t.Errorf("names element schema = %p, want %p", got, dns)
	}
	pair := s.Components[1].Schema
	if got := pair.Components[0].Schema; got != dns {
		t.Errorf("pair.name schema = %p, want %p", got, dns)
	}
	if got := pair.Components[1].Schema; got != s {
		t.Errorf("pair.child schema = %p, want recursive %p", got, s)
	}
	if err := nestedRefsElem.Schema.Validate(); err == nil {
		t.Error("SchemaFor() resolved the ComponentSchema of the SchemaDefiner in place")
	}
}

func TestSchemaFor_Error(t *testing.T) {
	t.Parallel()
	type selfPointer *selfPointer
	type inner struct{ Bad chan int }
	type outer struct{ List []inner }
	tests := map[string]reflect.Type{
		"Chan":              reflect.TypeFor[chan int](),
		"Uintptr":           reflect.TypeFor[uintptr](),
		"IterSeq2":          reflect.TypeFor[iter.Seq2[int, int]](),
		"NestedUnsupported": reflect.TypeFor[outer](),
		"SelfPointer":       reflect.TypeFor[selfPointer](),
		"StructTag": reflect.TypeFor[struct {
			A int `asn1:"bad"`
		}](),
		"SizeOnInteger": reflect.TypeFor[struct {
			A int `asn1:"size:1..10"`
		}](),
		"ImplicitChoice": reflect.TypeFor[struct {
			F tagModeChoice `asn1:"implicit,tag:0"`
		}](),
		"ImplicitOpen": reflect.TypeFor[struct {
			F any `asn1:"implicit,tag:0"`
		}](),
		"NilDefiner":         reflect.TypeFor[nilDefiner](),
		"DirectRef":          reflect.TypeFor[directRef](),
		"ModifiedRef":        reflect.TypeFor[modifiedRef](),
		"InvalidDefiner":     reflect.TypeFor[invalidDefiner](),
		"InvalidNested":      reflect.TypeFor[invalidNested](),
		"ChoiceOfNonChoice":  reflect.TypeFor[nonChoiceIface](),
		"ChoiceWrongBuiltin": reflect.TypeFor[wrongBuiltinIface](),
	}
	for name, typ := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := asn1.SchemaForType(typ); err == nil {
				t.Errorf("SchemaForType(%v) error = nil, want error", typ)
			}
		})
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
	tagModeChoice struct {
		asn1.Choice
		A *int `asn1:"tag:0"`
	}
	tagModeIface interface {
		isTagMode(_ asn1.ChoiceOf[tagModeChoice])
	}
	tagModeFields struct {
		Choice   tagModeChoice     `asn1:"tag:0"`
		Iface    tagModeIface      `asn1:"tag:1"`
		Open     any               `asn1:"tag:2"`
		Tagged   taggedChoiceIface `asn1:"tag:3"`
		Int      int               `asn1:"tag:4"`
		Implicit taggedChoiceIface `asn1:"implicit,tag:5"`
	}
	tagModeNested   struct{}
	tagModeReplaced struct{}
)

func (tagModeNested) ASN1Schema() *asn1.Schema {
	inner := asn1.ReflectSchema[tagModeFields]()
	inner.Components = []asn1.Component{
		inner.Components[0].With(asn1.Explicit(ctx1)),
		inner.Components[4].With(asn1.Explicit(ctx2)),
	}
	return &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: inner}}
}

func (tagModeReplaced) ASN1Schema() *asn1.Schema {
	inner := asn1.ReflectSchema[tagModeFields]()
	inner.Components = inner.Components[4:5]
	inner.Components[0].Schema = &asn1.Schema{Builtin: asn1.BuiltinOpen}
	return &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: inner}}
}

// A struct tag without "explicit" or "implicit" uses EXPLICIT tagging only for
// an untagged CHOICE or open type.
func TestSchemaFor_TagMode(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		components []asn1.Component
		want       []string
	}{
		"Fields": {schemaFor[tagModeFields](t).Components, []string{
			"[[0] EXPLICIT]", "[[1] EXPLICIT]", "[[2] EXPLICIT]", "[[3] IMPLICIT]", "[[4] IMPLICIT]", "[[5] IMPLICIT]",
		}},
		"Nested":   {schemaFor[tagModeNested](t).Elem.Schema.Components, []string{"[[1] EXPLICIT [0] EXPLICIT]", "[[2] EXPLICIT [4] IMPLICIT]"}},
		"Replaced": {schemaFor[tagModeReplaced](t).Elem.Schema.Components, []string{"[[4] EXPLICIT]"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, c := range tt.components {
				got = append(got, fmt.Sprint(c.Taggings))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("taggings = %q, want %q", got, tt.want)
			}
		})
	}
}
