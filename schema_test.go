package asn1_test

import (
	"math"
	"slices"
	"testing"

	"codello.dev/asn1"
)

const (
	app0 = asn1.ClassApplication | 0
	ctx0 = asn1.ClassContextSpecific | 0
	ctx1 = asn1.ClassContextSpecific | 1
	ctx2 = asn1.ClassContextSpecific | 2
)

func TestBuiltin(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		b          asn1.Builtin
		tag        asn1.Tag
		charString bool
	}{
		"BOOLEAN":          {b: asn1.BuiltinBoolean, tag: asn1.TagBoolean},
		"UTF8String":       {b: asn1.BuiltinUTF8String, tag: asn1.TagUTF8String, charString: true},
		"CHARACTER STRING": {b: asn1.BuiltinCharacterString, tag: asn1.TagCharacterString},
		"BMPString":        {b: asn1.BuiltinBMPString, tag: asn1.TagBMPString, charString: true},
		"SEQUENCE":         {b: asn1.BuiltinSequence, tag: asn1.TagSequence},
		"SEQUENCE OF":      {b: asn1.BuiltinSequenceOf, tag: asn1.TagSequence},
		"SET":              {b: asn1.BuiltinSet, tag: asn1.TagSet},
		"SET OF":           {b: asn1.BuiltinSetOf, tag: asn1.TagSet},
		"UTCTime":          {b: asn1.BuiltinUTCTime, tag: asn1.TagUTCTime},
		"CHOICE":           {b: asn1.BuiltinChoice},
		"open type":        {b: asn1.BuiltinOpen},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !tt.b.IsValid() {
				t.Error("IsValid() = false, want true")
			}
			if got := tt.b.IsRestrictedCharString(); got != tt.charString {
				t.Errorf("IsRestrictedCharString() = %v, want %v", got, tt.charString)
			}
			if got := tt.b.Tag(); got != tt.tag {
				t.Errorf("Tag() = %v, want %v", got, tt.tag)
			}
			if got := tt.b.String(); got != name {
				t.Errorf("String() = %q, want %q", got, name)
			}
		})
	}
	for _, b := range []asn1.Builtin{0, 255} {
		if b.IsValid() || b.Tag() != 0 {
			t.Errorf("Builtin %d: IsValid() = %v, Tag() = %v, want false, 0", b, b.IsValid(), b.Tag())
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

func TestSchemaAndComponent_Tag(t *testing.T) {
	t.Parallel()
	intSchema := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	taggedInt := intSchema.With(asn1.Implicit(ctx1))
	openSchema := &asn1.Schema{Builtin: asn1.BuiltinOpen}
	var nilSchema *asn1.Schema

	tests := map[string]struct {
		got  asn1.Tag
		want asn1.Tag
	}{
		"NilSchema":         {nilSchema.Tag(), 0},
		"BuiltinSchema":     {intSchema.Tag(), asn1.TagInteger},
		"TaggedSchema":      {taggedInt.Tag(), ctx1},
		"UntaggedOpen":      {openSchema.Tag(), 0},
		"UntaggedChoice":    {(&asn1.Schema{Builtin: asn1.BuiltinChoice}).Tag(), 0},
		"ComponentUntagged": {(asn1.Component{Schema: taggedInt}).Tag(), ctx1},
		"ComponentOverride": {(asn1.Component{Taggings: []asn1.Tagging{{Tag: ctx2}}, Schema: taggedInt}).Tag(), ctx2},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.got != tt.want {
				t.Errorf("Tag() = %v, want %v", tt.got, tt.want)
			}
		})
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
		"Implicit":        {base.With(asn1.Implicit(ctx1)), []asn1.Tagging{imp1}},
		"Explicit":        {base.With(asn1.Explicit(ctx1)), []asn1.Tagging{exp1}},
		"ImplicitOnto":    {base.With(asn1.Explicit(ctx1)).With(asn1.Implicit(ctx2)), []asn1.Tagging{imp2, exp1}},
		"ExplicitOnto":    {base.With(asn1.Implicit(ctx1)).With(asn1.Explicit(ctx2)), []asn1.Tagging{exp2, imp1}},
		"Sequential":      {base.With(asn1.Explicit(ctx1), asn1.Implicit(ctx2)), []asn1.Tagging{imp2, exp1}},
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
	testPanics(t, map[string]func(){
		"Nil":             func() { nilSchema.With(asn1.Explicit(ctx1)) },
		"ComponentSchema": func() { asn1.ComponentSchema[int]().With(asn1.Explicit(ctx1)) },
		"ImplicitOnOpen":  func() { open.With(asn1.Implicit(ctx1)) },
		"WithSchema":      func() { base.With(asn1.WithSchema(base)) },
	})
}

func TestComponent_With(t *testing.T) {
	t.Parallel()
	base := asn1.Component{Name: "x", Schema: &asn1.Schema{Builtin: asn1.BuiltinIA5String}}
	want := []asn1.Tagging{{Tag: ctx2, Explicit: true}, {Tag: ctx1}}
	for name, c := range map[string]asn1.Component{
		"Resolved":   base,
		"Unresolved": {Name: "x", Schema: asn1.ComponentSchema[int]()},
	} {
		if got := c.With(asn1.Implicit(ctx1), asn1.Explicit(ctx2)); !slices.Equal(got.Taggings, want) {
			t.Errorf("%s: Component.With() taggings = %v, want %v", name, got.Taggings, want)
		}
	}
	if len(base.Taggings) != 0 {
		t.Errorf("Component.With() modified its receiver: %v", base.Taggings)
	}

	open := &asn1.Schema{Builtin: asn1.BuiltinOpen}
	testPanics(t, map[string]func(){
		"ImplicitOnOpen": func() { (asn1.Component{Schema: open}).With(asn1.Implicit(ctx1)) },
		"WithSchema":     func() { base.With(asn1.WithSchema(base.Schema)) },
	})
}

func TestSchema_Validate(t *testing.T) {
	t.Parallel()
	intSchema := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	openSchema := &asn1.Schema{Builtin: asn1.BuiltinOpen}

	cyclic := &asn1.Schema{Builtin: asn1.BuiltinSequence}
	cyclic.Components = []asn1.Component{{Name: "next", Schema: cyclic, Optional: true}}

	cyclicChoice := &asn1.Schema{Builtin: asn1.BuiltinChoice}
	cyclicChoice.Components = []asn1.Component{
		{Name: "a", Taggings: []asn1.Tagging{{Tag: ctx0}}, Schema: intSchema},
		{Name: "self", Schema: cyclicChoice},
	}

	pureCyclicChoice := &asn1.Schema{Builtin: asn1.BuiltinChoice}
	pureCyclicChoice.Components = []asn1.Component{{Name: "self", Schema: pureCyclicChoice}}

	nestedChoice := &asn1.Schema{
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{
			{Name: "x", Taggings: []asn1.Tagging{{Tag: ctx0}}, Schema: intSchema},
			{Name: "y", Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: intSchema},
		},
	}
	openChoice := &asn1.Schema{
		Builtin:    asn1.BuiltinChoice,
		Components: []asn1.Component{{Name: "open", Schema: openSchema}},
	}

	// The tagging mode is unresolved, but the type of the component is resolved.
	unresolvedTagging := asn1.ReflectSchema[struct {
		A int `asn1:"tag:0"`
	}]()
	unresolvedTagging.Components[0].Schema = intSchema

	tests := map[string]struct {
		s       *asn1.Schema
		wantErr bool
	}{
		"ValidCyclic": {s: cyclic},
		"ValidChoiceWithGroup": {s: &asn1.Schema{
			Builtin:    asn1.BuiltinChoice,
			Extensible: true,
			Components: []asn1.Component{{Name: "a", Schema: intSchema}},
			Extensions: []asn1.Component{{Name: "b", Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: intSchema, ExtensionGroup: 1}},
		}},
		"ValidSetNestedChoice": {s: &asn1.Schema{
			Builtin: asn1.BuiltinSet,
			Components: []asn1.Component{
				{Name: "c", Schema: nestedChoice},
				{Name: "z", Taggings: []asn1.Tagging{{Tag: ctx2}}, Schema: intSchema},
			},
		}},
		"ValidChoiceSingleOpen": {s: openChoice},
		"ValidSetSingleOpen": {s: &asn1.Schema{
			Builtin:    asn1.BuiltinSet,
			Components: []asn1.Component{{Name: "open", Schema: openSchema}},
		}},
		"ValidSetTaggedOpens": {s: &asn1.Schema{
			Builtin: asn1.BuiltinSet,
			Components: []asn1.Component{
				{Name: "a", Taggings: []asn1.Tagging{{Tag: ctx0, Explicit: true}}, Schema: openSchema},
				{Name: "b", Taggings: []asn1.Tagging{{Tag: ctx1, Explicit: true}}, Schema: openSchema},
			},
		}},
		"ValidSequenceFull": {s: &asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Components: []asn1.Component{{Name: "a", Schema: intSchema}},
			Extensions: []asn1.Component{
				{Name: "b", Schema: intSchema},
				{Name: "g1", Schema: intSchema, ExtensionGroup: 1},
				{Name: "g2", Schema: intSchema, ExtensionGroup: 1},
			},
			Components2: []asn1.Component{{Name: "c", Schema: intSchema}},
		}},
		"ValidNamedNumbersInteger": {s: &asn1.Schema{
			Builtin:      asn1.BuiltinInteger,
			NamedNumbers: []asn1.NamedNumber{{Name: "zero", Value: 0}},
		}},
		"ValidNamedNumbersBitString": {s: &asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: []asn1.NamedNumber{{Name: "flag", Value: 0}},
		}},
		"ValidNamedNumbersEnum": {s: &asn1.Schema{
			Builtin:      asn1.BuiltinEnumerated,
			Extensible:   true,
			NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 1, Extension: true}},
		}},

		"Nil":                   {s: nil, wantErr: true},
		"ZeroBuiltin":           {s: &asn1.Schema{}, wantErr: true},
		"ReservedTag":           {s: &asn1.Schema{Builtin: asn1.BuiltinInteger, Taggings: []asn1.Tagging{{Tag: asn1.TagReserved}}}, wantErr: true},
		"CompReservedTag":       {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a", Taggings: []asn1.Tagging{{Tag: asn1.TagReserved}}, Schema: intSchema}}}, wantErr: true},
		"ExtensiblePrimitive":   {s: &asn1.Schema{Builtin: asn1.BuiltinInteger, Extensible: true}, wantErr: true},
		"NamedNumsInvalidType":  {s: &asn1.Schema{Builtin: asn1.BuiltinBoolean, NamedNumbers: []asn1.NamedNumber{{Name: "a"}}}, wantErr: true},
		"NamedExtOnInteger":     {s: &asn1.Schema{Builtin: asn1.BuiltinInteger, NamedNumbers: []asn1.NamedNumber{{Name: "a", Extension: true}}}, wantErr: true},
		"NamedExtNonExtEnum":    {s: &asn1.Schema{Builtin: asn1.BuiltinEnumerated, NamedNumbers: []asn1.NamedNumber{{Name: "a", Extension: true}}}, wantErr: true},
		"ElemOnNonList":         {s: &asn1.Schema{Builtin: asn1.BuiltinInteger, Elem: &asn1.Component{Schema: intSchema}}, wantErr: true},
		"ListNoElem":            {s: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf}, wantErr: true},
		"ElemNoSchema":          {s: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{}}, wantErr: true},
		"ElemOptional":          {s: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: intSchema, Optional: true}}, wantErr: true},
		"ElemDefault":           {s: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: intSchema, Default: 1}}, wantErr: true},
		"ElemExtGroup":          {s: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: intSchema, ExtensionGroup: 1}}, wantErr: true},
		"ComponentsOnNonStruct": {s: &asn1.Schema{Builtin: asn1.BuiltinInteger, Components: []asn1.Component{{Name: "a", Schema: intSchema}}}, wantErr: true},
		"ExtOnNonStruct":        {s: &asn1.Schema{Builtin: asn1.BuiltinInteger, Extensions: []asn1.Component{{Name: "a", Schema: intSchema}}}, wantErr: true},
		"CompNoSchema":          {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a"}}}, wantErr: true},
		"UnresolvedRef":         {s: asn1.ComponentSchema[int](), wantErr: true},
		"UnresolvedComp":        {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a", Schema: asn1.ComponentSchema[int]()}}}, wantErr: true},
		"UnresolvedElem":        {s: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: asn1.ComponentSchema[int]()}}, wantErr: true},
		"UnresolvedTagging":     {s: unresolvedTagging, wantErr: true},
		"ExtWithoutMarker":      {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Extensions: []asn1.Component{{Name: "a", Schema: intSchema}}}, wantErr: true},
		"Root2WithoutMarker":    {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Components2: []asn1.Component{{Name: "a", Schema: intSchema}}}, wantErr: true},
		"ChoiceEmpty":           {s: &asn1.Schema{Builtin: asn1.BuiltinChoice}, wantErr: true},
		"ChoiceNoRoot":          {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Extensible: true, Extensions: []asn1.Component{{Name: "a", Schema: intSchema}}}, wantErr: true},
		"ChoiceRoot2":           {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Extensible: true, Components: []asn1.Component{{Name: "a", Schema: intSchema}}, Components2: []asn1.Component{{Name: "b", Schema: intSchema}}}, wantErr: true},
		"ChoiceOptional":        {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "a", Schema: intSchema, Optional: true}}}, wantErr: true},
		"ChoiceDefault":         {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "a", Schema: intSchema, Default: 1}}}, wantErr: true},
		"RootExtGroup":          {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Extensible: true, Components: []asn1.Component{{Name: "a", Schema: intSchema, ExtensionGroup: 1}}}, wantErr: true},
		"Root2ExtGroup":         {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Extensible: true, Components2: []asn1.Component{{Name: "a", Schema: intSchema, ExtensionGroup: 1}}}, wantErr: true},
		"NegExtGroup":           {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Extensible: true, Extensions: []asn1.Component{{Name: "a", Schema: intSchema, ExtensionGroup: -1}}}, wantErr: true},
		"NonContigExtGroup": {s: &asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Extensions: []asn1.Component{
				{Name: "g1", Schema: intSchema, ExtensionGroup: 1},
				{Name: "mid", Schema: intSchema},
				{Name: "g2", Schema: intSchema, ExtensionGroup: 1},
			},
		}, wantErr: true},
		"OptionalAndDefault":       {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a", Schema: intSchema, Optional: true, Default: 1}}}, wantErr: true},
		"ImplicitOpen":             {s: &asn1.Schema{Builtin: asn1.BuiltinOpen, Taggings: []asn1.Tagging{{Tag: ctx1}}}, wantErr: true},
		"ImplicitChoice":           {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Taggings: []asn1.Tagging{{Tag: ctx1}}, Components: []asn1.Component{{Name: "a", Schema: intSchema}}}, wantErr: true},
		"ImplicitCompOpen":         {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "a", Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: openSchema}}}, wantErr: true},
		"ImplicitElemOpen":         {s: &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: openSchema}}, wantErr: true},
		"ChoiceDupTag":             {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "a", Schema: intSchema}, {Name: "b", Schema: intSchema}}}, wantErr: true},
		"ChoiceExtDupTag":          {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Extensible: true, Components: []asn1.Component{{Name: "a", Schema: intSchema}}, Extensions: []asn1.Component{{Name: "b", Schema: intSchema}}}, wantErr: true},
		"ChoiceNestedDupTag":       {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "c", Schema: nestedChoice}, {Name: "d", Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: intSchema}}}, wantErr: true},
		"ChoiceCyclicDupTag":       {s: cyclicChoice, wantErr: true},
		"ChoicePureCycle":          {s: pureCyclicChoice, wantErr: true},
		"SetSharedChoiceDupTag":    {s: &asn1.Schema{Builtin: asn1.BuiltinSet, Components: []asn1.Component{{Name: "a", Schema: nestedChoice}, {Name: "b", Schema: nestedChoice}}}, wantErr: true},
		"ChoiceOpenWithOther":      {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "a", Schema: openSchema}, {Name: "b", Taggings: []asn1.Tagging{{Tag: ctx0}}, Schema: intSchema}}}, wantErr: true},
		"ChoiceExtensibleOpen":     {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Extensible: true, Components: []asn1.Component{{Name: "a", Schema: openSchema}}}, wantErr: true},
		"ChoiceNestedOpen":         {s: &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "a", Schema: openChoice}, {Name: "b", Taggings: []asn1.Tagging{{Tag: ctx0}}, Schema: intSchema}}}, wantErr: true},
		"SetDupTag":                {s: &asn1.Schema{Builtin: asn1.BuiltinSet, Components: []asn1.Component{{Name: "a", Schema: intSchema}, {Name: "b", Schema: intSchema}}}, wantErr: true},
		"SetRoot2DupTag":           {s: &asn1.Schema{Builtin: asn1.BuiltinSet, Extensible: true, Components: []asn1.Component{{Name: "a", Schema: intSchema}}, Components2: []asn1.Component{{Name: "b", Schema: intSchema}}}, wantErr: true},
		"SetExtensibleOpen":        {s: &asn1.Schema{Builtin: asn1.BuiltinSet, Extensible: true, Components: []asn1.Component{{Name: "a", Schema: openSchema}}}, wantErr: true},
		"NamedNumsDupEnum":         {s: &asn1.Schema{Builtin: asn1.BuiltinEnumerated, Extensible: true, NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 0, Extension: true}}}, wantErr: true},
		"NamedNumsEnumExtOrder":    {s: &asn1.Schema{Builtin: asn1.BuiltinEnumerated, Extensible: true, NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 2, Extension: true}, {Name: "c", Value: 1, Extension: true}}}, wantErr: true},
		"ValidNamedNumsEnumExtMin": {s: &asn1.Schema{Builtin: asn1.BuiltinEnumerated, Extensible: true, NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: math.MinInt64, Extension: true}, {Name: "c", Value: -1, Extension: true}}}},
		"NamedNumsNegBit":          {s: &asn1.Schema{Builtin: asn1.BuiltinBitString, NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: -1}}}, wantErr: true},
		"ValidCompNarrow": {s: &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{{
				Name:        "n",
				Schema:      &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}}},
				Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
			}},
		}},
		"ErrSizeOnInteger":     {s: &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 10}}}, wantErr: true},
		"ErrCompBadConstraint": {s: &asn1.Schema{Builtin: asn1.BuiltinSequence, Components: []asn1.Component{{Name: "n", Schema: intSchema, Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 1}}}}}, wantErr: true},
		"ErrCompEmptyIntersection": {s: &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{{
				Name:        "n",
				Schema:      &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 5}}},
				Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}},
			}},
		}, wantErr: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tt.s.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
