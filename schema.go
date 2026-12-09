// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import (
	"errors"
	"fmt"
	"iter"
	"slices"
	"strconv"

	"codello.dev/asn1/internal/options"
)

// Builtin identifies a built-in or useful ASN.1 type (Rec. ITU-T X.680,
// clauses 17.2 and 45 to 48). The zero value is not a valid type.
type Builtin uint8

// Predefined [Builtin] constants for ASN.1 built-in and useful types.
const (
	BuiltinBoolean Builtin = iota + 1
	BuiltinInteger
	BuiltinBitString
	BuiltinOctetString
	BuiltinNull
	BuiltinOID
	BuiltinObjectDescriptor
	BuiltinExternal
	BuiltinReal
	BuiltinEnumerated
	BuiltinEmbeddedPDV
	BuiltinUTF8String
	BuiltinRelativeOID
	BuiltinTime
	BuiltinSequence
	BuiltinSequenceOf
	BuiltinSet
	BuiltinSetOf
	BuiltinNumericString
	BuiltinPrintableString
	BuiltinTeletexString
	BuiltinVideotexString
	BuiltinIA5String
	BuiltinUTCTime
	BuiltinGeneralizedTime
	BuiltinGraphicString
	BuiltinVisibleString
	BuiltinGeneralString
	BuiltinUniversalString
	BuiltinCharacterString
	BuiltinBMPString
	BuiltinDate
	BuiltinTimeOfDay
	BuiltinDateTime
	BuiltinDuration
	BuiltinChoice
	BuiltinOpen

	builtinEnd // sentinel for validation
)

// Alias constants matching the alternative names in Rec. ITU-T X.680.
const (
	BuiltinT61String    = BuiltinTeletexString
	BuiltinISO646String = BuiltinVisibleString
)

type builtinInfo struct {
	tag  Tag
	name string
}

var builtins = [builtinEnd]builtinInfo{
	BuiltinBoolean:          {TagBoolean, "BOOLEAN"},
	BuiltinInteger:          {TagInteger, "INTEGER"},
	BuiltinBitString:        {TagBitString, "BIT STRING"},
	BuiltinOctetString:      {TagOctetString, "OCTET STRING"},
	BuiltinNull:             {TagNull, "NULL"},
	BuiltinOID:              {TagOID, "OBJECT IDENTIFIER"},
	BuiltinObjectDescriptor: {TagObjectDescriptor, "ObjectDescriptor"},
	BuiltinExternal:         {TagExternal, "EXTERNAL"},
	BuiltinReal:             {TagReal, "REAL"},
	BuiltinEnumerated:       {TagEnumerated, "ENUMERATED"},
	BuiltinEmbeddedPDV:      {TagEmbeddedPDV, "EMBEDDED PDV"},
	BuiltinUTF8String:       {TagUTF8String, "UTF8String"},
	BuiltinRelativeOID:      {TagRelativeOID, "RELATIVE-OID"},
	BuiltinTime:             {TagTime, "TIME"},
	BuiltinSequence:         {TagSequence, "SEQUENCE"},
	BuiltinSequenceOf:       {TagSequence, "SEQUENCE OF"},
	BuiltinSet:              {TagSet, "SET"},
	BuiltinSetOf:            {TagSet, "SET OF"},
	BuiltinNumericString:    {TagNumericString, "NumericString"},
	BuiltinPrintableString:  {TagPrintableString, "PrintableString"},
	BuiltinTeletexString:    {TagTeletexString, "TeletexString"},
	BuiltinVideotexString:   {TagVideotexString, "VideotexString"},
	BuiltinIA5String:        {TagIA5String, "IA5String"},
	BuiltinUTCTime:          {TagUTCTime, "UTCTime"},
	BuiltinGeneralizedTime:  {TagGeneralizedTime, "GeneralizedTime"},
	BuiltinGraphicString:    {TagGraphicString, "GraphicString"},
	BuiltinVisibleString:    {TagVisibleString, "VisibleString"},
	BuiltinGeneralString:    {TagGeneralString, "GeneralString"},
	BuiltinUniversalString:  {TagUniversalString, "UniversalString"},
	BuiltinCharacterString:  {TagCharacterString, "CHARACTER STRING"},
	BuiltinBMPString:        {TagBMPString, "BMPString"},
	BuiltinDate:             {TagDate, "DATE"},
	BuiltinTimeOfDay:        {TagTimeOfDay, "TIME-OF-DAY"},
	BuiltinDateTime:         {TagDateTime, "DATE-TIME"},
	BuiltinDuration:         {TagDuration, "DURATION"},
	BuiltinChoice:           {0, "CHOICE"},
	BuiltinOpen:             {0, "open type"},
}

// IsValid reports whether b is a valid [Builtin] type.
func (b Builtin) IsValid() bool {
	return b > 0 && b < builtinEnd
}

// Tag returns the universal [Tag] of b, or 0 for [BuiltinChoice],
// [BuiltinOpen], and invalid values.
func (b Builtin) Tag() Tag {
	if !b.IsValid() {
		return 0
	}
	return builtins[b].tag
}

// String returns the ASN.1 notation name of b.
func (b Builtin) String() string {
	if !b.IsValid() {
		return "Builtin(" + strconv.FormatUint(uint64(b), 10) + ")"
	}
	return builtins[b].name
}

// Extension describes whether a [Component] is part of the extension root, a
// standalone extension addition, or an extension addition group.
//
// The zero value is [ExtensionRoot]. Positive values (1, 2, ...) identify
// extension addition groups; components in the same group must be adjacent in
// [Schema.Components].
//
// For details see clauses 25, 29 and 52 of Rec. ITU-T X.680.
type Extension int

// Predefined [Extension] values for non-grouped components.
//
// In an extensible SEQUENCE or SET with a pair of extension markers (Rec. ITU-T
// X.680, 25.1), root components before the first marker use [ExtensionRoot]
// (RootComponentTypeList) and root components after the second marker use
// [ExtensionRoot2] (RootComponentTypeList2). This preserves the extension
// insertion point even when there are no extension additions between the
// markers.
const (
	ExtensionRoot     Extension = 0  // root component before the extension marker
	ExtensionAddition Extension = -1 // standalone extension addition
	ExtensionRoot2    Extension = -2 // root component after the second extension marker
)

// IsValid reports whether e is a valid [Extension] value.
func (e Extension) IsValid() bool { return e >= ExtensionRoot2 }

// IsAddition reports whether e is an extension addition (standalone or part of
// a group).
func (e Extension) IsAddition() bool { return e == ExtensionAddition || e > 0 }

// IsGroup reports whether e is part of an extension addition group.
func (e Extension) IsGroup() bool { return e > 0 }

// A Schema is the definition of an ASN.1 type. The fields hold what the type
// notation states. For example, the type
//
//	Msg ::= [APPLICATION 1] IMPLICIT SEQUENCE {
//		id   INTEGER,
//		name [0] IMPLICIT UTF8String OPTIONAL,
//		...
//	}
//
// has this schema:
//
//	&Schema{
//		Name:     "Msg",
//		Builtin:  BuiltinSequence,
//		Taggings: []Tagging{{Tag: ClassApplication | 1}},
//		Components: []Component{
//			{Name: "id", Schema: &Schema{Builtin: BuiltinInteger}},
//			{
//				Name:     "name",
//				Taggings: []Tagging{{Tag: ClassContextSpecific | 0}},
//				Schema:   &Schema{Builtin: BuiltinUTF8String},
//				Optional: true,
//			},
//		},
//		Extensible: true,
//	}
//
// For details see clauses 17 and 31 of Rec. ITU-T X.680.
type Schema struct {
	Name    string  // the ASN.1 type reference name
	Builtin Builtin // the built-in or useful ASN.1 type

	Taggings []Tagging // the tags in the notation, outermost tag first

	Elem         *Component    // the component type for SEQUENCE OF or SET OF
	Components   []Component   // the components of a SEQUENCE or SET, or alternatives of a CHOICE
	Extensible   bool          // whether SEQUENCE, SET, CHOICE, or ENUMERATED has an extension marker
	NamedNumbers []NamedNumber // enumeration items (ENUMERATED), named numbers (INTEGER), or named bits (BIT STRING)

	ref *schemaNode // unresolved reference from [ComponentSchema] or [ReflectSchema]
	_   struct{}    // prevent unkeyed literals
}

// isModifiedRef reports whether an unresolved reference schema had any exported
// fields set.
func (s *Schema) isModifiedRef() bool {
	return s.Name != "" || s.Builtin != 0 || len(s.Taggings) > 0 ||
		s.Elem != nil || len(s.Components) > 0 || s.Extensible || len(s.NamedNumbers) > 0
}

// A Tagging is a tag in the notation of a tagged type, such as [5] EXPLICIT. An
// IMPLICIT tag replaces the first tag of the type. An EXPLICIT tag is added in
// front of the tags of the type. A tag on an untagged CHOICE or open type is
// always EXPLICIT.
//
// For details see clause 31 of Rec. ITU-T X.680.
type Tagging struct {
	Tag
	Explicit bool
}

// String returns t in ASN.1 notation, such as "[1] IMPLICIT" or "[1] EXPLICIT".
func (t Tagging) String() string {
	if t.Explicit {
		return t.Tag.String() + " EXPLICIT"
	}
	return t.Tag.String() + " IMPLICIT"
}

// A Component is a component type: a component of a SEQUENCE or SET, an
// alternative of a CHOICE, or the type after OF in a SEQUENCE OF or SET OF. In
// the notation
//
//	name [0] IMPLICIT UTF8String OPTIONAL
//
// name is the Name (the ASN.1 identifier), [0] IMPLICIT is in Taggings, and
// UTF8String is the Schema.
//
// For details see clauses 25 to 29 and 52 of Rec. ITU-T X.680.
type Component struct {
	Name      string    // the ASN.1 identifier of the component or alternative
	Taggings  []Tagging // the tags in the notation of the component, outermost tag first
	Schema    *Schema   // the type of the component
	Optional  bool      // only valid in SEQUENCE or SET
	Default   any       // only valid in SEQUENCE or SET
	Extension Extension // only valid in SEQUENCE, SET, or CHOICE

	_ struct{} // prevent unkeyed literals
}

// A NamedNumber is an identifier with a number in the notation of an
// ENUMERATED, INTEGER, or BIT STRING type:
//
//	Color ::= ENUMERATED { red(0), green(1), ..., blue(2) }
//
// In an ENUMERATED type it is an enumeration item. In a BIT STRING type it is a
// named bit, and Value is the number of the bit.
//
// For details see clauses 19, 20 and 22 of Rec. ITU-T X.680.
type NamedNumber struct {
	Name      string // the ASN.1 identifier
	Value     int64
	Extension bool // ENUMERATED: the enumeration item is an extension addition
}

// With returns a shallow copy of s with opts applied in order. It does not
// modify s. Each option has the same effect as in the ASN.1 notation, so
// s.With(a, b) is equivalent to s.With(a).With(b).
//
//	// DNSName ::= [2] IMPLICIT IA5String
//	(&asn1.Schema{Builtin: asn1.BuiltinIA5String}).With(asn1.Implicit(asn1.ClassContextSpecific | 2))
//
// With panics if s is nil, is an unresolved [ComponentSchema], or if an option
// does not apply to s. An untagged CHOICE or open type cannot have an IMPLICIT
// tag.
func (s *Schema) With(opts ...TypeOption) *Schema {
	out := *s
	if out.ref != nil {
		panic("asn1: cannot apply options to ComponentSchema; apply them to the Component")
	}
	for _, opt := range opts {
		o := options.NewTypeOptions(opt)
		switch {
		case o.Schema != nil:
			panic("asn1: WithSchema cannot be used with Schema.With")
		case o.Tag == 0:
			continue
		case !o.Explicit && out.Tag() == 0:
			panic("asn1: IMPLICIT tag for an untagged CHOICE or open type") // Rec. ITU-T X.680, 31.2.9
		}
		out.Taggings = slices.Concat([]Tagging{{Tag: Tag(o.Tag), Explicit: o.Explicit}}, out.Taggings)
	}
	return &out
}

// With returns a copy of c with opts applied in order, so c.With(a, b) is
// equivalent to c.With(a).With(b).
//
// With panics if an option does not apply to c. An untagged CHOICE or open type
// cannot have an IMPLICIT tag.
func (c Component) With(opts ...TypeOption) Component {
	for _, opt := range opts {
		o := options.NewTypeOptions(opt)
		switch {
		case o.Schema != nil:
			panic("asn1: WithSchema cannot be used with Component.With")
		case o.Tag == 0:
			continue
		case !o.Explicit && c.Schema != nil && c.Schema.Builtin != 0 && c.Tag() == 0:
			panic("asn1: IMPLICIT tag for an untagged CHOICE or open type") // Rec. ITU-T X.680, 31.2.9
		}
		c.Taggings = slices.Concat([]Tagging{{Tag: Tag(o.Tag), Explicit: o.Explicit}}, c.Taggings)
	}
	return c
}

// Tag returns the outermost tag of s, or 0 for nil or an untagged CHOICE or
// open type.
func (s *Schema) Tag() Tag {
	if s == nil {
		return 0
	}
	if len(s.Taggings) > 0 {
		return s.Taggings[0].Tag
	}
	return s.Builtin.Tag()
}

// Tag returns the outermost tag of c, or 0 for an untagged CHOICE or open type.
func (c Component) Tag() Tag {
	if len(c.Taggings) > 0 {
		return c.Taggings[0].Tag
	}
	return c.Schema.Tag()
}

// Tags returns the tags of the type after tagging, the outermost tag first. An
// untagged CHOICE or open type has no tags.
func (s *Schema) Tags() []Tag {
	if s == nil {
		return nil
	}
	return collectTags(nil, s.Taggings, s.Builtin.Tag())
}

// Tags returns the tags of the component after tagging, the outermost tag
// first.
func (c Component) Tags() []Tag {
	if c.Schema == nil {
		return collectTags(c.Taggings, nil, 0)
	}
	return collectTags(c.Taggings, c.Schema.Taggings, c.Schema.Builtin.Tag())
}

// collectTags returns the resulting outermost-first tags after applying outer,
// then inner, to base.
func collectTags(outer, inner []Tagging, base Tag) []Tag {
	n := len(outer) + len(inner)
	if base != 0 {
		n++
	}
	if n == 0 {
		return nil
	}
	tags := make([]Tag, 0, n)
	emit := true
	for _, t := range outer {
		if emit {
			tags = append(tags, t.Tag)
		}
		emit = t.Explicit
	}
	for _, t := range inner {
		if emit {
			tags = append(tags, t.Tag)
		}
		emit = t.Explicit
	}
	if emit && base != 0 {
		tags = append(tags, base)
	}
	return tags
}

// components returns the element and the components of s.
func (s *Schema) components() iter.Seq[*Component] {
	return func(yield func(*Component) bool) {
		if s.Elem != nil && !yield(s.Elem) {
			return
		}
		for i := range s.Components {
			if !yield(&s.Components[i]) {
				return
			}
		}
	}
}

// validateTaggings reports whether taggings are valid when applied on top of a
// type with outermost tag base (0 for an untagged CHOICE or open type).
func validateTaggings(taggings []Tagging, base Tag) error {
	for _, t := range taggings {
		if t.Tag == TagReserved {
			return errors.New("reserved tag [UNIVERSAL 0]")
		}
	}
	if len(taggings) > 0 && !taggings[len(taggings)-1].Explicit && base == 0 {
		return errors.New("IMPLICIT tag for an untagged CHOICE or open type") // Rec. ITU-T X.680, 31.2.9
	}
	return nil
}

// Validate reports whether s and all schemas reachable from it form a valid
// ASN.1 type definition.
func (s *Schema) Validate() error {
	return s.validate(nil)
}

func (s *Schema) validate(seen map[*Schema]bool) error {
	if s == nil {
		return errors.New("nil schema")
	}
	if seen[s] {
		return nil
	}
	if seen != nil {
		seen[s] = true
	}
	if err := s.validateLevel(); err != nil {
		return err
	}
	for c := range s.components() {
		if seen == nil {
			seen = make(map[*Schema]bool)
			seen[s] = true
		}
		err := c.Schema.validate(seen)
		if err == nil {
			err = validateTaggings(c.Taggings, c.Schema.Tag())
		}
		if err != nil {
			if c == s.Elem {
				return fmt.Errorf("element: %w", err)
			}
			return fmt.Errorf("component %s: %w", c.Name, err)
		}
	}
	return nil
}

// validateLevel returns an error if the fields of s do not describe an ASN.1
// type. It does not follow component schemas.
func (s *Schema) validateLevel() error {
	if s.ref != nil {
		return errors.New("unresolved reference; resolve with SchemaFor")
	}
	isList := s.Builtin == BuiltinSequenceOf || s.Builtin == BuiltinSetOf
	hasComponents := s.Builtin == BuiltinSequence || s.Builtin == BuiltinSet || s.Builtin == BuiltinChoice
	canExtend := hasComponents || s.Builtin == BuiltinEnumerated
	canNameNumbers := s.Builtin == BuiltinEnumerated || s.Builtin == BuiltinInteger || s.Builtin == BuiltinBitString
	switch {
	case !s.Builtin.IsValid():
		return fmt.Errorf("invalid built-in type %s", s.Builtin)
	case s.Elem != nil && !isList:
		return errors.New("schema has an element, but is not a SEQUENCE OF or SET OF")
	case s.Elem == nil && isList:
		return errors.New("SEQUENCE OF or SET OF schema has no element")
	case len(s.Components) > 0 && !hasComponents:
		return errors.New("schema has components, but is not a SEQUENCE, SET, or CHOICE")
	case len(s.Components) == 0 && s.Builtin == BuiltinChoice:
		return errors.New("CHOICE schema has no alternatives")
	case s.Extensible && !canExtend:
		return errors.New("extensible schema must be a SEQUENCE, SET, CHOICE, or ENUMERATED")
	case len(s.NamedNumbers) > 0 && !canNameNumbers:
		return errors.New("named numbers are only valid for ENUMERATED, INTEGER, or BIT STRING")
	case s.Elem != nil && s.Elem.Schema == nil:
		return errors.New("element has no schema")
	case s.Elem != nil && (s.Elem.Optional || s.Elem.Default != nil || s.Elem.Extension != ExtensionRoot):
		return errors.New("element cannot be optional, have a default, or be an extension addition")
	}
	if err := validateTaggings(s.Taggings, s.Builtin.Tag()); err != nil {
		return err
	}
	for _, nn := range s.NamedNumbers {
		if nn.Extension && (s.Builtin != BuiltinEnumerated || !s.Extensible) {
			return fmt.Errorf("named number %s: extension addition is only valid in an extensible ENUMERATED", nn.Name)
		}
	}
	var prevGroup Extension
	var prevSection int // 0: ExtensionRoot, 1: additions/groups, 2: ExtensionRoot2
	var seenGroups map[Extension]bool
	for _, c := range s.Components {
		switch {
		case c.Schema == nil:
			return fmt.Errorf("component %s has no schema", c.Name)
		case !c.Extension.IsValid():
			return fmt.Errorf("component %s: invalid extension %d", c.Name, c.Extension)
		case c.Extension != ExtensionRoot && !s.Extensible:
			return fmt.Errorf("component %s: extension in non-extensible type", c.Name)
		case s.Builtin == BuiltinChoice && c.Extension == ExtensionRoot2:
			return fmt.Errorf("alternative %s: CHOICE cannot have root components after extension marker", c.Name)
		case s.Builtin == BuiltinChoice && (c.Optional || c.Default != nil):
			return fmt.Errorf("alternative %s: CHOICE alternative cannot be optional or have a default", c.Name)
		}
		sec := 0
		switch {
		case c.Extension.IsAddition():
			sec = 1
		case c.Extension == ExtensionRoot2:
			sec = 2
		}
		if sec < prevSection {
			return fmt.Errorf("component %s: invalid extension section order", c.Name)
		}
		prevSection = sec
		if c.Extension.IsGroup() && c.Extension != prevGroup {
			if seenGroups[c.Extension] {
				return fmt.Errorf("component %s: extension addition group %d is not contiguous", c.Name, c.Extension)
			}
			if seenGroups == nil {
				seenGroups = make(map[Extension]bool)
			}
			seenGroups[c.Extension] = true
		}
		prevGroup = c.Extension
	}
	return nil
}
