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

// Builtin identifies a built-in or useful ASN.1 type (Rec. ITU-T X.680, sections
// 17.2 and 45 to 48). The zero value is not a valid type. Every ASN.1 type has
// a single underlying built-in type. Encoding rules use the built-in type to
// determine how a value is encoded on the wire.
//
// Each [Builtin] is represented by a set of "native" Go types. All encoding
// rules represent ASN.1 data values using these native types. Custom types can
// be mapped to native types by implementing [Valuer] and [ValueSetter].
// Supported native types are listed in the documentation of each [Builtin]
// constant. Any type convertible to one of the listed types is a native type,
// as are pointers to them.
//
// Some more exotic ASN.1 types like EMBEDDED PDV have no built-in Go value
// mapping. To use one of these types, model its underlying ASN.1 definition as
// a custom [Schema] (for example, an implicitly tagged [BuiltinGraphicString]
// or [BuiltinSequence] via [SchemaDefiner] or [WithSchema]), or implement
// encoding-rule-specific marshaling and unmarshaling interfaces.
type Builtin uint8

// Predefined [Builtin] constants for ASN.1 built-in and useful types.
const (
	BuiltinBoolean          Builtin = iota + 1 // bool
	BuiltinInteger                             // signed/unsigned integers (except uintptr), math/big.Int
	BuiltinBitString                           // BitString, unsigned integers (except uintptr)
	BuiltinOctetString                         // []byte, [N]byte, string, encoding.BinaryAppender, encoding.BinaryMarshaler, encoding.BinaryUnmarshaler
	BuiltinNull                                // struct{}
	BuiltinOID                                 // []uint
	BuiltinObjectDescriptor                    // not natively supported
	BuiltinExternal                            // not natively supported
	BuiltinReal                                // float32, float64, math/big.Float
	BuiltinEnumerated                          // signed/unsigned integers (except uintptr), math/big.Int
	BuiltinEmbeddedPDV                         // not natively supported
	BuiltinUTF8String                          // string
	BuiltinRelativeOID                         // []uint
	BuiltinTime                                // time.Time
	BuiltinSequence                            // struct
	BuiltinSequenceOf                          // slice, array, iter.Seq (encoding only)
	BuiltinSet                                 // struct
	BuiltinSetOf                               // slice, array, iter.Seq (encoding only)
	BuiltinNumericString                       // string
	BuiltinPrintableString                     // string
	BuiltinTeletexString                       // string (no character set validation)
	BuiltinVideotexString                      // string (no character set validation)
	BuiltinIA5String                           // string
	BuiltinUTCTime                             // time.Time
	BuiltinGeneralizedTime                     // time.Time
	BuiltinGraphicString                       // string (no character set validation)
	BuiltinVisibleString                       // string
	BuiltinGeneralString                       // string (no character set validation)
	BuiltinUniversalString                     // string
	BuiltinCharacterString                     // not natively supported
	BuiltinBMPString                           // string
	BuiltinDate                                // time.Time
	BuiltinTimeOfDay                           // time.Time
	BuiltinDateTime                            // time.Time
	BuiltinDuration                            // time.Duration
	BuiltinChoice                              // choice struct, choice interface
	BuiltinOpen                                // any

	builtinEnd // sentinel for validation
)

// Alias constants matching the legacy names in Rec. ITU-T X.680.
const (
	BuiltinT61String    = BuiltinTeletexString // string (no character set validation)
	BuiltinISO646String = BuiltinVisibleString // string
)

// builtins maps [Builtin] values to their universal [Tag] and ASN.1 notation name.
var builtins = [builtinEnd]struct {
	tag  Tag
	name string
}{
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

// IsRestrictedCharString reports whether b is a restricted character string
// type (Rec. ITU-T X.680, section 41).
func (b Builtin) IsRestrictedCharString() bool {
	switch b {
	case BuiltinUTF8String,
		BuiltinNumericString,
		BuiltinPrintableString,
		BuiltinTeletexString,
		BuiltinVideotexString,
		BuiltinIA5String,
		BuiltinGraphicString,
		BuiltinVisibleString,
		BuiltinGeneralString,
		BuiltinUniversalString,
		BuiltinBMPString:
		return true
	default:
		return false
	}
}

// String returns the ASN.1 notation name of b.
func (b Builtin) String() string {
	if !b.IsValid() {
		return "Builtin(" + strconv.FormatUint(uint64(b), 10) + ")"
	}
	return builtins[b].name
}

// A Schema represents an ASN.1 type as defined in Rec. ITU-T X.680, sections 17
// and 31. Encoding rules use schemas to determine how Go values are validated,
// tagged, and encoded on the wire.
//
// The fields of a Schema mirror the ASN.1 type notation (see the example
// below): a Schema is valid if and only if it describes a valid ASN.1 type
// definition. Use [Schema.Validate] to validate a hand-constructed Schema.
// Recursive ASN.1 types are represented as cyclic Schema graphs.
//
// A Schema can be resolved or unresolved. A resolved Schema is a complete and
// self-contained description of an ASN.1 type that can be used with encoding
// rules. An unresolved Schema is, or contains, a reference to another Go type's
// schema. It is only valid inside a [SchemaDefiner] implementation and is
// resolved by [SchemaFor] or [SchemaForType].
//
//	// ASN.1 type definition
//	Msg ::= [APPLICATION 1] IMPLICIT SEQUENCE {
//		id   INTEGER,
//		name [0] IMPLICIT UTF8String OPTIONAL,
//		...
//	}
//
//	// Corresponding Schema value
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
type Schema struct {
	Name    string  // the ASN.1 type reference name
	Builtin Builtin // the built-in or useful ASN.1 type

	Taggings    []Tagging    // the tags in the notation, outermost tag first
	Constraints *Constraints // subtype constraints

	Elem         *Component    // the component type for SEQUENCE OF or SET OF
	Components   []Component   // root components of a SEQUENCE or SET, or root alternatives of a CHOICE
	Extensible   bool          // whether SEQUENCE, SET, CHOICE, or ENUMERATED has an extension marker
	Extensions   []Component   // extension additions of a SEQUENCE or SET, or extension alternatives of a CHOICE
	Components2  []Component   // root components after a second extension marker in a SEQUENCE or SET
	NamedNumbers []NamedNumber // enumeration items (ENUMERATED), named numbers (INTEGER), or named bits (BIT STRING)

	ref *schemaNode // unresolved reference from [ComponentSchema] or [ReflectSchema]
	_   struct{}    // prevent unkeyed literals
}

// A Tagging is a tag in the notation of a tagged type, such as [5] EXPLICIT. An
// IMPLICIT tag replaces the first tag of the type. An EXPLICIT tag is added in
// front of the tags of the type. The innermost tag on an untagged CHOICE or
// open type is always EXPLICIT.
//
// For details see Rec. ITU-T X.680, section 31.
type Tagging struct {
	Tag
	Explicit bool

	unresolved bool // Explicit is set when the schema is resolved
}

// String returns t in ASN.1 notation, such as "[1] IMPLICIT" or "[1] EXPLICIT".
func (t Tagging) String() string {
	switch {
	case t.unresolved:
		return t.Tag.String()
	case t.Explicit:
		return t.Tag.String() + " EXPLICIT"
	}
	return t.Tag.String() + " IMPLICIT"
}

// A Component describes a typed slot within a composite [Schema]: a component
// of a SEQUENCE or SET, an alternative of a CHOICE, or the element type of a
// SEQUENCE OF or SET OF (see Rec. ITU-T X.680, sections 25 to 29 and 52).
//
// Its fields mirror the ASN.1 component notation, with Taggings applied outside
// Schema.Taggings. A Component is valid when it describes a valid ASN.1
// component. See the package documentation for how Optional, Default, and
// extension groups map to Go struct fields.
//
//	// version [0] IMPLICIT INTEGER DEFAULT 1
//	_ = Component{
//		Name:     "version",
//		Taggings: []Tagging{{Tag: ClassContextSpecific | 0, Explicit: false}},
//		Schema:   &Schema{Builtin: BuiltinInteger},
//		Default:  1,
//	}
type Component struct {
	Name        string       // the ASN.1 identifier of the component or alternative
	Taggings    []Tagging    // the tags in the notation of the component, outermost tag first
	Constraints *Constraints // subtype constraints
	Schema      *Schema      // the type of the component
	Optional    bool         // only valid in SEQUENCE or SET
	Default     any          // only valid in SEQUENCE or SET

	ExtensionGroup int // only valid in Schema.Extensions; >0 identifies an extension addition group of adjacent components

	_ struct{} // prevent unkeyed literals
}

// A NamedNumber is an identifier with a number in the notation of an
// ENUMERATED, INTEGER, or BIT STRING type:
//
//	Color ::= ENUMERATED { red(0), green(1), ..., blue(2) }
//
// In an ENUMERATED type it is an enumeration item. In a BIT STRING type it is a
// named bit, and Value is the zero-based index of the bit.
//
// For details see Rec. ITU-T X.680, sections 19, 20, and 22.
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
// With panics if s is nil, an unresolved [ComponentSchema], or if an option
// does not apply to s. An untagged CHOICE or open type cannot have an IMPLICIT
// tag.
func (s *Schema) With(opts ...TypeOption) *Schema {
	out := *s
	if out.ref != nil {
		panic("asn1: cannot apply options to ComponentSchema; apply them to the Component")
	}
	for _, opt := range opts {
		o := options.NewTypeOptions(opt)
		if o.Schema != nil {
			panic("asn1: WithSchema cannot be used with Schema.With")
		}
		if o.Constraints != nil {
			next := o.Constraints.(Constraints)
			if err := next.Validate(out.Builtin); err != nil {
				panic("asn1: " + err.Error())
			}
			out.Constraints = mergeConstraintsPtr(out.Constraints, next)
		}
		if o.Tag != 0 {
			if !o.Explicit && out.Tag() == 0 {
				panic("asn1: IMPLICIT tag for an untagged CHOICE or open type") // Rec. ITU-T X.680, section 31.2.9
			}
			out.Taggings = slices.Concat([]Tagging{{Tag: Tag(o.Tag), Explicit: o.Explicit}}, out.Taggings)
		}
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
		if o.Schema != nil {
			panic("asn1: WithSchema cannot be used with Component.With")
		}
		if o.Constraints != nil {
			next := o.Constraints.(Constraints)
			var err error
			if c.Schema != nil && c.Schema.Builtin != 0 {
				err = next.Validate(c.Schema.Builtin)
			} else {
				err = next.validateSelf()
			}
			if err != nil {
				panic("asn1: " + err.Error())
			}
			c.Constraints = mergeConstraintsPtr(c.Constraints, next)
		}
		if o.Tag != 0 {
			if !o.Explicit && c.Schema != nil && c.Schema.Builtin != 0 && c.Tag() == 0 {
				panic("asn1: IMPLICIT tag for an untagged CHOICE or open type") // Rec. ITU-T X.680, section 31.2.9
			}
			c.Taggings = slices.Concat([]Tagging{{Tag: Tag(o.Tag), Explicit: o.Explicit}}, c.Taggings)
		}
	}
	return c
}

// mergeConstraintsPtr returns a new Constraints value with next applied after
// prev (or a copy of next if prev is nil). It does not modify prev and panics
// if merging fails.
func mergeConstraintsPtr(prev *Constraints, next Constraints) *Constraints {
	if prev == nil {
		merged := next.clone()
		return &merged
	}
	merged, err := prev.Merge(next)
	if err != nil {
		panic("asn1: " + err.Error())
	}
	return &merged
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

// components returns the element and all components of s.
func (s *Schema) components() iter.Seq[*Component] {
	return func(yield func(*Component) bool) {
		if s.Elem != nil && !yield(s.Elem) {
			return
		}
		for _, list := range [3][]Component{s.Components, s.Extensions, s.Components2} {
			for i := range list {
				if !yield(&list[i]) {
					return
				}
			}
		}
	}
}

// Validate reports whether s is resolved and describes a valid ASN.1 type.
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
		if err == nil && c.Constraints != nil {
			err = c.Constraints.Validate(c.Schema.Builtin)
		}
		if err == nil && c.Constraints != nil && c.Schema.Constraints != nil {
			_, err = c.Schema.Constraints.Merge(*c.Constraints)
		}
		if err != nil {
			if c == s.Elem {
				return fmt.Errorf("element: %w", err)
			}
			return fmt.Errorf("component %s: %w", c.Name, err)
		}
	}
	// Distinct tags are only checked for SET and CHOICE. SEQUENCE OPTIONAL and
	// extension tags (Rec. ITU-T X.680, sections 25.6.1 and 25.7) cannot be
	// checked in full because untagged open types accept all tags.
	if s.Builtin == BuiltinSet || s.Builtin == BuiltinChoice {
		if err := s.validateDistinctTags(); err != nil {
			return err
		}
	}
	return nil
}

// validateLevel validates the fields of s without recursing into nested
// component or element schemas.
func (s *Schema) validateLevel() error {
	if s.ref != nil {
		return errors.New("unresolved reference")
	}
	isList := s.Builtin == BuiltinSequenceOf || s.Builtin == BuiltinSetOf
	isStruct := s.Builtin == BuiltinSequence || s.Builtin == BuiltinSet
	hasComponents := isStruct || s.Builtin == BuiltinChoice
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
	case len(s.Extensions) > 0 && !hasComponents:
		return errors.New("schema has extension additions, but is not a SEQUENCE, SET, or CHOICE")
	case len(s.Components2) > 0 && !isStruct:
		return errors.New("root components after extension marker are only valid in SEQUENCE or SET")
	case len(s.Components) == 0 && s.Builtin == BuiltinChoice:
		return errors.New("CHOICE schema has no root alternatives")
	case s.Extensible && !canExtend:
		return errors.New("extensible schema must be a SEQUENCE, SET, CHOICE, or ENUMERATED")
	case (len(s.Extensions) > 0 || len(s.Components2) > 0) && !s.Extensible:
		return errors.New("extension additions or trailing root components in non-extensible type")
	case len(s.NamedNumbers) > 0 && !canNameNumbers:
		return errors.New("named numbers are only valid for ENUMERATED, INTEGER, or BIT STRING")
	case s.Elem != nil && s.Elem.Schema == nil:
		return errors.New("element has no schema")
	case s.Elem != nil && (s.Elem.Optional || s.Elem.Default != nil || s.Elem.ExtensionGroup != 0):
		return errors.New("element cannot be optional, have a default, or belong to an extension group")
	}
	if err := validateTaggings(s.Taggings, s.Builtin.Tag()); err != nil {
		return err
	}
	if s.Constraints != nil {
		if err := s.Constraints.Validate(s.Builtin); err != nil {
			return fmt.Errorf("constraints: %w", err)
		}
	}
	var seenNumbers map[int64]bool
	if len(s.NamedNumbers) > 0 {
		seenNumbers = make(map[int64]bool, len(s.NamedNumbers))
	}
	var prevExt int64
	hasExt := false
	for _, nn := range s.NamedNumbers {
		if nn.Extension && (s.Builtin != BuiltinEnumerated || !s.Extensible) {
			return fmt.Errorf("named number %s: extension addition is only valid in an extensible ENUMERATED", nn.Name)
		}
		if nn.Extension {
			// Rec. ITU-T X.680, section 20.4; X.691, section 14.1.
			if hasExt && nn.Value <= prevExt {
				return fmt.Errorf("named number %s: extension addition value %d must exceed previous %d", nn.Name, nn.Value, prevExt)
			}
			prevExt = nn.Value
			hasExt = true
		}
		if s.Builtin == BuiltinBitString && nn.Value < 0 {
			return fmt.Errorf("named bit %s: negative bit index %d", nn.Name, nn.Value)
		}
		if seenNumbers[nn.Value] {
			return fmt.Errorf("named number %s: duplicate value %d", nn.Name, nn.Value)
		}
		seenNumbers[nn.Value] = true
	}
	for _, list := range [2][]Component{s.Components, s.Components2} {
		for _, c := range list {
			if err := validateComponent(c, s.Builtin, false); err != nil {
				return err
			}
		}
	}
	var prevGroup int
	var seenGroups map[int]bool
	for _, c := range s.Extensions {
		if err := validateComponent(c, s.Builtin, true); err != nil {
			return err
		}
		if c.ExtensionGroup > 0 && c.ExtensionGroup != prevGroup {
			if seenGroups[c.ExtensionGroup] {
				return fmt.Errorf("component %s: extension addition group %d is not contiguous", c.Name, c.ExtensionGroup)
			}
			if seenGroups == nil {
				seenGroups = make(map[int]bool)
			}
			seenGroups[c.ExtensionGroup] = true
		}
		prevGroup = c.ExtensionGroup
	}
	return nil
}

// validateComponent checks the fields of a single component in a SEQUENCE, SET,
// or CHOICE schema.
func validateComponent(c Component, builtin Builtin, inExtensions bool) error {
	switch {
	case c.Schema == nil:
		return fmt.Errorf("component %s has no schema", c.Name)
	case !inExtensions && c.ExtensionGroup != 0:
		return fmt.Errorf("component %s: extension group is only valid in Extensions", c.Name)
	case inExtensions && c.ExtensionGroup < 0:
		return fmt.Errorf("component %s: invalid extension group %d", c.Name, c.ExtensionGroup)
	case builtin == BuiltinChoice && (c.Optional || c.Default != nil):
		return fmt.Errorf("alternative %s: CHOICE alternative cannot be optional or have a default", c.Name)
	case c.Optional && c.Default != nil:
		return fmt.Errorf("component %s: cannot be both optional and have a default", c.Name)
	}
	return nil
}

// validateTaggings reports whether taggings are valid when applied on top of a
// type with outermost tag base (0 for an untagged CHOICE or open type).
func validateTaggings(taggings []Tagging, base Tag) error {
	for _, t := range taggings {
		switch {
		case t.Tag == TagReserved:
			return errors.New("reserved tag [UNIVERSAL 0]")
		case t.unresolved:
			return errors.New("unresolved tagging")
		}
	}
	if len(taggings) > 0 && !taggings[len(taggings)-1].Explicit && base == 0 {
		return errors.New("IMPLICIT tag for an untagged CHOICE or open type") // Rec. ITU-T X.680, section 31.2.9
	}
	return nil
}

// validateDistinctTags checks that all components of a SET or alternatives of a
// CHOICE have distinct tags (Rec. ITU-T X.680, sections 27.3 and 29.2).
func (s *Schema) validateDistinctTags() error {
	count := len(s.Components) + len(s.Extensions) + len(s.Components2)
	seen := make(map[Tag]bool, count)
	hasOpen, err := s.collectAcceptedTags(seen, make(map[*Schema]bool))
	if err != nil {
		return err
	}
	if hasOpen && count > 1 {
		return fmt.Errorf("untagged open type cannot be combined with other components in %s", s.Builtin)
	}
	if hasOpen && s.Extensible {
		return fmt.Errorf("untagged open type cannot be used in extensible %s", s.Builtin)
	}
	return nil
}

// collectAcceptedTags adds the tags accepted by s's components to seen,
// returning an error on duplicate tags or untagged CHOICE cycles. It reports
// whether any component accepts all tags via an untagged open type.
func (s *Schema) collectAcceptedTags(seen map[Tag]bool, visited map[*Schema]bool) (bool, error) {
	if visited[s] {
		return false, errors.New("cyclic untagged CHOICE")
	}
	visited[s] = true
	defer delete(visited, s)
	hasOpen := false
	for c := range s.components() {
		if tag := c.Tag(); tag != 0 {
			if seen[tag] {
				return false, fmt.Errorf("component %s: duplicate tag %s", c.Name, tag)
			}
			seen[tag] = true
			continue
		}
		switch c.Schema.Builtin {
		case BuiltinOpen:
			hasOpen = true
		case BuiltinChoice:
			open, err := c.Schema.collectAcceptedTags(seen, visited)
			if err != nil {
				return false, fmt.Errorf("component %s: %w", c.Name, err)
			}
			hasOpen = hasOpen || open
		default:
			panic("unreachable")
		}
	}
	return hasOpen, nil
}
