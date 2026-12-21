// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package asn1 provides a way to describe ASN.1 data structures as defined in
// [Rec. ITU-T X.680] in Go. Encoding and decoding of data values using specific
// encoding rules is implemented in subpackages of this module.
//
// # Schemas
//
// An ASN.1 type is defined by its [Schema]. The schema consists of its
// underlying [Builtin] type, [Tagging] values, components, extensibility, and
// named numbers. See [Schema] for details.
//
// Instead of building a [Schema] by hand, ASN.1 types can be modeled directly
// as Go types. Take the following ASN.1 definition:
//
//	MyModule DEFINITIONS IMPLICIT TAGS ::= BEGIN
//
//	MyType ::= SEQUENCE {
//		num                  INTEGER,
//		str                  UTF8String   OPTIONAL,
//		data [APPLICATION 5] OCTET STRING
//	}
//
//	END
//
// MyType can be modeled as a simple Go struct:
//
//	type MyType struct {
//		Num  int
//		Str  *string `asn1:"optional"`
//		Data []byte  `asn1:"application,tag:5"`
//	}
//
// Encoding rules use a schema to map between Go values and their ASN.1
// representation. The schema for a value is selected with the following
// precedence:
//
//  1. An explicit schema supplied to an encoding or decoding call using the
//     [WithSchema] option.
//  2. If the value implements [SchemaDefiner], its ASN1Schema method is used.
//  3. A schema derived from the Go type of the value by reflection. See
//     [ReflectSchema] for details on the type mapping and struct tag rules.
//
// Many ASN.1 types also have corresponding convenience types defined in this
// package (such as [BitString], [ObjectIdentifier], [PrintableString],
// [UTCTime], or [SetOf]). These types implement [SchemaDefiner], so their
// schema is recognized automatically.
//
// # Value Mappings
//
// [Schema] describes only the structure of an ASN.1 type. The mapping of data
// values to and from Go types is based on the underlying [Builtin] of the
// schema. Each [Builtin] has one or more "native" Go types used for encoding
// and decoding (for example, an ASN.1 INTEGER maps to a Go integer or
// [math/big.Int], and an ASN.1 SEQUENCE maps to a Go struct). See [Builtin] for
// the full list.
//
// When mapping a SEQUENCE or SET schema to a Go struct, exported fields
// correspond to [Schema.Components], followed by [Schema.Extensions], followed
// by [Schema.Components2]. Unexported fields and fields marked with `asn1:"-"`
// are ignored. Embedded structs without a tag number, as well as fields marked
// with `asn1:"inline"`, are flattened into the surrounding struct.
//
// An ASN.1 CHOICE maps to one of two native Go representations:
//
//   - A choice struct ("fat struct") with one nilable exported field (pointer,
//     slice, interface, or [iter.Seq]) per alternative, corresponding to
//     [Schema.Components] and [Schema.Extensions]. The selected alternative is
//     the unique non-nil value in the struct. iter.Seq cannot be decoded.
//   - A choice interface (a Go interface with a [ChoiceOf] marker method). The
//     selected alternative is the dynamic value of the interface.
//
// The following behavior applies to all encoding rules:
//
//   - A component with a DEFAULT value is omitted during encoding if its Go
//     value equals the default value. During decoding, an absent component is
//     populated with the default value. Default values must be a native Go
//     value for the component's [Schema].
//   - An OPTIONAL component is considered absent during encoding if its Go
//     value is nil (not merely the zero value). Non-nilable fields are always
//     present. During decoding, an absent OPTIONAL component leaves the Go
//     field unmodified. Extension additions are always OPTIONAL, even if they
//     are not explicitly marked.
//   - An unknown alternative of an extensible CHOICE is ignored during
//     decoding. The Go value then has no selected alternative: all fields of
//     the choice struct are nil, or the choice interface is nil.
//   - An extension addition group is represented by a pointer-to-struct field
//     marked with `asn1:"group"`: a nil pointer marks the group as absent
//     during encoding, and decoding allocates the pointer only when the group
//     is present.
//   - For INTEGER, ENUMERATED, and REAL, decoding fails if the value does not
//     fit in the target Go type (use [math/big.Int] or [math/big.Float] for
//     arbitrary-size values).
//   - For BIT STRING, an unsigned integer maps bit i to 1 << i, and its value
//     has the bit width of the integer type. Decoding fails if a 1 bit does
//     not fit in the target type.
//   - For OCTET STRING, SEQUENCE OF, and SET OF, decoding into a non-nil slice
//     reuses its backing array and decoding into an array requires the encoded
//     length to match the array length exactly.
//   - Data constraints in [Schema.Constraints] and [Component.Constraints]
//     are checked during encoding and decoding for native Go types and
//     [Valuer]/[ValueSetter] types. Custom encoding-rule codecs handle their
//     own wire representation. Types that implement [Validator] have
//     ASN1Validate called unless disabled with [SkipValidation].
//   - For non-choice interface values, encoding uses the dynamic value.
//     Decoding into an empty interface (any) sets the interface to a default Go
//     type for the ASN.1 type.
//
// A Go type whose layout does not match a native Go type for its [Schema] can
// still participate in encoding and decoding in two ways:
//
//   - Implement [Valuer] and [ValueSetter] to convert to and from a native Go
//     value for the schema. This works across all encoding rules.
//   - Implement encoding-rule-specific interfaces (consult the documentation of
//     the respective encoding rule package) when direct control over the wire
//     encoding is needed.
//
// # Limitations
//
//   - DEFAULT values are only supported for scalar types.
//   - The time types of this package can only represent values that [time.Time] can
//     represent. Values outside of that range are not supported.
//
// [Rec. ITU-T X.680]: https://www.itu.int/rec/T-REC-X.680
package asn1

import (
	"strconv"
)

// Tag constitutes an ASN.1 tag, consisting of its class and number. The class
// is indicated by the two most significant bits of the underlying integer. For
// details, see Rec. ITU-T X.680, section 8.
//
// Tag values can be constructed using bitwise operations:
//
//	TagMyType := asn1.ClassApplication | 15
//
// The default (zero) class is [ClassUniversal]. Tag values are ordered in the
// canonical order of tags (Rec. ITU-T X.680, section 8.6).
//
// Note that the raw bits of the class and tag are different from the identifier
// bits in the BER encoding.
type Tag uint16

// MaxTag is the maximum tag number supported by this package (for any class).
const MaxTag = 0x3FFF

// Class holds the class part of an ASN.1 tag. The class acts as a namespace for
// the tag number. A Class value is an unsigned 2-bit integer. The relevant bits
// are the two most significant bits of the underlying integer. Class is an
// alias for Tag to make operations involving classes more convenient.
type Class = Tag

// classMask is the bitmask to extract the Class component from a Tag value.
const classMask = Tag(0b11 << 14)

// Predefined [Class] constants. These are all the possible values that can be
// encoded in the [Class] type.
const (
	ClassUniversal Class = iota << 14
	ClassApplication
	ClassContextSpecific
	ClassPrivate
)

// Class returns the class bits of t. The class bits are the two most
// significant bits of t.
func (t Tag) Class() Class {
	return t & classMask
}

// Number returns the tag number of t as an uint. The tag number does not
// include the class of the tag.
func (t Tag) Number() uint {
	return uint(t &^ classMask)
}

// String returns a string representation of t in a format similar to the one
// used in ASN.1 notation. The tag number is enclosed by square brackets and
// prefixed with the class used. To avoid ambiguity, the UNIVERSAL word is used
// for universal tags.
func (t Tag) String() string {
	n := strconv.FormatUint(uint64(t.Number()), 10)
	switch t.Class() {
	case ClassUniversal:
		return "[UNIVERSAL " + n + "]"
	case ClassApplication:
		return "[APPLICATION " + n + "]"
	case ClassContextSpecific:
		return "[" + n + "]"
	case ClassPrivate:
		return "[PRIVATE " + n + "]"
	}
	panic("unreachable")
}

// TagReserved is the reserved tag number in the [ClassUniversal] namespace to
// be used by encoding rules. This assignment is defined in Rec. ITU-T X.680,
// section 8, Table 1.
const TagReserved Tag = ClassUniversal | 0

// These are the ASN.1 tags defined in the [ClassUniversal] namespace. These
// assignments are defined in Rec. ITU-T X.680, section 8, Table 1.
const (
	TagBoolean          = ClassUniversal | 1
	TagInteger          = ClassUniversal | 2
	TagBitString        = ClassUniversal | 3
	TagOctetString      = ClassUniversal | 4
	TagNull             = ClassUniversal | 5
	TagOID              = ClassUniversal | 6
	TagObjectDescriptor = ClassUniversal | 7
	TagExternal         = ClassUniversal | 8
	TagReal             = ClassUniversal | 9
	TagEnumerated       = ClassUniversal | 10
	TagEmbeddedPDV      = ClassUniversal | 11
	TagUTF8String       = ClassUniversal | 12
	TagRelativeOID      = ClassUniversal | 13
	TagTime             = ClassUniversal | 14
	_                   = ClassUniversal | 15 // reserved for future use
	TagSequence         = ClassUniversal | 16
	TagSet              = ClassUniversal | 17
	TagNumericString    = ClassUniversal | 18
	TagPrintableString  = ClassUniversal | 19
	TagTeletexString    = ClassUniversal | 20
	TagT61String        = TagTeletexString
	TagVideotexString   = ClassUniversal | 21
	TagIA5String        = ClassUniversal | 22
	TagUTCTime          = ClassUniversal | 23
	TagGeneralizedTime  = ClassUniversal | 24
	TagGraphicString    = ClassUniversal | 25
	TagVisibleString    = ClassUniversal | 26
	TagISO646String     = TagVisibleString
	TagGeneralString    = ClassUniversal | 27
	TagUniversalString  = ClassUniversal | 28
	TagCharacterString  = ClassUniversal | 29
	TagBMPString        = ClassUniversal | 30
	TagDate             = ClassUniversal | 31
	TagTimeOfDay        = ClassUniversal | 32
	TagDateTime         = ClassUniversal | 33
	TagDuration         = ClassUniversal | 34
	TagOIDIRI           = ClassUniversal | 35
	TagRelativeOIDIRI   = ClassUniversal | 36
)
