// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package internal

import (
	"math/bits"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"codello.dev/asn1"
)

// FieldParameters is the parsed representation of tag string from a struct
// field.
type FieldParameters struct {
	Ignore   bool     // true iff this field should be ignored
	Tag      asn1.Tag // the EXPLICIT or IMPLICIT class and tag number (maybe nil).
	Optional bool     // true iff the field is OPTIONAL
	Explicit bool     // true iff an EXPLICIT tag is in use.
	OmitZero bool     // true iff this should be omitted if zero when marshaling.
	Nullable bool     // true iff this can encode to and decode from null.
}

// ParseFieldParameters will parse a given tag string into a FieldParameters
// structure, ignoring unknown parts of the string. The string must be formatted
// according to the package documentation of the asn1 package.
func ParseFieldParameters(str string) (ret FieldParameters) {
	hasClass := false
	for part := range strings.SplitSeq(str, ",") {
		switch {
		case part == "-":
			ret.Ignore = true
		case part == "optional":
			ret.Optional = true
		case part == "explicit":
			ret.Explicit = true
		case strings.HasPrefix(part, "tag:"):
			i, err := strconv.ParseUint(part[4:], 10, bits.UintSize)
			if err == nil {
				if !hasClass {
					ret.Tag = asn1.ClassContextSpecific
				}
				// TODO: Check overflow?
				ret.Tag = ret.Tag.Class() | asn1.Tag(i)
			}
		case part == "application":
			ret.Tag = ret.Tag&^(0b11<<14) | asn1.ClassApplication
			hasClass = true
		case part == "private":
			ret.Tag = ret.Tag&^(0b11<<14) | asn1.ClassPrivate
			hasClass = true
		case part == "universal":
			ret.Tag = ret.Tag&^(0b11<<14) | asn1.ClassUniversal
			hasClass = true
		case part == "omitzero":
			ret.OmitZero = true
		case part == "nullable":
			ret.Nullable = true
		}
	}
	return ret
}

// ExtensibleType is the type of asn1.Extensible.
var ExtensibleType = reflect.TypeFor[asn1.Extensible]()

// Field is a struct field that holds an ASN.1 data value.
type Field struct {
	Index  []int        // index sequence for [reflect.Value.FieldByIndex]
	Type   reflect.Type // type of the field
	Params FieldParameters
}

// fieldCache maps struct types to their []Field.
var fieldCache sync.Map

// StructFields returns the fields of the struct type t. Struct fields with a
// `asn1:"-"` tag are ignored, as are non-exported struct fields. Fields of
// embedded structs are returned as if they were fields of the containing struct.
func StructFields(t reflect.Type) []Field {
	if fields, ok := fieldCache.Load(t); ok {
		return fields.([]Field)
	}
	fields, _ := fieldCache.LoadOrStore(t, appendFields(nil, t, nil))
	return fields.([]Field)
}

// appendFields appends the fields of the struct type t to fields. index is the
// index sequence of t in the containing struct.
func appendFields(fields []Field, t reflect.Type, index []int) []Field {
	for i := range t.NumField() {
		field := t.Field(i)
		params := ParseFieldParameters(field.Tag.Get("asn1"))
		if params.Ignore || !field.IsExported() {
			continue
		}
		fi := append(slices.Clip(index), i)
		if field.Anonymous && params.Tag == 0 && field.Type.Kind() == reflect.Struct && field.Type != ExtensibleType {
			fields = appendFields(fields, field.Type, fi)
			continue
		}
		fields = append(fields, Field{fi, field.Type, params})
	}
	return fields
}
