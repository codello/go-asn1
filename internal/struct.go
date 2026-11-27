// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package internal

import (
	"errors"
	"fmt"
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

// ParseFieldParameters parses the asn1 struct tag str of a struct field. The
// string must be formatted according to the package documentation of the asn1
// package. ParseFieldParameters returns an error if str is not a valid asn1
// struct tag.
func ParseFieldParameters(str string) (FieldParameters, error) {
	var ret FieldParameters
	switch str {
	case "":
		return ret, nil
	case "-":
		ret.Ignore = true
		return ret, nil
	}
	const (
		optTag = 1 << iota
		optClass
		optExplicit
		optOptional
		optOmitZero
		optNullable
	)
	class := asn1.ClassContextSpecific
	var number uint64
	var seen int
	for part := range strings.SplitSeq(str, ",") {
		var opt int
		switch part {
		case "application":
			class, opt = asn1.ClassApplication, optClass
		case "private":
			class, opt = asn1.ClassPrivate, optClass
		case "universal":
			class, opt = asn1.ClassUniversal, optClass
		case "explicit":
			ret.Explicit, opt = true, optExplicit
		case "optional":
			ret.Optional, opt = true, optOptional
		case "omitzero":
			ret.OmitZero, opt = true, optOmitZero
		case "nullable":
			ret.Nullable, opt = true, optNullable
		case "-":
			return FieldParameters{}, errors.New(`option "-" must be the only option`)
		default:
			s, ok := strings.CutPrefix(part, "tag:")
			if !ok {
				return FieldParameters{}, fmt.Errorf("unknown option %q", part)
			}
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil || n > asn1.MaxTag {
				return FieldParameters{}, fmt.Errorf("invalid tag number %q", s)
			}
			number, opt = n, optTag
		}
		if seen&opt != 0 {
			if opt == optClass {
				return FieldParameters{}, errors.New("more than one class")
			}
			return FieldParameters{}, fmt.Errorf("duplicate option %q", part)
		}
		seen |= opt
	}
	switch {
	case seen&optTag != 0 && class == asn1.ClassUniversal && number == 0:
		return FieldParameters{}, errors.New("tag [UNIVERSAL 0] is reserved")
	case seen&optTag != 0:
		ret.Tag = class | asn1.Tag(number)
	case seen&optClass != 0:
		return FieldParameters{}, errors.New("class without tag number")
	case ret.Explicit:
		return FieldParameters{}, errors.New("explicit without tag number")
	}
	return ret, nil
}

// ExtensibleType is the type of asn1.Extensible.
var ExtensibleType = reflect.TypeFor[asn1.Extensible]()

// Field is a struct field that holds an ASN.1 data value.
type Field struct {
	Index  []int        // index sequence for [reflect.Value.FieldByIndex]
	Type   reflect.Type // type of the field
	Params FieldParameters
}

// fieldCache maps struct types to their []Field, or to an error if a struct tag
// is invalid.
var fieldCache sync.Map

// StructFields returns the fields of the struct type t. Struct fields with a
// `asn1:"-"` tag are ignored, as are non-embedded, non-exported struct fields.
// Fields of embedded structs are returned as if they were fields of the
// containing struct. If the struct tag of a field is invalid, StructFields
// returns an error.
func StructFields(t reflect.Type) ([]Field, error) {
	v, ok := fieldCache.Load(t)
	if !ok {
		if fields, err := appendFields(nil, t, nil); err != nil {
			v = err
		} else {
			v = fields
		}
		v, _ = fieldCache.LoadOrStore(t, v)
	}
	if err, ok := v.(error); ok {
		return nil, err
	}
	return v.([]Field), nil
}

// appendFields appends the fields of the struct type t to fields. index is the
// index sequence of t in the containing struct.
func appendFields(fields []Field, t reflect.Type, index []int) ([]Field, error) {
	for i := range t.NumField() {
		field := t.Field(i)
		rawTag, hasTag := field.Tag.Lookup("asn1")
		if !field.IsExported() && hasTag && rawTag != "-" {
			return nil, fmt.Errorf("unexported struct field %s cannot have asn1 tag %q", field.Name, rawTag)
		}
		params, err := ParseFieldParameters(rawTag)
		if err != nil {
			return nil, fmt.Errorf("struct field %s has invalid asn1 tag: %w", field.Name, err)
		}
		embedded := field.Anonymous && params.Tag == 0 && field.Type.Kind() == reflect.Struct && field.Type != ExtensibleType
		if params.Ignore || !field.IsExported() && !embedded {
			continue
		}
		switch {
		case params == FieldParameters{}:
		case embedded:
			return nil, fmt.Errorf("embedded struct field %s cannot have options without a tag number", field.Name)
		case field.Type == ExtensibleType:
			return nil, fmt.Errorf("struct field %s of type asn1.Extensible cannot have options", field.Name)
		}
		fi := append(slices.Clip(index), i)
		if embedded {
			if fields, err = appendFields(fields, field.Type, fi); err != nil {
				return nil, err
			}
			continue
		}
		fields = append(fields, Field{fi, field.Type, params})
	}
	return fields, nil
}
