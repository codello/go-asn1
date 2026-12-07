// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package fields parses the asn1 struct tags and the fields of struct types. It
// does not import the asn1 package, so that the asn1 package can use it. The
// type parameter T is asn1.Tag.
package fields

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The class bits and the maximum number of an asn1.Tag.
const (
	classUniversal = iota << 14
	classApplication
	classContextSpecific
	classPrivate

	maxTag = 0x3FFF
)

// Parameters is the parsed representation of tag string from a struct
// field.
type Parameters[T ~uint16] struct {
	Ignore   bool // true iff this field should be ignored
	Tag      T    // the EXPLICIT or IMPLICIT class and tag number (maybe nil).
	Optional bool // true iff the field is OPTIONAL
	Explicit bool // true iff an EXPLICIT tag is in use.
	OmitZero bool // true iff this should be omitted if zero when marshaling.
	Nullable bool // true iff this can encode to and decode from null.
	Group    bool // true iff the field is an extension addition group
	Inline   bool // true iff the fields of the field belong to the containing struct
}

// Parse parses the asn1 struct tag str of a struct field. The
// string must be formatted according to the package documentation of the asn1
// package. Parse returns an error if str is not a valid asn1
// struct tag.
func Parse[T ~uint16](str string) (Parameters[T], error) {
	var ret Parameters[T]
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
		optGroup
		optInline
	)
	class := T(classContextSpecific)
	var number uint64
	var seen int
	for part := range strings.SplitSeq(str, ",") {
		var opt int
		switch part {
		case "application":
			class, opt = classApplication, optClass
		case "private":
			class, opt = classPrivate, optClass
		case "universal":
			class, opt = classUniversal, optClass
		case "explicit":
			ret.Explicit, opt = true, optExplicit
		case "optional":
			ret.Optional, opt = true, optOptional
		case "omitzero":
			ret.OmitZero, opt = true, optOmitZero
		case "nullable":
			ret.Nullable, opt = true, optNullable
		case "group":
			ret.Group, opt = true, optGroup
		case "inline":
			ret.Inline, opt = true, optInline
		case "-":
			return Parameters[T]{}, errors.New(`option "-" must be the only option`)
		default:
			s, ok := strings.CutPrefix(part, "tag:")
			if !ok {
				return Parameters[T]{}, fmt.Errorf("unknown option %q", part)
			}
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil || n > maxTag {
				return Parameters[T]{}, fmt.Errorf("invalid tag number %q", s)
			}
			number, opt = n, optTag
		}
		if seen&opt != 0 {
			if opt == optClass {
				return Parameters[T]{}, errors.New("more than one class")
			}
			return Parameters[T]{}, fmt.Errorf("duplicate option %q", part)
		}
		seen |= opt
	}
	switch {
	case seen&optTag != 0 && class == classUniversal && number == 0:
		return Parameters[T]{}, errors.New("tag [UNIVERSAL 0] is reserved")
	case seen&optTag != 0:
		ret.Tag = class | T(number)
	case seen&optClass != 0:
		return Parameters[T]{}, errors.New("class without tag number")
	}
	return ret, ret.Validate()
}

// Validate returns an error if the fields of p indicate a configuration that is
// not allowed by the asn1 package documentation.
func (p *Parameters[T]) Validate() error {
	switch {
	case p.Explicit && p.Tag == 0:
		return errors.New("explicit without tag number")
	case p.Nullable && p.Tag != 0 && !p.Explicit:
		// A nullable value is like a CHOICE, which cannot have an IMPLICIT tag
		// (Rec. ITU-T X.680, 31.2.9).
		return errors.New("nullable with implicit tag")
	case p.Group && *p != (Parameters[T]{Group: true}):
		return errors.New("group with other options")
	case p.Inline && *p != (Parameters[T]{Inline: true}):
		return errors.New("inline with other options")
	}
	return nil
}

// ExtensibleType is the type of asn1.Extensible. The asn1 package sets it.
var ExtensibleType reflect.Type

// Field is a struct field that holds an ASN.1 data value, an extension marker,
// or an extension addition group. The fields of a group follow the group.
type Field[T ~uint16] struct {
	Index    []int        // index sequence for [reflect.Value.FieldByIndex]
	Type     reflect.Type // type of the field
	Params   Parameters[T]
	GroupLen int // number of fields of a group
}

// fieldCache maps struct types to their []Field[T], or to an error if a struct tag
// is invalid.
var fieldCache sync.Map

// Struct returns the fields of the struct type t. Struct fields with a
// `asn1:"-"` tag are ignored, as are non-embedded, non-exported struct fields.
// Fields of embedded structs and pointers to structs are returned as if they
// were fields of the containing struct. Their index sequence goes through the
// pointers. If the struct is not a valid type declaration per the asn1 package
// rules, Struct returns an error.
//
// Extension markers (asn1.Extensible) are always included, embedded or not.
func Struct[T ~uint16](t reflect.Type) ([]Field[T], error) {
	v, ok := fieldCache.Load(t)
	if !ok {
		if fields, err := appendFields[T](nil, t, nil, nil); err != nil {
			v = err
		} else {
			v = fields
		}
		v, _ = fieldCache.LoadOrStore(t, v)
	}
	if err, ok := v.(error); ok {
		return nil, err
	}
	return v.([]Field[T]), nil
}

// appendFields appends the fields of the struct type t to fields. index is the
// index sequence of t in the containing struct. outer contains the struct types
// that embed t.
func appendFields[T ~uint16](fields []Field[T], t reflect.Type, index []int, outer []reflect.Type) ([]Field[T], error) {
	outer = append(slices.Clip(outer), t)
	extensionMarkers := 0
	for i := range t.NumField() {
		field := t.Field(i)
		rawTag, hasTag := field.Tag.Lookup("asn1")
		if !field.IsExported() && hasTag && rawTag != "-" {
			return nil, fmt.Errorf("unexported struct field %s cannot have asn1 tag %q", field.Name, rawTag)
		}
		params, err := Parse[T](rawTag)
		if err != nil {
			return nil, fmt.Errorf("struct field %s has invalid asn1 tag: %w", field.Name, err)
		}
		ft := field.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		embedded := field.Anonymous && params.Tag == 0 && ft.Kind() == reflect.Struct && ft != ExtensibleType
		if params.Ignore || !field.IsExported() && !embedded && field.Type != ExtensibleType {
			continue
		}
		if field.Type == ExtensibleType {
			extensionMarkers++
		}
		switch {
		case ft == ExtensibleType && field.Type != ExtensibleType:
			return nil, fmt.Errorf("struct field %s has type %s, use asn1.Extensible", field.Name, field.Type)
		case field.Type == ExtensibleType && len(outer) > 1:
			// An embedded or inline struct is like COMPONENTS OF, which does
			// not include extension markers (Rec. ITU-T X.680, 25.5).
			return nil, fmt.Errorf("embedded or inline struct %s has an extension marker", t)
		case extensionMarkers > 2:
			// Rec. ITU-T X.680, 25.1 allows one extension marker or a pair.
			return nil, fmt.Errorf("struct field %s is a third extension marker", field.Name)
		case params.Group && (field.Type.Kind() != reflect.Pointer || ft.Kind() != reflect.Struct):
			return nil, fmt.Errorf("group struct field %s must be a pointer to a struct", field.Name)
		case params.Group && extensionMarkers != 1:
			// Rec. ITU-T X.680, 25.1 allows groups only as extension additions.
			return nil, fmt.Errorf("group struct field %s is not an extension addition", field.Name)
		case params.Inline && (ft.Kind() != reflect.Struct || ft == ExtensibleType):
			return nil, fmt.Errorf("inline struct field %s must be a struct or a pointer to a struct", field.Name)
		case params == Parameters[T]{}, params.Group, params.Inline:
		case embedded:
			return nil, fmt.Errorf("embedded struct field %s cannot have options without a tag number", field.Name)
		case field.Type == ExtensibleType:
			return nil, fmt.Errorf("struct field %s of type asn1.Extensible cannot have options", field.Name)
		}
		fi := append(slices.Clip(index), i)
		switch {
		case params.Group:
			fields = append(fields, Field[T]{Index: fi, Type: field.Type, Params: params})
		case !embedded && !params.Inline:
			fields = append(fields, Field[T]{Index: fi, Type: field.Type, Params: params})
			continue
		}
		// The fields of an embedded or inline struct or of a group follow.
		if slices.Contains(outer, ft) {
			return nil, fmt.Errorf("struct field %s makes a cycle", field.Name)
		}
		n := len(fields)
		if fields, err = appendFields(fields, ft, fi, outer); err != nil {
			return nil, err
		}
		if params.Group {
			fields[n-1].GroupLen = len(fields) - n
		}
		if params.Group && len(fields) == n {
			return nil, fmt.Errorf("group struct field %s has no fields", field.Name)
		}
	}
	return fields, nil
}

// ByIndex navigates index inside the struct v. index must be a field index
// sequence returned by [Struct]. If alloc is true, any nil embedded, inline, or
// group pointer along the path is allocated; otherwise a nil pointer returns an
// error.
func ByIndex(v reflect.Value, index []int, alloc bool) (reflect.Value, error) {
	for i, x := range index {
		if i == 0 || v.Kind() != reflect.Pointer {
			v = v.Field(x)
			continue
		}
		if v.IsNil() {
			if !alloc {
				return reflect.Value{}, errors.New("nil embedded or inline struct pointer")
			}
			if !v.CanSet() {
				return reflect.Value{}, fmt.Errorf("cannot set embedded pointer to unexported struct type %s", v.Type().Elem())
			}
			v.Set(reflect.New(v.Type().Elem()))
		}
		v = v.Elem().Field(x)
	}
	return v, nil
}

// Lookup navigates index inside the struct v without allocating pointers.
// index must be a field index sequence returned by [Struct]. If groupDepth > 0
// and the pointer at index step groupDepth is nil, Lookup returns the zero
// [reflect.Value] and a nil error to indicate the extension addition group is
// absent. Any other nil embedded or inline pointer returns an error.
func Lookup(v reflect.Value, index []int, groupDepth int) (reflect.Value, error) {
	for i, x := range index {
		if i > 0 && v.Kind() == reflect.Pointer {
			if v.IsNil() {
				if groupDepth > 0 && i == groupDepth {
					return reflect.Value{}, nil
				}
				return reflect.Value{}, errors.New("nil embedded or inline struct pointer")
			}
			v = v.Elem()
		}
		v = v.Field(x)
	}
	return v, nil
}
