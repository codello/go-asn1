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

// Extension status values matching asn1.Extension.
const (
	extensionRoot     = 0
	extensionAddition = -1
	extensionRoot2    = -2
)

// Parameters is the parsed representation of tag string from a struct
// field.
type Parameters[T ~uint16] struct {
	Ignore   bool // true iff this field should be ignored
	Tag      T    // the EXPLICIT or IMPLICIT class and tag number (may be 0).
	Optional bool // true iff the field is OPTIONAL
	Explicit bool // true iff an EXPLICIT tag is in use.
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
	case p.Group && *p != (Parameters[T]{Group: true}):
		return errors.New("group with other options")
	case p.Inline && *p != (Parameters[T]{Inline: true}):
		return errors.New("inline with other options")
	}
	return nil
}

// ExtensibleType is the type of asn1.Extensible. The asn1 package sets it.
var ExtensibleType reflect.Type

// StructLayout is the resolved ASN.1 layout of a Go struct type.
type StructLayout[T ~uint16] struct {
	Extensible bool
	Fields     []Field[T]
}

// Field is a value field of a Go struct that corresponds to one ASN.1
// component. Struct tags, extension markers and group headers are resolved into
// a Field value.
type Field[T ~uint16] struct {
	Name       string
	Index      []int // index sequence for [reflect.Value.FieldByIndex]
	Type       reflect.Type
	Tag        T
	Explicit   bool
	Optional   bool
	Extension  int // 0: root, -1: standalone addition, -2: root after second marker, >0: group number
	GroupDepth int // >0 when inside an asn1:"group" pointer; index step of group pointer
}

// fieldCache maps struct types to their StructLayout[T], or to an error if a
// struct tag is invalid.
var fieldCache sync.Map

// Struct returns the resolved ASN.1 layout of the struct type t. Struct fields
// with an `asn1:"-"` tag are ignored, as are non-embedded, non-exported struct
// fields. Fields of embedded structs, inline structs, and extension addition
// groups are flattened into Fields in order, with their Index going through any
// pointers. If the struct is not a valid type declaration per the asn1 package
// rules, Struct returns an error.
func Struct[T ~uint16](t reflect.Type) (StructLayout[T], error) {
	v, ok := fieldCache.Load(t)
	if !ok {
		var layout StructLayout[T]
		if err := layout.appendFields(t, nil, nil, 0, 0); err != nil {
			v = err
		} else {
			v = layout
		}
		v, _ = fieldCache.LoadOrStore(t, v)
	}
	if err, ok := v.(error); ok {
		return StructLayout[T]{}, err
	}
	return v.(StructLayout[T]), nil
}

// appendFields appends the value fields of struct type t to l. index is the
// index sequence of t in the containing struct. outer contains the struct types
// enclosing t for cycle detection. ext and groupDepth are inherited from an
// enclosing extension addition, group, embedded, or inline struct.
func (l *StructLayout[T]) appendFields(t reflect.Type, index []int, outer []reflect.Type, ext, groupDepth int) error {
	outer = append(slices.Clip(outer), t)
	markers := 0
	nextGroup := 0
	for i := range t.NumField() {
		field := t.Field(i)
		rawTag, hasTag := field.Tag.Lookup("asn1")
		if !field.IsExported() && hasTag && rawTag != "-" {
			return fmt.Errorf("unexported struct field %s cannot have asn1 tag %q", field.Name, rawTag)
		}
		params, err := Parse[T](rawTag)
		if err != nil {
			return fmt.Errorf("struct field %s has invalid asn1 tag: %w", field.Name, err)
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
			markers++
		}
		switch {
		case ft == ExtensibleType && field.Type != ExtensibleType:
			return fmt.Errorf("struct field %s has type %s, use asn1.Extensible", field.Name, field.Type)
		case markers > 0 && len(outer) > 1:
			// An embedded or inline struct is like COMPONENTS OF, which does
			// not include extension markers (Rec. ITU-T X.680, 25.5).
			return fmt.Errorf("embedded or inline struct %s has an extension marker", t)
		case markers > 2:
			// Rec. ITU-T X.680, 25.1 allows one extension marker or a pair.
			return fmt.Errorf("struct field %s is a third extension marker", field.Name)
		case params.Group && (field.Type.Kind() != reflect.Pointer || ft.Kind() != reflect.Struct):
			return fmt.Errorf("group struct field %s must be a pointer to a struct", field.Name)
		case params.Group && markers != 1:
			// Rec. ITU-T X.680, 25.1 allows groups only as extension additions.
			return fmt.Errorf("group struct field %s is not an extension addition", field.Name)
		case params.Inline && (ft.Kind() != reflect.Struct || ft == ExtensibleType):
			return fmt.Errorf("inline struct field %s must be a struct or a pointer to a struct", field.Name)
		case params == Parameters[T]{}, params.Group, params.Inline:
		case embedded:
			return fmt.Errorf("embedded struct field %s cannot have options without a tag number", field.Name)
		case field.Type == ExtensibleType:
			return fmt.Errorf("struct field %s of type asn1.Extensible cannot have options", field.Name)
		}
		if field.Type == ExtensibleType {
			l.Extensible = true
			continue
		}
		fieldExt := ext
		if len(outer) == 1 {
			switch markers {
			case 1:
				fieldExt = extensionAddition
			case 2:
				fieldExt = extensionRoot2
			default:
				fieldExt = extensionRoot
			}
		}
		fi := append(slices.Clip(index), i)
		if !params.Group && !embedded && !params.Inline {
			l.Fields = append(l.Fields, Field[T]{
				Name:       field.Name,
				Index:      fi,
				Type:       field.Type,
				Tag:        params.Tag,
				Explicit:   params.Explicit,
				Optional:   params.Optional,
				Extension:  fieldExt,
				GroupDepth: groupDepth,
			})
			continue
		}
		// Flatten fields of an embedded, inline, or group struct.
		if slices.Contains(outer, ft) {
			return fmt.Errorf("struct field %s makes a cycle", field.Name)
		}
		childExt, childGroupDepth := fieldExt, groupDepth
		if params.Group {
			nextGroup++
			childExt = nextGroup
			childGroupDepth = len(fi)
		}
		n := len(l.Fields)
		if err = l.appendFields(ft, fi, outer, childExt, childGroupDepth); err != nil {
			return err
		}
		if params.Group && len(l.Fields) == n {
			return fmt.Errorf("group struct field %s has no fields", field.Name)
		}
	}
	return nil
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
