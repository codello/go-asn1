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
	"math"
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

// Bounds holds parsed lower and upper integer bounds from a struct tag.
type Bounds struct {
	Lower    int64
	HasLower bool
	Upper    int64
	HasUpper bool
}

// IsZero reports whether both bounds are absent.
func (b Bounds) IsZero() bool {
	return !b.HasLower && !b.HasUpper
}

// Parameters is the parsed representation of a struct tag.
type Parameters[T ~uint16] struct {
	Ignore     bool   // true iff this field should be ignored
	Tag        T      // the EXPLICIT or IMPLICIT class and tag number (may be 0).
	Optional   bool   // true iff the field is OPTIONAL
	Explicit   bool   // true iff an EXPLICIT tag is in use.
	Implicit   bool   // true iff an IMPLICIT tag is in use.
	Group      bool   // true iff the field is an extension addition group
	Inline     bool   // true iff the fields of the field belong to the containing struct
	Value      Bounds // parsed value constraint bounds
	Size       Bounds // parsed size constraint bounds
	Extensible bool   // true iff the value or size constraint is extensible
}

// Parse parses the asn1 struct tag str. The string must be formatted according
// to [codello.dev/asn1.ReflectSchema]. Parse returns an error if str is not a
// valid asn1 struct tag.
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
		optImplicit
		optOptional
		optGroup
		optInline
		optValue
		optSize
		optExtensible
	)
	class := T(classContextSpecific)
	var number uint64
	var seen int
	for part := range strings.SplitSeq(str, ",") {
		key, val, hasVal := strings.Cut(part, ":")
		var opt int
		switch key {
		case "application":
			class, opt = classApplication, optClass
		case "private":
			class, opt = classPrivate, optClass
		case "universal":
			class, opt = classUniversal, optClass
		case "explicit":
			ret.Explicit, opt = true, optExplicit
		case "implicit":
			ret.Implicit, opt = true, optImplicit
		case "optional":
			ret.Optional, opt = true, optOptional
		case "group":
			ret.Group, opt = true, optGroup
		case "inline":
			ret.Inline, opt = true, optInline
		case "...":
			ret.Extensible, opt = true, optExtensible
		case "-":
			if hasVal {
				return Parameters[T]{}, fmt.Errorf("unknown option %q", part)
			}
			return Parameters[T]{}, errors.New(`option "-" must be the only option`)
		case "tag":
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil || n > maxTag {
				return Parameters[T]{}, fmt.Errorf("invalid tag number %q", val)
			}
			number, opt = n, optTag
		case "value":
			b, err := parseBounds(val, false)
			if err != nil {
				return Parameters[T]{}, fmt.Errorf("invalid value constraint: %w", err)
			}
			ret.Value, opt = b, optValue
		case "size":
			b, err := parseBounds(val, true)
			if err != nil {
				return Parameters[T]{}, fmt.Errorf("invalid size constraint: %w", err)
			}
			ret.Size, opt = b, optSize
		default:
			return Parameters[T]{}, fmt.Errorf("unknown option %q", part)
		}
		if hasVal && opt&(optTag|optValue|optSize) == 0 {
			return Parameters[T]{}, fmt.Errorf("option %q does not take a value", key)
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

// parseBounds parses a single bound "n" or a range "lo..hi" into [Bounds].
// "MIN" is accepted as an unbounded lower bound and "MAX" as an unbounded upper
// bound. If nonNeg is true, numeric bounds must be in [0, math.MaxInt].
func parseBounds(s string, nonNeg bool) (Bounds, error) {
	loStr, hiStr, isRange := strings.Cut(s, "..")
	if !isRange {
		n, err := parseBoundInt(s, nonNeg)
		if err != nil {
			return Bounds{}, err
		}
		return Bounds{Lower: n, HasLower: true, Upper: n, HasUpper: true}, nil
	}
	var b Bounds
	if loStr != "MIN" {
		n, err := parseBoundInt(loStr, nonNeg)
		if err != nil {
			return Bounds{}, err
		}
		b.Lower, b.HasLower = n, true
	}
	if hiStr != "MAX" {
		n, err := parseBoundInt(hiStr, nonNeg)
		if err != nil {
			return Bounds{}, err
		}
		b.Upper, b.HasUpper = n, true
	}
	if b.IsZero() {
		return Bounds{}, errors.New("bounds cannot be MIN..MAX")
	}
	if b.HasLower && b.HasUpper && b.Lower > b.Upper {
		return Bounds{}, fmt.Errorf("lower bound %d exceeds upper bound %d", b.Lower, b.Upper)
	}
	return b, nil
}

// parseBoundInt parses a single decimal integer bound. Leading "+" signs are
// rejected. If nonNeg is true, the value must be in [0, math.MaxInt].
func parseBoundInt(s string, nonNeg bool) (int64, error) {
	if strings.HasPrefix(s, "+") || (nonNeg && strings.HasPrefix(s, "-")) {
		return 0, fmt.Errorf("invalid bound %q", s)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid bound %q", s)
	}
	if nonNeg && (n < 0 || n > math.MaxInt) {
		return 0, fmt.Errorf("size bound %q out of range", s)
	}
	return n, nil
}

// Validate returns an error if the fields of p indicate a configuration that is
// not allowed by ASN.1.
func (p *Parameters[T]) Validate() error {
	switch {
	case p.Explicit && p.Implicit:
		return errors.New("explicit with implicit")
	case p.Explicit && p.Tag == 0:
		return errors.New("explicit without tag number")
	case p.Implicit && p.Tag == 0:
		return errors.New("implicit without tag number")
	case !p.Value.IsZero() && !p.Size.IsZero():
		return errors.New("value and size constraints are mutually exclusive")
	case p.Extensible && p.Value.IsZero() && p.Size.IsZero():
		return errors.New(`option "..." requires a value or size constraint`)
	case p.Group && *p != (Parameters[T]{Group: true}):
		return errors.New("group with other options")
	case p.Inline && *p != (Parameters[T]{Inline: true}):
		return errors.New("inline with other options")
	}
	return nil
}

// ExtensibleType, SetType, ChoiceType, and ChoiceSpecType are set by the asn1
// package.
var (
	ExtensibleType reflect.Type
	SetType        reflect.Type
	ChoiceType     reflect.Type
	ChoiceSpecType reflect.Type
)

// FindChoiceStruct inspects the interface type t for a CHOICE marker method
// taking an asn1.ChoiceOf[T] parameter. It returns (T, nil) if found, (nil, nil)
// if t is not a choice interface, or an error if the marker method is invalid.
func FindChoiceStruct(t reflect.Type) (reflect.Type, error) {
	var spec reflect.Type
	if t.Kind() != reflect.Interface || ChoiceSpecType == nil {
		return spec, nil
	}
	for m := range t.Methods() {
		mt := m.Type
		for in := range mt.Ins() {
			if in.Implements(ChoiceSpecType) {
				if mt.NumIn() != 1 || mt.NumOut() != 0 {
					return nil, fmt.Errorf("CHOICE marker method %s must take a single asn1.ChoiceOf parameter and return nothing", m.Name)
				}
				if spec != nil {
					return nil, fmt.Errorf("interface %s has multiple asn1.ChoiceOf marker methods", t)
				}
				spec = in
			}
		}
		for out := range mt.Outs() {
			if out.Implements(ChoiceSpecType) {
				return nil, fmt.Errorf("CHOICE marker method %s must take asn1.ChoiceOf as a parameter, not return it", m.Name)
			}
		}
	}
	if spec == nil {
		return spec, nil
	}
	// Only ChoiceOf[T] implements choiceSpec without pointer or embedding promotion.
	if spec.Kind() != reflect.Struct || spec.NumField() != 1 || spec.Field(0).Anonymous {
		return nil, fmt.Errorf("CHOICE marker parameter %s must be an asn1.ChoiceOf[T] value", spec)
	}
	// asn1.ChoiceOf[T] is struct{ _ func(T) }.
	alts := spec.Field(0).Type.In(0)
	if alts.Kind() != reflect.Struct {
		return nil, fmt.Errorf("asn1.ChoiceOf type argument %s must be a struct", alts)
	}
	return alts, nil
}

// StructLayout is the resolved ASN.1 layout of a Go struct type.
type StructLayout[T ~uint16] struct {
	Set        bool
	Choice     bool
	Extensible bool
	Fields     []Field[T]
	ExtStart   int // index in Fields where extension additions start, inclusive
	ExtEnd     int // index in Fields where extension additions end, exclusive
}

// Field represents the field of a Go struct that corresponds to one ASN.1
// component. Struct tags, extension markers and group headers are resolved into
// a Field value.
type Field[T ~uint16] struct {
	Name       string
	Index      []int // index sequence for [reflect.Value.FieldByIndex]
	Type       reflect.Type
	Tag        T
	Explicit   bool
	Implicit   bool
	Optional   bool
	Value      Bounds
	Size       Bounds
	Extensible bool
	Group      int // >0 identifies an extension addition group
	groupDepth int // >0 when inside an asn1:"group" pointer; index step of group pointer
}

// fieldCache maps struct types to their StructLayout[T], or to an error if a
// struct tag is invalid.
var fieldCache sync.Map

// Of returns the resolved ASN.1 layout of the struct type t, following the
// struct mapping and tag rules documented in the asn1 package (see
// asn1.ReflectSchema). Embedded, inline, and group structs are flattened into
// Fields in order. Of returns an error if t is not a valid struct declaration.
func Of[T ~uint16](t reflect.Type) (StructLayout[T], error) {
	v, ok := fieldCache.Load(t)
	if !ok {
		var b layoutBuilder[T]
		if err := b.build(t); err != nil {
			v = err
		} else {
			v = b.layout
		}
		v, _ = fieldCache.LoadOrStore(t, v)
	}
	if err, ok := v.(error); ok {
		return StructLayout[T]{}, err
	}
	return v.(StructLayout[T]), nil
}

// layoutBuilder accumulates a [StructLayout] while traversing struct fields.
type layoutBuilder[T ~uint16] struct {
	layout        StructLayout[T]
	outer         []reflect.Type // enclosing struct types for cycle and depth checks
	extMarkers    int
	setMarkers    int
	choiceMarkers int
	nextGroup     int
}

// build populates b.layout from the top-level struct type t.
func (b *layoutBuilder[T]) build(t reflect.Type) error {
	for f := range t.Fields() {
		if f.Type == ChoiceType {
			b.layout.Choice = true
			break
		}
	}
	if err := b.buildFields(t, nil, 0, 0); err != nil {
		return err
	}
	if b.extMarkers == 0 {
		b.layout.ExtStart = len(b.layout.Fields)
	}
	if b.extMarkers < 2 {
		b.layout.ExtEnd = len(b.layout.Fields)
	}
	return nil
}

// buildFields appends the fields of struct type t to b.layout. index is the
// index sequence of t in the containing struct. group and groupDepth are
// inherited from an enclosing group, embedded, or inline struct.
func (b *layoutBuilder[T]) buildFields(t reflect.Type, index []int, group, groupDepth int) error {
	b.outer = append(b.outer, t)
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
		if field.Type == ChoiceType || field.Type == SetType || field.Type == ExtensibleType {
			if err = b.handleMarker(field, params); err != nil {
				return err
			}
			continue
		}
		ft := field.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		embedded := field.Anonymous && params.Tag == 0 && ft.Kind() == reflect.Struct && ft != ExtensibleType && ft != ChoiceType && ft != SetType
		if params.Ignore || !field.IsExported() && !embedded {
			continue
		}
		if err = b.validateField(field, ft, params, embedded); err != nil {
			return err
		}
		fi := append(slices.Clip(index), i)
		if !params.Group && !embedded && !params.Inline {
			b.layout.Fields = append(b.layout.Fields, Field[T]{
				Name:       field.Name,
				Index:      fi,
				Type:       field.Type,
				Tag:        params.Tag,
				Explicit:   params.Explicit,
				Implicit:   params.Implicit,
				Optional:   params.Optional,
				Value:      params.Value,
				Size:       params.Size,
				Extensible: params.Extensible,
				Group:      group,
				groupDepth: groupDepth,
			})
			continue
		}
		// Flatten fields of an embedded, inline, or group struct.
		if slices.Contains(b.outer, ft) {
			return fmt.Errorf("struct field %s makes a cycle", field.Name)
		}
		childGroup, childGroupDepth := group, groupDepth
		if params.Group {
			b.nextGroup++
			childGroup = b.nextGroup
			childGroupDepth = len(fi)
		}
		n := len(b.layout.Fields)
		if err = b.buildFields(ft, fi, childGroup, childGroupDepth); err != nil {
			return err
		}
		if params.Group && len(b.layout.Fields) == n {
			return fmt.Errorf("group struct field %s has no fields", field.Name)
		}
	}
	b.outer = b.outer[:len(b.outer)-1]
	return nil
}

// handleMarker validates and records an asn1.Choice, asn1.Set, or
// asn1.Extensible marker field.
func (b *layoutBuilder[T]) handleMarker(field reflect.StructField, params Parameters[T]) error {
	t := b.outer[len(b.outer)-1]
	switch field.Type {
	case ChoiceType:
		b.choiceMarkers++
		switch {
		case len(b.outer) > 1:
			return fmt.Errorf("embedded, inline, or group struct %s cannot be a CHOICE", t)
		case b.choiceMarkers > 1:
			return fmt.Errorf("struct field %s is a second asn1.Choice marker", field.Name)
		case params != (Parameters[T]{}):
			return fmt.Errorf("struct field %s of type asn1.Choice cannot have options", field.Name)
		}
		return nil
	case SetType:
		b.setMarkers++
		switch {
		case len(b.outer) > 1:
			return fmt.Errorf("embedded, inline, or group struct %s cannot be a SET", t)
		case b.layout.Choice:
			return fmt.Errorf("struct %s cannot have both asn1.Choice and asn1.Set", t)
		case b.setMarkers > 1:
			return fmt.Errorf("struct field %s is a second asn1.Set marker", field.Name)
		case params != (Parameters[T]{}):
			return fmt.Errorf("struct field %s of type asn1.Set cannot have options", field.Name)
		}
		b.layout.Set = true
		return nil
	}
	b.extMarkers++
	switch {
	case len(b.outer) > 1:
		// An embedded or inline struct is like COMPONENTS OF, which does
		// not include extension markers (Rec. ITU-T X.680, section 25.5).
		return fmt.Errorf("embedded or inline struct %s has an extension marker", t)
	case b.layout.Choice && b.extMarkers > 1:
		// Rec. ITU-T X.680, section 29.1 allows only one extension marker in CHOICE.
		return fmt.Errorf("CHOICE struct %s cannot have a second extension marker", t)
	case b.extMarkers > 2:
		// Rec. ITU-T X.680, section 25.1 allows one extension marker or a pair.
		return fmt.Errorf("struct field %s is a third extension marker", field.Name)
	case params != (Parameters[T]{}):
		return fmt.Errorf("struct field %s of type asn1.Extensible cannot have options", field.Name)
	}
	b.layout.Extensible = true
	if b.extMarkers == 1 {
		b.layout.ExtStart = len(b.layout.Fields)
	} else {
		b.layout.ExtEnd = len(b.layout.Fields)
	}
	return nil
}

// validateField checks that a non-marker struct field and its parsed tag
// parameters are valid.
func (b *layoutBuilder[T]) validateField(field reflect.StructField, ft reflect.Type, params Parameters[T], embedded bool) error {
	t := b.outer[len(b.outer)-1]
	switch {
	case ft == ExtensibleType:
		return fmt.Errorf("struct field %s has type %s, use asn1.Extensible", field.Name, field.Type)
	case ft == SetType:
		return fmt.Errorf("struct field %s has type %s, use asn1.Set", field.Name, field.Type)
	case ft == ChoiceType:
		return fmt.Errorf("struct field %s has type %s, use asn1.Choice", field.Name, field.Type)
	case b.layout.Choice && (embedded || params.Inline):
		return fmt.Errorf("CHOICE struct %s cannot have embedded or inline struct field %s", t, field.Name)
	case b.layout.Choice && params.Optional:
		return fmt.Errorf("CHOICE alternative %s cannot be optional", field.Name)
	case b.layout.Choice && params.Group:
		return fmt.Errorf("CHOICE alternative %s cannot be an extension addition group", field.Name)
	case b.layout.Choice && !isNilable(field.Type.Kind()):
		return fmt.Errorf("CHOICE alternative %s of type %s must be nilable", field.Name, field.Type)
	case params.Group && (field.Type.Kind() != reflect.Pointer || ft.Kind() != reflect.Struct):
		return fmt.Errorf("group struct field %s must be a pointer to a struct", field.Name)
	case params.Group && (len(b.outer) > 1 || b.extMarkers != 1):
		// Rec. ITU-T X.680, section 25.1 allows groups only as extension additions.
		return fmt.Errorf("group struct field %s is not an extension addition", field.Name)
	case params.Inline && ft.Kind() != reflect.Struct:
		return fmt.Errorf("inline struct field %s must be a struct or a pointer to a struct", field.Name)
	case embedded && params != (Parameters[T]{}) && !params.Group && !params.Inline:
		return fmt.Errorf("embedded struct field %s cannot have options without a tag number", field.Name)
	}
	return nil
}

// Lookup returns the field f of the struct v. f must be a [Field] returned by
// [Of] for v's type.
//
// If alloc is true, any nil embedded, inline, or group pointer along the path
// is allocated. If alloc is false a nil pointer is an error, unless it
// corresponds to an extension addition group. In that case Lookup returns the
// zero [reflect.Value] and a nil error to indicate the group is absent.
func Lookup[T ~uint16](v reflect.Value, f *Field[T], alloc bool) (reflect.Value, error) {
	if len(f.Index) == 1 {
		return v.Field(f.Index[0]), nil
	}
	return lookupSlow(v, f.Index, f.groupDepth, alloc)
}

// lookupSlow navigates a multi-step field index path inside v. It is split out
// from [Lookup] so the single-step fast path stays inlineable.
func lookupSlow(v reflect.Value, index []int, groupDepth int, alloc bool) (reflect.Value, error) {
	for i, x := range index {
		if i > 0 && v.Kind() == reflect.Pointer {
			if v.IsNil() {
				switch {
				case alloc:
					if !v.CanSet() {
						return reflect.Value{}, fmt.Errorf("cannot set embedded pointer to unexported struct type %s", v.Type().Elem())
					}
					v.Set(reflect.New(v.Type().Elem()))
				case groupDepth > 0 && i == groupDepth:
					return reflect.Value{}, nil
				default:
					return reflect.Value{}, errors.New("nil embedded or inline struct pointer")
				}
			}
			v = v.Elem()
		}
		v = v.Field(x)
	}
	return v, nil
}

// isNilable reports whether values of kind k can be nil.
func isNilable(k reflect.Kind) bool {
	return k == reflect.Pointer || k == reflect.Slice || k == reflect.Interface || k == reflect.Func || k == reflect.Map
}
