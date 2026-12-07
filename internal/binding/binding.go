// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package binding

import (
	"errors"
	"fmt"
	"iter"
	"reflect"
	"sync"
	"sync/atomic"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/fields"
)

// Binding describes how a Go type holds the values of an [*asn1.Schema]. C is
// the encoding-rule-specific codec type associated with the owning [Cache].
type Binding[C any] struct {
	cache *Cache[C] // owning cache for deferred / Valuer / ValueSetter lookups

	Type   reflect.Type // the dereferenced Go type
	Schema *asn1.Schema // the resolved ASN.1 schema

	// ValueKind is the canonical scalar Kind expected by Set and produced by
	// Get. It is KindNone for deferred, composite, and Valuer/ValueSetter-only
	// bindings.
	ValueKind Kind

	// Codec holds encoding-rule-specific codec data returned by [Cache.Codec]
	// for Type, or the zero value of C if no custom codec applies.
	Codec C

	// Valuer and ValueSetter wrap [asn1.Valuer] and [asn1.ValueSetter] when
	// implemented by Type or *Type. When non-nil, encoding calls Valuer and
	// binds the returned Go value against Schema; decoding calls ValueSetter
	// with a callback that binds the target Go value against Schema.
	Valuer      func(v reflect.Value) (any, error)
	ValueSetter func(v reflect.Value, decode func(target any) error) error

	// Scalar types. Either may be nil if only one direction is supported (for
	// example, encoding.BinaryMarshaler without encoding.BinaryUnmarshaler).
	//
	// Get may return a [Value] that aliases slice backing memory owned by v.
	// Set may retain slice backing memory referenced by x; callers that reuse
	// x's buffer must clone x first.
	Get func(v reflect.Value) (Value, error)
	Set func(v reflect.Value, x Value) error

	// SEQUENCE, SET, CHOICE; parallel to Schema.Components.
	Components []Component[C]
	Selected   func(v reflect.Value) (int, error) // CHOICE (reserved for future CHOICE support)

	// SEQUENCE OF, SET OF.
	Elem   *Binding[C]
	Len    func(v reflect.Value) int                               // -1 if not known (iter.Seq)
	Elems  func(v reflect.Value) iter.Seq[reflect.Value]           // encoding
	Reset  func(v reflect.Value)                                   // decoding: prepare slice before appending (nil for arrays and iter.Seq)
	Append func(v reflect.Value, index int) (reflect.Value, error) // decoding: return addressable element slot (nil if not decodable)
	Finish func(v reflect.Value, count int) error                  // decoding: verify final count (nil for slices)
}

// Component binds one component of a SEQUENCE, SET, or CHOICE schema to a Go
// struct field.
type Component[C any] struct {
	Binding *Binding[C]

	// Field returns the struct field of v. If alloc is true, nil embedded,
	// inline, and group pointers along the path are allocated; otherwise a nil
	// pointer returns an error.
	Field func(v reflect.Value, alloc bool) (reflect.Value, error)

	// Present reports whether the component should be encoded for v. It handles
	// extension addition group pointers, OPTIONAL fields, and DEFAULT values.
	Present func(v reflect.Value) (bool, error)

	// SetDefault assigns the component's DEFAULT value to v. It is non-nil only
	// when the schema component has a non-nil Default.
	SetDefault func(v reflect.Value) error
}

// IsDeferred reports whether b defers binding to runtime because Type is an
// interface. Encoding rules select the concrete binding from the dynamic
// interface value, or from Schema when decoding into a nil empty interface. A
// CHOICE is not a deferred binding.
func (b *Binding[C]) IsDeferred() bool {
	return b.Type.Kind() == reflect.Interface && b.Selected == nil
}

//region binding cache

// Cache caches resolved [Binding] graphs per (dereferenced Go type, schema)
// pair. Each encoding-rule package maintains its own Cache parameterized by its
// rule-specific codec type C (or struct{} if none is needed), with an optional
// [Codec] hook for rule-specific escape hatches (such as ber.Marshaler,
// ber.Unmarshaler, ber.RawValue, or ber.Flag).
//
// The zero Cache is ready to use with no custom codecs. A Cache must not be
// copied after first use, and Codec must not be modified after first use.
type Cache[C any] struct {
	// Codec reports encoding-rule-specific codec data for the dereferenced Go
	// type t. The returned codec value is stored on [Binding.Codec]. When
	// encode and/or decode are true, the encoding rule handles that direction
	// directly instead of using Binding's standard hooks; when both are true, t
	// does not need to match the shape of its schema.
	Codec func(t reflect.Type) (codec C, encode, decode bool)

	m sync.Map // cacheKey -> *bindingNode[C]
}

// Bind returns the cached [Binding] pairing the Go type T with s. If s is nil,
// the schema is derived with [asn1.SchemaForType].
func (c *Cache[C]) Bind[T any](s *asn1.Schema) (*Binding[C], error) {
	return c.BindType(reflect.TypeFor[T](), s)
}

// BindType returns the cached [Binding] pairing the Go type t with s. If s is
// nil, the schema is derived with [asn1.SchemaForType].
func (c *Cache[C]) BindType(t reflect.Type, s *asn1.Schema) (*Binding[C], error) {
	if t == nil {
		return nil, errors.New("binding: nil type")
	}
	derived := false
	if s == nil {
		var err error
		if s, err = asn1.SchemaForType(t); err != nil {
			return nil, err
		}
		derived = true
	}
	s = canonicalSchema(s)
	n := c.nodeFor(t, s)
	if n.resolved.Load() {
		return &n.binding, nil
	}
	if !derived {
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("binding: invalid schema: %w", err)
		}
	}
	resolved := make(map[*bindingNode[C]]bool)
	if err := n.resolve(resolved); err != nil {
		return nil, err
	}
	for node := range resolved {
		node.resolved.Store(true)
	}
	return &n.binding, nil
}

// builtinSchemas holds canonical schemas for bare built-in scalar and open
// types so callers passing &asn1.Schema{Builtin: b} share one cache entry.
var builtinSchemas = [...]asn1.Schema{
	asn1.BuiltinBoolean:         {Builtin: asn1.BuiltinBoolean},
	asn1.BuiltinInteger:         {Builtin: asn1.BuiltinInteger},
	asn1.BuiltinBitString:       {Builtin: asn1.BuiltinBitString},
	asn1.BuiltinOctetString:     {Builtin: asn1.BuiltinOctetString},
	asn1.BuiltinNull:            {Builtin: asn1.BuiltinNull},
	asn1.BuiltinOID:             {Builtin: asn1.BuiltinOID},
	asn1.BuiltinReal:            {Builtin: asn1.BuiltinReal},
	asn1.BuiltinEnumerated:      {Builtin: asn1.BuiltinEnumerated},
	asn1.BuiltinUTF8String:      {Builtin: asn1.BuiltinUTF8String},
	asn1.BuiltinRelativeOID:     {Builtin: asn1.BuiltinRelativeOID},
	asn1.BuiltinTime:            {Builtin: asn1.BuiltinTime},
	asn1.BuiltinNumericString:   {Builtin: asn1.BuiltinNumericString},
	asn1.BuiltinPrintableString: {Builtin: asn1.BuiltinPrintableString},
	asn1.BuiltinTeletexString:   {Builtin: asn1.BuiltinTeletexString},
	asn1.BuiltinVideotexString:  {Builtin: asn1.BuiltinVideotexString},
	asn1.BuiltinIA5String:       {Builtin: asn1.BuiltinIA5String},
	asn1.BuiltinUTCTime:         {Builtin: asn1.BuiltinUTCTime},
	asn1.BuiltinGeneralizedTime: {Builtin: asn1.BuiltinGeneralizedTime},
	asn1.BuiltinGraphicString:   {Builtin: asn1.BuiltinGraphicString},
	asn1.BuiltinVisibleString:   {Builtin: asn1.BuiltinVisibleString},
	asn1.BuiltinGeneralString:   {Builtin: asn1.BuiltinGeneralString},
	asn1.BuiltinUniversalString: {Builtin: asn1.BuiltinUniversalString},
	asn1.BuiltinBMPString:       {Builtin: asn1.BuiltinBMPString},
	asn1.BuiltinDate:            {Builtin: asn1.BuiltinDate},
	asn1.BuiltinTimeOfDay:       {Builtin: asn1.BuiltinTimeOfDay},
	asn1.BuiltinDateTime:        {Builtin: asn1.BuiltinDateTime},
	asn1.BuiltinDuration:        {Builtin: asn1.BuiltinDuration},
	asn1.BuiltinOpen:            {Builtin: asn1.BuiltinOpen},
}

// canonicalSchema returns a stable shared schema pointer if s is a bare
// built-in schema with no other fields set. Otherwise it returns s unchanged.
func canonicalSchema(s *asn1.Schema) *asn1.Schema {
	if s.Name == "" && len(s.Taggings) == 0 && s.Elem == nil && len(s.Components) == 0 &&
		!s.Extensible && len(s.NamedNumbers) == 0 && int(s.Builtin) < len(builtinSchemas) &&
		builtinSchemas[s.Builtin].Builtin != 0 {
		return &builtinSchemas[s.Builtin]
	}
	return s
}

// cacheKey identifies a cached [Binding] by Go type and schema pointer.
type cacheKey struct {
	typ    reflect.Type
	schema *asn1.Schema
}

// bindingNode holds the cached [Binding] for one (Go type, schema) pair. Each
// pair has one node so recursive bindings can point to each other without
// deadlocking.
type bindingNode[C any] struct {
	key cacheKey

	resolved atomic.Bool // all nodes reachable from binding are bound and valid
	binding  Binding[C]  // populated once by bind
	deps     []*bindingNode[C]

	bindOnce sync.Once
	err      error
}

// nodeFor returns the cached [bindingNode] for (derefType(t), s), creating it
// if needed.
func (c *Cache[C]) nodeFor(t reflect.Type, s *asn1.Schema) *bindingNode[C] {
	k := cacheKey{typ: derefType(t), schema: canonicalSchema(s)}
	if n, ok := c.m.Load(k); ok {
		return n.(*bindingNode[C])
	}
	v, _ := c.m.LoadOrStore(k, &bindingNode[C]{key: k, binding: Binding[C]{cache: c}})
	return v.(*bindingNode[C])
}

// resolve binds n and all nodes reachable from it.
func (n *bindingNode[C]) resolve(resolved map[*bindingNode[C]]bool) error {
	if n.resolved.Load() || resolved[n] {
		return nil
	}
	resolved[n] = true
	n.bindOnce.Do(n.bind)
	if n.err != nil {
		return fmt.Errorf("type %s: %w", n.key.typ, n.err)
	}
	for _, dep := range n.deps {
		if err := dep.resolve(resolved); err != nil {
			return fmt.Errorf("type %s: %w", n.key.typ, err)
		}
	}
	return nil
}

// bind populates n.binding and n.deps for n's own level without inspecting
// child bindings.
func (n *bindingNode[C]) bind() {
	c := n.binding.cache
	n.binding, n.deps, n.err = c.newBinding(n.key.schema, n.key.typ)
	n.binding.cache = c
}

//endregion

//region binding construction

// newBinding returns the Binding for the dereferenced Go type t and ASN.1
// schema s. For composite types, it also returns the dependencies of the
// binding.
func (c *Cache[C]) newBinding(s *asn1.Schema, t reflect.Type) (b Binding[C], deps []*bindingNode[C], err error) {
	switch t.Kind() {
	case reflect.Pointer:
		return Binding[C]{}, nil, errors.New("the type points to itself")
	case reflect.Interface:
		return Binding[C]{Type: t, Schema: s}, nil, nil
	}

	var codec C
	var customEncode, customDecode bool
	if c.Codec != nil {
		codec, customEncode, customDecode = c.Codec(t)
	}

	var valuer func(reflect.Value) (any, error)
	if needAddr, ok := implements[asn1.Valuer](t); ok {
		valuer = func(v reflect.Value) (any, error) {
			return receiver(v, needAddr).(asn1.Valuer).ASN1Value()
		}
	}
	var valueSetter func(reflect.Value, func(any) error) error
	if needAddr, ok := implements[asn1.ValueSetter](t); ok {
		valueSetter = func(v reflect.Value, decode func(target any) error) error {
			return settableReceiver(v, needAddr).(asn1.ValueSetter).SetASN1Value(decode)
		}
	}
	hasEncode := valuer != nil || customEncode
	hasDecode := valueSetter != nil || customDecode
	if hasEncode && hasDecode {
		// Both directions are handled by Valuer/ValueSetter or an encoding-rule
		// codec; the Go type does not need to match the schema shape.
		return Binding[C]{Type: t, Schema: s, Codec: codec, Valuer: valuer, ValueSetter: valueSetter}, nil, nil
	}

	switch s.Builtin {
	case asn1.BuiltinSequence, asn1.BuiltinSet:
		b, deps, err = c.newStructBinding(s, t)
	case asn1.BuiltinSequenceOf, asn1.BuiltinSetOf:
		b, deps, err = c.newListBinding(s, t)
	case asn1.BuiltinChoice:
		err = errors.New("CHOICE is not supported yet")
	case asn1.BuiltinOpen:
		err = fmt.Errorf("cannot bind non-interface type %s to open type", t)
	case asn1.BuiltinBoolean:
		b, err = c.newBoolBinding(t)
	case asn1.BuiltinInteger, asn1.BuiltinEnumerated:
		b, err = c.newIntBinding(s.Builtin, t)
	case asn1.BuiltinReal:
		b, err = c.newRealBinding(t)
	case asn1.BuiltinOctetString:
		b, err = c.newOctetStringBinding(t)
	case asn1.BuiltinNull:
		b, err = c.newNullBinding(t)
	case asn1.BuiltinBitString:
		b, err = c.newBitStringBinding(t)
	case asn1.BuiltinOID, asn1.BuiltinRelativeOID:
		b, err = c.newOIDBinding(s.Builtin, t)
	case asn1.BuiltinUTF8String,
		asn1.BuiltinNumericString,
		asn1.BuiltinPrintableString,
		asn1.BuiltinTeletexString,
		asn1.BuiltinVideotexString,
		asn1.BuiltinIA5String,
		asn1.BuiltinGraphicString,
		asn1.BuiltinVisibleString,
		asn1.BuiltinGeneralString,
		asn1.BuiltinUniversalString,
		asn1.BuiltinBMPString:
		b, err = c.newStringBinding(s.Builtin, t)
	case asn1.BuiltinTime,
		asn1.BuiltinUTCTime,
		asn1.BuiltinGeneralizedTime,
		asn1.BuiltinDate,
		asn1.BuiltinTimeOfDay,
		asn1.BuiltinDateTime:
		b, err = c.newTimeBinding(s.Builtin, t)
	case asn1.BuiltinDuration:
		b, err = c.newDurationBinding(t)
	default:
		err = fmt.Errorf("unsupported ASN.1 type %s", s.Builtin)
	}
	if err != nil {
		b, deps = Binding[C]{}, nil
		if !hasEncode && !hasDecode {
			return b, deps, err
		}
	}
	b.Type = t
	b.Schema = s
	b.Codec = codec
	b.Valuer = valuer
	b.ValueSetter = valueSetter
	return b, deps, nil
}

// newStructBinding creates a [Binding] for the Go struct type t and ASN.1
// SEQUENCE or SET schema s, matching struct fields to s.Components by order.
func (c *Cache[C]) newStructBinding(s *asn1.Schema, t reflect.Type) (Binding[C], []*bindingNode[C], error) {
	if t.Kind() != reflect.Struct {
		return Binding[C]{}, nil, fmt.Errorf("cannot bind %s to %s", t, s.Builtin)
	}
	fs, err := fields.Struct[asn1.Tag](t)
	if err != nil {
		return Binding[C]{}, nil, err
	}

	type valueField struct {
		index      []int
		typ        reflect.Type
		groupDepth int // >0 when inside an asn1:"group" pointer; len of index to group pointer
	}

	var vfs []valueField
	groupDepth := 0
	groupEnd := 0
	for i, f := range fs {
		switch {
		case f.Type == reflect.TypeFor[asn1.Extensible]():
			continue
		case f.Params.Group:
			groupDepth = len(f.Index)
			groupEnd = i + 1 + f.GroupLen
			continue
		}
		gd := 0
		if i < groupEnd {
			gd = groupDepth
		}
		vfs = append(vfs, valueField{index: f.Index, typ: f.Type, groupDepth: gd})
	}

	if len(vfs) != len(s.Components) {
		return Binding[C]{}, nil, fmt.Errorf("struct %s has %d fields, schema %s has %d components", t, len(vfs), s.Builtin, len(s.Components))
	}
	if len(vfs) == 0 {
		return Binding[C]{}, nil, nil
	}

	components := make([]Component[C], len(vfs))
	deps := make([]*bindingNode[C], len(vfs))

	for i, vf := range vfs {
		sc := s.Components[i]
		childNode := c.nodeFor(vf.typ, sc.Schema)
		deps[i] = childNode

		var defaultVal Value
		hasDefault := sc.Default != nil
		if hasDefault {
			if !isScalarBuiltin(sc.Schema.Builtin) {
				return Binding[C]{}, nil, fmt.Errorf("component %s: default values are not supported for %s", sc.Name, sc.Schema.Builtin)
			}
			rv := reflect.ValueOf(sc.Default)
			db, err := c.BindType(rv.Type(), sc.Schema)
			if err != nil {
				return Binding[C]{}, nil, fmt.Errorf("component %s: invalid default: %w", sc.Name, err)
			}
			if defaultVal, err = db.readScalar(rv); err != nil {
				return Binding[C]{}, nil, fmt.Errorf("component %s: invalid default: %w", sc.Name, err)
			}
			defaultVal = defaultVal.Clone()
		}

		idx := vf.index
		gd := vf.groupDepth
		childBinding := &childNode.binding

		fieldFn := func(v reflect.Value, alloc bool) (reflect.Value, error) {
			return fields.ByIndex(v, idx, alloc)
		}

		var presentFn func(reflect.Value) (bool, error)
		switch {
		case hasDefault:
			schema := sc.Schema
			presentFn = func(v reflect.Value) (bool, error) {
				fv, err := fields.Lookup(v, idx, gd)
				if err != nil || !fv.IsValid() {
					return false, err
				}
				if (fv.Kind() == reflect.Pointer || fv.Kind() == reflect.Interface) && fv.IsNil() {
					return false, nil
				}
				val, err := childBinding.readScalar(fv)
				if err != nil {
					return false, err
				}
				return !val.EqualFor(defaultVal, schema), nil
			}
		case sc.Optional && isNilable(vf.typ.Kind()):
			presentFn = func(v reflect.Value) (bool, error) {
				fv, err := fields.Lookup(v, idx, gd)
				if err != nil || !fv.IsValid() {
					return false, err
				}
				return !fv.IsNil(), nil
			}
		case len(idx) == 1:
			presentFn = alwaysPresent
		default:
			presentFn = func(v reflect.Value) (bool, error) {
				fv, err := fields.Lookup(v, idx, gd)
				return fv.IsValid(), err
			}
		}

		var setDefaultFn func(reflect.Value) error
		if hasDefault {
			setDefaultFn = func(v reflect.Value) error {
				fv, err := fieldFn(v, true)
				if err != nil {
					return err
				}
				return childBinding.writeScalar(fv, defaultVal.Clone())
			}
		}

		components[i] = Component[C]{
			Binding:    childBinding,
			Field:      fieldFn,
			Present:    presentFn,
			SetDefault: setDefaultFn,
		}
	}
	return Binding[C]{Components: components}, deps, nil
}

// alwaysPresent is the Present function for mandatory direct struct fields.
func alwaysPresent(reflect.Value) (bool, error) { return true, nil }

// newListBinding creates a [Binding] for a slice, array, or iter.Seq type t and
// ASN.1 SEQUENCE OF or SET OF schema s.
func (c *Cache[C]) newListBinding(s *asn1.Schema, t reflect.Type) (Binding[C], []*bindingNode[C], error) {
	switch t.Kind() {
	case reflect.Slice:
		elemNode := c.nodeFor(t.Elem(), s.Elem.Schema)
		b := Binding[C]{
			Elem:  &elemNode.binding,
			Len:   reflect.Value.Len,
			Elems: sliceElems,
			Reset: func(v reflect.Value) {
				if v.IsNil() {
					v.Set(reflect.MakeSlice(t, 0, 0))
				} else {
					v.SetLen(0)
				}
			},
			Append: func(v reflect.Value, index int) (reflect.Value, error) {
				if index >= v.Cap() {
					v.Grow(index - v.Len() + 1)
				}
				v.SetLen(index + 1)
				elem := v.Index(index)
				elem.SetZero()
				return elem, nil
			},
		}
		return b, []*bindingNode[C]{elemNode}, nil

	case reflect.Array:
		elemNode := c.nodeFor(t.Elem(), s.Elem.Schema)
		arrLen := t.Len()
		b := Binding[C]{
			Elem:  &elemNode.binding,
			Len:   reflect.Value.Len,
			Elems: sliceElems,
			Append: func(v reflect.Value, index int) (reflect.Value, error) {
				if index >= arrLen {
					return reflect.Value{}, fmt.Errorf("too many elements for %s", t)
				}
				elem := v.Index(index)
				elem.SetZero()
				return elem, nil
			},
			Finish: func(_ reflect.Value, count int) error {
				if count < arrLen {
					return fmt.Errorf("not enough elements for %s: got %d, want %d", t, count, arrLen)
				}
				return nil
			},
		}
		return b, []*bindingNode[C]{elemNode}, nil

	case reflect.Func:
		if t.CanSeq() && t.In(0).NumIn() == 1 {
			elemNode := c.nodeFor(t.In(0).In(0), s.Elem.Schema)
			b := Binding[C]{
				Elem: &elemNode.binding,
				Len:  func(reflect.Value) int { return -1 },
				Elems: func(v reflect.Value) iter.Seq[reflect.Value] {
					if v.IsNil() {
						return func(func(reflect.Value) bool) {}
					}
					return v.Seq()
				},
			}
			return b, []*bindingNode[C]{elemNode}, nil
		}
	}
	return Binding[C]{}, nil, fmt.Errorf("cannot bind %s to %s", t, s.Builtin)
}

// sliceElems returns an iterator over the elements of the slice or array v.
func sliceElems(v reflect.Value) iter.Seq[reflect.Value] {
	return func(yield func(reflect.Value) bool) {
		for i := range v.Len() {
			if !yield(v.Index(i)) {
				return
			}
		}
	}
}

//endregion
