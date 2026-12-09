// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import (
	"encoding"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"codello.dev/asn1/internal/fields"
)

// SchemaDefiner is implemented by Go types that define their ASN.1 type.
//
// ASN1Schema is called on a zero value (or a pointer to a zero value for
// pointer receivers). The result must always be the same and must not be nil.
// It describes the type itself; use [ReflectSchema] to derive from the Go type
// and [ComponentSchema] to reference other Go types as components. ASN1Schema
// must not call [SchemaFor] or [SchemaForType].
type SchemaDefiner interface {
	ASN1Schema() *Schema
}

// Valuer is implemented by Go types that convert themselves to another Go value
// for ASN.1 encoding. The returned value must be directly supported by the
// type's [Schema] and must not itself implement Valuer.
//
// ASN1Value must not have side effects, because encoding rules may call it
// before writing the value (for example to compare against a DEFAULT value or
// to determine component presence).
type Valuer interface {
	ASN1Value() (any, error)
}

// ValueSetter is implemented by Go types that decode themselves from an ASN.1
// value by supplying a target Go value directly supported by the type's
// [Schema]. SetASN1Value creates the target and passes a pointer to it to
// decode. The target must not itself implement ValueSetter.
//
// If a component with a DEFAULT value is absent during decoding, decode
// populates the target from the default value instead of reading from the
// input.
type ValueSetter interface {
	SetASN1Value(decode func(v any) error) error
}

// SchemaFor returns the complete, cached [Schema] of the Go type T. It is a
// generic wrapper around [SchemaForType].
//
// The returned schema must not be modified.
func SchemaFor[T any]() (*Schema, error) {
	return SchemaForType(reflect.TypeFor[T]())
}

// SchemaForType returns the complete, cached [Schema] of the Go type t. If t or
// the type of a component has no ASN.1 type, SchemaForType returns an error.
//
// If t implements [SchemaDefiner], its ASN1Schema method defines the schema.
// Otherwise, [ReflectSchema] defines it.
//
// The returned schema must not be modified.
func SchemaForType(t reflect.Type) (*Schema, error) {
	if t == nil {
		return nil, errors.New("asn1: nil type")
	}
	n := schemas.nodeFor(t)
	if n.resolved.Load() {
		return &n.schema, nil
	}
	resolved := make(map[*schemaNode]bool)
	if err := n.resolve(resolved); err != nil {
		return nil, err
	}
	if err := n.schema.validate(nil); err != nil {
		return nil, fmt.Errorf("type %s: %w", n.typ, err)
	}
	for node := range resolved {
		node.resolved.Store(true)
	}
	return &n.schema, nil
}

// ReflectSchema returns the [Schema] derived from the Go type T, ignoring any
// [SchemaDefiner] implementation on T itself, with opts applied in order. The
// types of components still honor their [SchemaDefiner] methods once resolved
// by [SchemaFor] or [SchemaForType].
//
// A struct is a SEQUENCE, and its struct tags apply. A slice, an array, or an
// iter.Seq is a SEQUENCE OF (except byte slices and byte arrays, which are
// OCTET STRING). An interface is an open type. For other types see the package
// documentation.
//
// ReflectSchema panics if T has no ASN.1 type or an option does not apply. It
// is intended for ASN1Schema methods:
//
//	// BindRequest ::= [APPLICATION 0] IMPLICIT SEQUENCE { ... }
//	func (BindRequest) ASN1Schema() *asn1.Schema {
//		return asn1.ReflectSchema[BindRequest](asn1.Implicit(asn1.ClassApplication | 0))
//	}
func ReflectSchema[T any](opts ...TypeOption) *Schema {
	s, err := reflectSchema(reflect.TypeFor[T]())
	if err != nil {
		panic("asn1: ReflectSchema: " + err.Error())
	}
	if len(opts) > 0 {
		return s.With(opts...)
	}
	return s
}

// ComponentSchema returns an unresolved [*Schema] referencing the ASN.1 schema
// of the Go type T. T's [SchemaDefiner] method is honored once the containing
// schema is resolved by [SchemaFor] or [SchemaForType].
//
// ComponentSchema is intended for defining element and component schemas inside
// ASN1Schema methods, including recursive types. The returned schema must not
// be modified and must only be used in [Component.Schema]:
//
//	func (SetOf[T]) ASN1Schema() *asn1.Schema {
//		return &asn1.Schema{Builtin: asn1.BuiltinSetOf, Elem: &asn1.Component{Schema: asn1.ComponentSchema[T]()}}
//	}
func ComponentSchema[T any]() *Schema {
	return &Schema{ref: schemas.nodeFor(reflect.TypeFor[T]())}
}

var schemas schemaCache

func init() { fields.ExtensibleType = reflect.TypeFor[Extensible]() }

// reflectSchema returns the schema derived from the Go type t. It ignores any
// SchemaDefiner implementation on t and uses unresolved [ComponentSchema]
// references for components.
func reflectSchema(t reflect.Type) (*Schema, error) {
	t = derefType(t)
	if t.Kind() == reflect.Pointer {
		return nil, errors.New("the type points to itself")
	}
	switch t {
	case reflect.TypeFor[big.Int]():
		return &Schema{Builtin: BuiltinInteger}, nil
	case reflect.TypeFor[big.Float]():
		return &Schema{Builtin: BuiltinReal}, nil
	case reflect.TypeFor[time.Time]():
		return &Schema{Builtin: BuiltinTime}, nil
	case reflect.TypeFor[time.Duration]():
		return &Schema{Builtin: BuiltinDuration}, nil
	}
	if p := reflect.PointerTo(t); p.Implements(reflect.TypeFor[encoding.BinaryMarshaler]()) ||
		p.Implements(reflect.TypeFor[encoding.BinaryUnmarshaler]()) {
		return &Schema{Builtin: BuiltinOctetString}, nil
	}
	switch t.Kind() {
	case reflect.Bool:
		return &Schema{Builtin: BuiltinBoolean}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if t.PkgPath() != "" {
			return &Schema{Builtin: BuiltinEnumerated}, nil
		}
		return &Schema{Builtin: BuiltinInteger}, nil
	case reflect.Float32, reflect.Float64:
		return &Schema{Builtin: BuiltinReal}, nil
	case reflect.String:
		return &Schema{Builtin: BuiltinUTF8String}, nil
	case reflect.Interface:
		return &Schema{Builtin: BuiltinOpen}, nil
	case reflect.Slice, reflect.Array:
		if t.Elem() == reflect.TypeFor[byte]() {
			return &Schema{Builtin: BuiltinOctetString}, nil
		}
		return &Schema{Builtin: BuiltinSequenceOf, Elem: &Component{Schema: &Schema{ref: schemas.nodeFor(t.Elem())}}}, nil
	case reflect.Func:
		if t.CanSeq() && t.In(0).NumIn() == 1 {
			return &Schema{Builtin: BuiltinSequenceOf, Elem: &Component{Schema: &Schema{ref: schemas.nodeFor(t.In(0).In(0))}}}, nil
		}
	case reflect.Struct:
		return reflectStructSchema(t)
	}
	return nil, errors.New("has no ASN.1 type")
}

// reflectStructSchema returns the SEQUENCE schema of the struct type t.
func reflectStructSchema(t reflect.Type) (*Schema, error) {
	layout, err := fields.Struct[Tag](t)
	if err != nil {
		return nil, err
	}
	s := &Schema{Builtin: BuiltinSequence, Extensible: layout.Extensible}
	if len(layout.Fields) > 0 {
		s.Components = make([]Component, len(layout.Fields))
	}
	for i, f := range layout.Fields {
		c := Component{
			Name:      f.Name,
			Schema:    &Schema{ref: schemas.nodeFor(f.Type)},
			Optional:  f.Optional,
			Extension: Extension(f.Extension),
		}
		if f.Tag != 0 {
			c.Taggings = []Tagging{{Tag: f.Tag, Explicit: f.Explicit}}
		}
		s.Components[i] = c
	}
	return s, nil
}

// derefType returns the type that the pointer type t points to. A type that
// points to itself stays a pointer type.
func derefType(t reflect.Type) reflect.Type {
	var seen []reflect.Type
	for ; t.Kind() == reflect.Pointer && !slices.Contains(seen, t); t = t.Elem() {
		seen = append(seen, t)
	}
	return t
}

// A schemaCache maps dereferenced Go types to their [schemaNode].
type schemaCache struct {
	m sync.Map // reflect.Type -> *schemaNode
}

// A schemaNode holds the cached schema of one Go type. Each Go type has one
// node so recursive types refer to themselves.
//
// build writes schema once inside buildOnce.Do and resolves [ComponentSchema]
// references to &child.schema.
type schemaNode struct {
	typ reflect.Type

	resolved atomic.Bool   // all nodes reachable from schema are built and valid
	schema   Schema        // populated once by build
	deps     []*schemaNode // child nodes referenced via ComponentSchema

	buildOnce sync.Once // runs build once
	err       error
}

// nodeFor returns the node of t, creating it if necessary.
func (c *schemaCache) nodeFor(t reflect.Type) *schemaNode {
	t = derefType(t)
	if n, ok := c.m.Load(t); ok {
		return n.(*schemaNode)
	}
	v, _ := c.m.LoadOrStore(t, &schemaNode{typ: t})
	return v.(*schemaNode)
}

// resolve builds n and all reflected schemaNodes reachable from n.
func (n *schemaNode) resolve(resolved map[*schemaNode]bool) error {
	if n.resolved.Load() || resolved[n] {
		return nil
	}
	resolved[n] = true
	n.buildOnce.Do(n.build)
	if n.err != nil {
		return fmt.Errorf("type %s: %w", n.typ, n.err)
	}
	for _, dep := range n.deps {
		if err := dep.resolve(resolved); err != nil {
			return fmt.Errorf("type %s: %w", n.typ, err)
		}
	}
	return nil
}

// build computes, validates, and stores n.schema.
func (n *schemaNode) build() {
	var s *Schema
	if reflect.PointerTo(n.typ).Implements(reflect.TypeFor[SchemaDefiner]()) {
		// Record an error if ASN1Schema panics so subsequent SchemaFor calls
		// don't observe an empty schema.
		defer func() {
			if r := recover(); r != nil {
				n.err = fmt.Errorf("ASN1Schema panicked: %v", r)
				panic(r)
			}
		}()
		s = reflect.New(n.typ).Interface().(SchemaDefiner).ASN1Schema()
		if s == nil {
			n.err = errors.New("ASN1Schema returned nil")
			return
		}
	} else {
		s, n.err = reflectSchema(n.typ)
		if n.err != nil {
			return
		}
	}
	if s.ref != nil {
		n.err = errors.New("ASN1Schema cannot return ComponentSchema directly")
		return
	}
	if err := n.cloneInto(&n.schema, s, make(map[*Schema]*Schema)); err != nil {
		n.err = err
		return
	}
	if n.schema.Name == "" && n.typ.PkgPath() != "" {
		n.schema.Name = n.typ.Name()
	}
	n.err = n.schema.validateLevel()
}

// cloneInto copies src into dst, cloning slice/element fields so shared data
// from ASN1Schema is not mutated, and recursively resolves any nested
// [ComponentSchema] references into n.deps.
func (n *schemaNode) cloneInto(dst, src *Schema, seen map[*Schema]*Schema) error {
	*dst = *src
	seen[src] = dst
	if len(dst.Taggings) > 0 {
		dst.Taggings = slices.Clone(dst.Taggings)
	}
	if len(dst.NamedNumbers) > 0 {
		dst.NamedNumbers = slices.Clone(dst.NamedNumbers)
	}
	if dst.Elem != nil {
		elem := *dst.Elem
		if err := n.resolveComponent(&elem, seen); err != nil {
			return fmt.Errorf("element: %w", err)
		}
		dst.Elem = &elem
	}
	if len(dst.Components) > 0 {
		dst.Components = slices.Clone(dst.Components)
		for i := range dst.Components {
			c := &dst.Components[i]
			if err := n.resolveComponent(c, seen); err != nil {
				return fmt.Errorf("component %s: %w", c.Name, err)
			}
		}
	}
	return nil
}

// resolveComponent resolves c.Schema if it is or contains a [ComponentSchema]
// reference, cloning inline anonymous schemas so caller-owned schemas are not
// mutated. Foreign schemas without any [ComponentSchema] keep their pointer.
func (n *schemaNode) resolveComponent(c *Component, seen map[*Schema]*Schema) error {
	if c.Schema == nil {
		return nil
	}
	if c.Schema.ref != nil {
		if c.Schema.isModifiedRef() {
			return errors.New("ComponentSchema must not be modified")
		}
		n.deps = append(n.deps, c.Schema.ref)
		c.Schema = &c.Schema.ref.schema
		return nil
	}
	if cloned, ok := seen[c.Schema]; ok {
		c.Schema = cloned
		return nil
	}
	if !containsRef(c.Schema, nil) {
		return nil
	}
	cloned := new(Schema)
	if err := n.cloneInto(cloned, c.Schema, seen); err != nil {
		return err
	}
	c.Schema = cloned
	return nil
}

// containsRef reports whether s or any schema reachable from it contains an
// unresolved [ComponentSchema] reference.
func containsRef(s *Schema, seen map[*Schema]bool) bool {
	if s == nil || seen[s] {
		return false
	}
	if s.ref != nil {
		return true
	}
	if s.Elem == nil && len(s.Components) == 0 {
		return false
	}
	if seen == nil {
		seen = make(map[*Schema]bool)
	}
	seen[s] = true
	if s.Elem != nil && containsRef(s.Elem.Schema, seen) {
		return true
	}
	for i := range s.Components {
		if containsRef(s.Components[i].Schema, seen) {
			return true
		}
	}
	return false
}
