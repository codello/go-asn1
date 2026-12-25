// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import (
	"encoding"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"codello.dev/asn1/internal/fields"
)

// Extensible corresponds to the ASN.1 extension marker. A struct field of type
// Extensible is an extension marker at the position of the field. The field can
// be embedded or have the name "_". For details see Rec. ITU-T X.680, sections
// 25, 29, and 52.
//
// During decoding, an extension addition can be absent, also if it is not
// marked as optional. An embedded or inlined struct must not have an extension
// marker.
type Extensible struct{}

// Set marks a Go struct as an ASN.1 SET for [ReflectSchema]. For details see
// Rec. ITU-T X.680, section 27.
//
//	// Person ::= SET {
//	//     name UTF8String,
//	//     age  INTEGER OPTIONAL
//	// }
//	type Person struct {
//		asn1.Set
//		Name string
//		Age  *int `asn1:"optional"`
//	}
//
// A struct with a Set field follows the same rules as a SEQUENCE, except that
// every component must have a distinct tag. An embedded, inline, or group
// struct must not have a Set field. Set is mutually exclusive with [Choice].
type Set struct{}

// Choice marks a Go struct as an ASN.1 CHOICE for [ReflectSchema] (and as the
// alternatives type for [ChoiceOf]). For details see Rec. ITU-T X.680, section
// 29.
//
//	// GeneralName ::= CHOICE {
//	//     dNSName   [2] IMPLICIT IA5String,
//	//     iPAddress [7] IMPLICIT OCTET STRING
//	// }
//	type GeneralName struct {
//		asn1.Choice
//		DNSName   *asn1.IA5String `asn1:"tag:2"`
//		IPAddress []byte          `asn1:"tag:7"`
//	}
//
// Each exported field must have a nilable type (pointer, slice, interface, or
// [iter.Seq]). iter.Seq is supported only for encoding. Embedded and inline
// structs, optional fields, extension groups, and a second [Extensible] marker
// are not permitted. Choice is mutually exclusive with [Set].
type Choice struct{}

// ChoiceOf marks a Go interface as a choice interface whose alternatives are
// defined by the struct T. ChoiceOf is never instantiated at runtime.
//
// A choice interface must declare a marker method on the interface taking
// ChoiceOf[T] as its single parameter. Each alternative type of the choice
// implements that method:
//
//	type protocolOpAlts struct {
//		asn1.Choice
//		BindRequest   *BindRequest   `asn1:"application,tag:0"`
//		SearchRequest *SearchRequest `asn1:"application,tag:3"`
//	}
//
//	type ProtocolOp interface {
//		isProtocolOp(asn1.ChoiceOf[protocolOpAlts])
//	}
//
//	func (*BindRequest) isProtocolOp(asn1.ChoiceOf[protocolOpAlts])   {}
//	func (*SearchRequest) isProtocolOp(asn1.ChoiceOf[protocolOpAlts]) {}
//
// T must follow the contract of [Choice] for [ReflectSchema], with these
// additional restrictions:
//
//   - Each exported field of T must have a unique concrete type (after
//     dereferencing pointers).
//   - Each alternative type must implement the choice interface (with a value
//     or pointer receiver).
//
// The receiver of the marker method determines the concrete Go type produced
// during decoding. In most cases pointer receivers are recommended for all
// alternatives, including slice and primitive types. With a value receiver, a
// type switch case for *Alt compiles, but never matches the decoded value of
// type Alt. If T implements [SchemaDefiner], it must return a [BuiltinChoice]
// schema that matches the fields of T.
//
// When passing a choice interface value to a function that accepts any (such as
// an encoding function or [Valuer.ASN1Value]), pass a pointer to the interface
// variable (for example, &op). Passing the interface value directly drops the
// interface type and uses the dynamic value's type instead, which is usually
// not what you want.
type ChoiceOf[T any] struct {
	_ func(T)
}

// choiceSpec is implemented by [ChoiceOf] so reflection can recognize CHOICE
// interface marker methods without matching unrelated types.
type choiceSpec interface {
	isChoiceSpec()
}

func (ChoiceOf[T]) isChoiceSpec() {}

// SchemaDefiner is implemented by types that define their own ASN.1 [Schema].
// The ASN1Schema method is called on a zero value (or a pointer to a zero value
// for pointer receivers). The result must always be the same and must not be
// nil.
//
// ASN1Schema must not call [SchemaFor] or [SchemaForType]. Use [ReflectSchema]
// to start from the schema derived by reflection and [ComponentSchema] to
// reference other Go types as components.
type SchemaDefiner interface {
	ASN1Schema() *Schema
}

// Valuer is implemented by Go types that convert themselves to another Go value
// for ASN.1 encoding. The type of the value returned from ASN1Value must be a
// native type for the [Builtin] of the receiver's [Schema]. See [Builtin] for
// an exhaustive list of native types. To return a choice interface value,
// return a pointer to the interface variable (see [ChoiceOf]).
//
// ASN1Value must not have side effects.
type Valuer interface {
	ASN1Value() (any, error)
}

// ValueSetter is implemented by Go types that decode themselves from an ASN.1
// value. Implementations must call the decode function exactly once with a
// non-nil pointer to a target Go value to decode into. The target value must be
// a native type for the [Builtin] of the receiver's [Schema]. See [Builtin] for
// an exhaustive list of native types.
//
// If a component with a DEFAULT value is absent during decoding, decode
// populates the target from the default value instead of reading from the
// input.
type ValueSetter interface {
	SetASN1Value(decode func(v any) error) error
}

// Validator is implemented by Go types that validate their own values against
// ASN.1 constraints that cannot be expressed in [Constraints]. ASN1Validate is
// called during encoding and decoding unless disabled with [SkipValidation].
type Validator interface {
	ASN1Validate() error
}

// SchemaFor returns the resolved [Schema] of the Go type T. If T implements
// [SchemaDefiner], its ASN1Schema method defines the schema. Otherwise, the
// schema is derived by reflection as documented on [ReflectSchema].
//
// Calling SchemaFor multiple times on the same type returns the same pointer.
// The returned schema must not be modified.
func SchemaFor[T any]() (*Schema, error) {
	return SchemaForType(reflect.TypeFor[T]())
}

// SchemaForType returns the resolved [Schema] of the Go type t. See [SchemaFor]
// for details.
//
// Calling SchemaForType multiple times on the same type returns the same
// pointer. The returned schema must not be modified.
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

// ReflectSchema derives an unresolved [Schema] from the Go type T via
// reflection, using the rules below. Use this function in the ASN1Schema method
// of a [SchemaDefiner] implementation to conveniently define a schema using Go
// types:
//
//	// BindRequest ::= [APPLICATION 0] IMPLICIT SEQUENCE { ... }
//	func (BindRequest) ASN1Schema() *asn1.Schema {
//		return asn1.ReflectSchema[BindRequest](asn1.Implicit(asn1.ClassApplication | 0))
//	}
//
// The Schema returned by this function may be unresolved. Use [SchemaFor] or
// [SchemaForType] outside a [SchemaDefiner] implementation to get a fully
// resolved Schema. ReflectSchema panics if T has no ASN.1 type or an option
// does not apply.
//
// ReflectSchema uses the following type mappings to determine the [Builtin] for
// a Go type. The mapping is applied recursively to struct fields and elements
// of slices, arrays and iter.Seq. Pointer types are dereferenced before mapping:
//
//   - bool maps to [BuiltinBoolean] (BOOLEAN).
//   - Predeclared integer types (except uintptr) and [math/big.Int] map to
//     [BuiltinInteger] (INTEGER).
//   - Defined types with an underlying integer type map to [BuiltinEnumerated]
//     (ENUMERATED).
//   - float32, float64, and [math/big.Float] map to [BuiltinReal] (REAL).
//   - string maps to [BuiltinUTF8String] (UTF8String).
//   - [time.Time] maps to [BuiltinTime] (TIME).
//   - [time.Duration] maps to [BuiltinDuration] (DURATION).
//   - Byte slices, byte arrays, and types implementing
//     [encoding.BinaryAppender], [encoding.BinaryMarshaler], or
//     [encoding.BinaryUnmarshaler] map to [BuiltinOctetString] (OCTET STRING).
//     Byte arrays of length N also get a SIZE (N) constraint.
//   - Other slices, arrays, and [iter.Seq] functions map to [BuiltinSequenceOf]
//     (SEQUENCE OF). Arrays of length N also get a SIZE (N) constraint.
//   - Choice structs (see [Choice]) map to [BuiltinChoice] (CHOICE).
//   - Choice interfaces (see [ChoiceOf]) map to [BuiltinChoice] (CHOICE).
//   - Structs with a [Set] field map to [BuiltinSet] (SET).
//   - Other struct types map to [BuiltinSequence] (SEQUENCE).
//   - Other interface types map to [BuiltinOpen] (open type).
//
// Exported struct fields define the components of a SEQUENCE or SET, or the
// alternatives of a CHOICE, in order of definition, following the struct layout
// rules described in the package documentation. Fields of type [Extensible]
// place an ASN.1 extension marker at that position.
//
// Struct fields may carry an `asn1` struct tag with comma-separated options:
//
//	tag:x       tag number x; defaults to CONTEXT SPECIFIC class and IMPLICIT TAGS behavior
//	application use APPLICATION tag class (requires tag:x)
//	private     use PRIVATE tag class (requires tag:x)
//	universal   use UNIVERSAL tag class (requires tag:x)
//	explicit    use EXPLICIT tagging (requires tag:x)
//	implicit    use IMPLICIT tagging (requires tag:x)
//	optional    mark the component as ASN.1 OPTIONAL
//	value:b     INTEGER value constraint: n or lo..hi (int64, MIN, or MAX)
//	size:b      SIZE constraint: n or lo..hi (non-negative int, MIN, or MAX)
//	...         mark the value or size constraint as extensible (requires value:b or size:b)
//	group       mark a pointer-to-struct field as an extension addition group
//	inline      flatten a struct field's components into the surrounding SEQUENCE
//	-           ignore the field
//
// A generic Go type can model a parameterized ASN.1 type (Rec. ITU-T X.683).
// Each instantiation is a separate ASN.1 type. When using generics as
// parameterized types, use the "explicit" option on fields with a generic type
// to get the correct tagging (as mandated by Rec. ITU-T X.680, section 31.2.7):
//
//	// Envelope { Content } ::= SEQUENCE {
//	//     id      INTEGER,
//	//     content [0] Content
//	// }
//	type Envelope[T any] struct {
//		ID      int
//		Content T `asn1:"tag:0,explicit"`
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
// of the Go type T. The returned schema must not be modified and must only be
// used in [Component.Schema] inside a [SchemaDefiner] implementation, for
// example to reference element, component, or recursive types:
//
//	func (SetOf[T]) ASN1Schema() *asn1.Schema {
//		return &asn1.Schema{Builtin: asn1.BuiltinSetOf, Elem: &asn1.Component{Schema: asn1.ComponentSchema[T]()}}
//	}
func ComponentSchema[T any]() *Schema {
	return &Schema{ref: schemas.nodeFor(reflect.TypeFor[T]())}
}

// NamedNumbers returns the named numbers of an INTEGER type, the enumeration
// items of an ENUMERATED type, or the named bit indices of a BIT STRING type
// for Go constants, in the order of the arguments. For BIT STRING flag
// constants (1 << i), use [NamedBits].
//
//	// Color ::= ENUMERATED { red(0), green(1), ..., blue(2) }
//	func (Color) ASN1Schema() *asn1.Schema {
//		return &asn1.Schema{
//			Builtin:      asn1.BuiltinEnumerated,
//			Extensible:   true,
//			NamedNumbers: asn1.NamedNumbers(Red, Green, asn1.Extensible{}, Blue),
//		}
//	}
//
// Each argument must be an integer or [Extensible]. As in ASN.1 notation the
// integers after the Extensible value are the extension additions. Extensible
// must be followed by at least one integer. If an integer implements
// [fmt.Stringer], its String method determines the identifier.
//
// NamedNumbers panics if an argument has an unsupported type, if an integer
// does not fit in an int64, if there is more than one Extensible value, or if
// Extensible is not followed by any integers.
func NamedNumbers(numbers ...any) []NamedNumber {
	out := make([]NamedNumber, 0, len(numbers))
	extension := false
	for i, n := range numbers {
		if _, ok := n.(Extensible); ok {
			if extension {
				panic("asn1: NamedNumbers with a second extension marker")
			}
			if i == len(numbers)-1 {
				panic("asn1: NamedNumbers with trailing extension marker; set Schema.Extensible instead")
			}
			extension = true
			continue
		}
		nn := NamedNumber{Extension: extension}
		switch v := reflect.ValueOf(n); {
		case v.CanInt():
			nn.Value = v.Int()
		case v.CanUint() && v.Kind() != reflect.Uintptr && v.Uint() <= math.MaxInt64:
			nn.Value = int64(v.Uint())
		default:
			panic(fmt.Sprintf("asn1: NamedNumbers with invalid %T value %v", n, n))
		}
		if s, ok := n.(fmt.Stringer); ok {
			nn.Name = s.String()
		}
		out = append(out, nn)
	}
	return out
}

// NamedBits returns the named bits of a BIT STRING type for Go flag constants,
// in the order of the arguments:
//
//	// KeyUsage ::= BIT STRING { digitalSignature(0), nonRepudiation(1) }
//	func (KeyUsage) ASN1Schema() *asn1.Schema {
//		return &asn1.Schema{
//			Builtin:      asn1.BuiltinBitString,
//			NamedNumbers: asn1.NamedBits(DigitalSignature, NonRepudiation),
//		}
//	}
//
// The flag 1 << i names bit i. If a flag implements [fmt.Stringer], its String
// method determines the identifier.
//
// NamedBits panics if a flag does not have exactly one bit set.
func NamedBits[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](flags ...T) []NamedNumber {
	out := make([]NamedNumber, len(flags))
	for i, f := range flags {
		u := uint64(f)
		if bits.OnesCount64(u) != 1 {
			panic(fmt.Sprintf("asn1: NamedBits with flag %#x that does not have exactly one bit set", u))
		}
		out[i].Value = int64(bits.TrailingZeros64(u))
		if s, ok := any(f).(fmt.Stringer); ok {
			out[i].Name = s.String()
		}
	}
	return out
}

func init() {
	fields.ExtensibleType = reflect.TypeFor[Extensible]()
	fields.SetType = reflect.TypeFor[Set]()
	fields.ChoiceType = reflect.TypeFor[Choice]()
	fields.ChoiceSpecType = reflect.TypeFor[choiceSpec]()
}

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
	if p := reflect.PointerTo(t); p.Implements(reflect.TypeFor[encoding.BinaryAppender]()) ||
		p.Implements(reflect.TypeFor[encoding.BinaryMarshaler]()) ||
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
		alts, err := fields.FindChoiceStruct(t)
		if err != nil {
			return nil, err
		}
		if alts == nil {
			return &Schema{Builtin: BuiltinOpen}, nil
		}
		layout, err := fields.Of[Tag](alts)
		if err != nil {
			return nil, err
		}
		if !layout.Choice {
			return nil, fmt.Errorf("asn1.ChoiceOf type argument %s must embed asn1.Choice", alts)
		}
		return &Schema{
			Builtin:    BuiltinChoice,
			Components: reflectComponents(layout.Fields[:layout.ExtStart]),
			Extensible: layout.Extensible,
			Extensions: reflectComponents(layout.Fields[layout.ExtStart:layout.ExtEnd]),
		}, nil
	case reflect.Slice, reflect.Array:
		var constraints *Constraints
		if t.Kind() == reflect.Array {
			n := t.Len()
			constraints = &Constraints{Size: Bounds{Lower: n, Upper: n}}
		}
		if t.Elem() == reflect.TypeFor[byte]() {
			return &Schema{Builtin: BuiltinOctetString, Constraints: constraints}, nil
		}
		return &Schema{
			Builtin:     BuiltinSequenceOf,
			Constraints: constraints,
			Elem:        &Component{Schema: &Schema{ref: schemas.nodeFor(t.Elem())}},
		}, nil
	case reflect.Func:
		if t.CanSeq() && t.In(0).NumIn() == 1 {
			return &Schema{Builtin: BuiltinSequenceOf, Elem: &Component{Schema: &Schema{ref: schemas.nodeFor(t.In(0).In(0))}}}, nil
		}
	case reflect.Struct:
		layout, err := fields.Of[Tag](t)
		if err != nil {
			return nil, err
		}
		builtin := BuiltinSequence
		switch {
		case layout.Choice:
			builtin = BuiltinChoice
		case layout.Set:
			builtin = BuiltinSet
		}
		return &Schema{
			Builtin:     builtin,
			Components:  reflectComponents(layout.Fields[:layout.ExtStart]),
			Extensible:  layout.Extensible,
			Extensions:  reflectComponents(layout.Fields[layout.ExtStart:layout.ExtEnd]),
			Components2: reflectComponents(layout.Fields[layout.ExtEnd:]),
		}, nil
	default:
	}
	return nil, errors.New("has no ASN.1 type")
}

// reflectComponents converts struct fields into ASN.1 schema components.
func reflectComponents(fs []fields.Field[Tag]) []Component {
	if len(fs) == 0 {
		return nil
	}
	out := make([]Component, len(fs))
	for i, f := range fs {
		c := Component{
			Name:           f.Name,
			Schema:         &Schema{ref: schemas.nodeFor(f.Type)},
			Optional:       f.Optional,
			ExtensionGroup: f.Group,
		}
		if f.Tag != 0 {
			c.Taggings = []Tagging{{Tag: f.Tag, Explicit: f.Explicit, unresolved: !f.Explicit && !f.Implicit}}
		}
		if !f.Value.IsZero() || !f.Size.IsZero() {
			c.Constraints = &Constraints{
				Value:      boundsFromField(f.Value),
				Size:       boundsFromField(f.Size),
				Extensible: f.Extensible,
			}
		}
		out[i] = c
	}
	return out
}

// boundsFromField converts parsed struct tag bounds into [Bounds].
func boundsFromField(b fields.Bounds) Bounds {
	var out Bounds
	if b.HasLower {
		out.Lower = b.Lower
	}
	if b.HasUpper {
		out.Upper = b.Upper
	}
	return out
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

// schemas is the shared cache for [Schema] values.
var schemas schemaCache

// A schemaCache maps dereferenced Go types to their [schemaNode]. It can be
// used by multiple goroutines concurrently.
type schemaCache struct {
	m sync.Map // reflect.Type -> *schemaNode
}

// nodeFor returns the [schemaNode] of t, creating it if necessary.
func (c *schemaCache) nodeFor(t reflect.Type) *schemaNode {
	t = derefType(t)
	if n, ok := c.m.Load(t); ok {
		return n.(*schemaNode)
	}
	v, _ := c.m.LoadOrStore(t, newSchemaNode(t))
	return v.(*schemaNode)
}

// A schemaNode holds the cached [Schema] of one Go type. Each Go type has
// exactly one node so recursive types can refer to themselves.
//
// A schemaNode can hold an unresolved [ComponentSchema]. [schemaNode.resolve]
// resolves the schema in three steps:
//
//  1. Build the schema of the type itself (see [schemaNode.build]). The
//     results are the schema and its [schemaDeps].
//  2. Resolve the nodes in schemaDeps.nodes (see [schemaDeps.resolve]).
//  3. Resolve the taggings in schemaDeps.taggings.
type schemaNode struct {
	typ    reflect.Type
	schema Schema // set by build

	// build computes schema by either calling ASN1Schema on typ or deriving the
	// schema via [ReflectSchema]. It returns the dependencies of schema. Only
	// the first call does the work.
	build    func() (*schemaDeps, error)
	resolved atomic.Bool // all nodes reachable from schema are built and valid
}

// newSchemaNode returns a [schemaNode] for t. Its schema is not built.
func newSchemaNode(t reflect.Type) *schemaNode {
	n := &schemaNode{typ: t}
	n.build = sync.OnceValues(func() (deps *schemaDeps, err error) {
		definer := n.typ
		var alts reflect.Type
		if n.typ.Kind() == reflect.Interface {
			if alts, err = fields.FindChoiceStruct(n.typ); err != nil {
				return nil, err
			}
			if alts != nil {
				definer = alts
			}
		}
		var s *Schema
		if reflect.PointerTo(definer).Implements(reflect.TypeFor[SchemaDefiner]()) {
			s = reflect.New(definer).Interface().(SchemaDefiner).ASN1Schema()
			if s == nil {
				return nil, errors.New("ASN1Schema returned nil")
			}
			if alts != nil && s.Builtin != BuiltinChoice {
				return nil, fmt.Errorf("CHOICE alternatives schema must have BuiltinChoice, got %s", s.Builtin)
			}
		} else if s, err = reflectSchema(n.typ); err != nil {
			return nil, err
		}
		if s.ref != nil {
			return nil, errors.New("ASN1Schema cannot return ComponentSchema directly")
		}
		deps = new(schemaDeps)
		if err = deps.buildComponents(&n.schema, s, make(map[*Schema]*Schema)); err != nil {
			return nil, err
		}
		if n.schema.Name == "" && n.typ.PkgPath() != "" {
			n.schema.Name = n.typ.Name()
		}
		return deps, n.schema.validateLevel()
	})
	return n
}

// resolve builds n and all schemaNodes reachable from n. If resolve returns
// nil, then n.schema and all reachable schemas are valid.
func (n *schemaNode) resolve(resolved map[*schemaNode]bool) error {
	if n.resolved.Load() || resolved[n] {
		return nil
	}
	resolved[n] = true
	deps, err := n.build()
	if err == nil {
		err = deps.resolve(resolved)
	}
	if err != nil {
		return fmt.Errorf("type %s: %w", n.typ, err)
	}
	return nil
}

// schemaDeps holds the parts of the schema of a [schemaNode] that depend on
// other nodes.
type schemaDeps struct {
	nodes    []*schemaNode // child nodes referenced via ComponentSchema
	taggings []*Component  // components in the schema with a tagging mode that depends on nodes
	once     sync.Once     // makes resolve set the mode of taggings once
}

// resolve resolves deferred dependencies in d and then resolves deferred
// taggings in d.taggings.
func (d *schemaDeps) resolve(resolved map[*schemaNode]bool) error {
	for _, dep := range d.nodes {
		if err := dep.resolve(resolved); err != nil {
			return err
		}
	}
	d.once.Do(func() {
		for _, c := range d.taggings {
			for i := range c.Taggings {
				if t := &c.Taggings[i]; t.unresolved {
					t.Explicit = i == len(c.Taggings)-1 && c.Schema.Tag() == 0
					t.unresolved = false
				}
			}
		}
	})
	return nil
}

// buildComponents copies src into dst and recursively resolves any nested
// [ComponentSchema] references into d.nodes.
func (d *schemaDeps) buildComponents(dst, src *Schema, seen map[*Schema]*Schema) error {
	*dst = *src
	seen[src] = dst
	if len(dst.Taggings) > 0 {
		dst.Taggings = slices.Clone(dst.Taggings)
	}
	if dst.Constraints != nil {
		c := dst.Constraints.clone()
		dst.Constraints = &c
	}
	if len(dst.NamedNumbers) > 0 {
		dst.NamedNumbers = slices.Clone(dst.NamedNumbers)
	}
	if dst.Elem != nil {
		elem := *dst.Elem
		if err := d.buildComponent(&elem, seen); err != nil {
			return fmt.Errorf("element: %w", err)
		}
		dst.Elem = &elem
	}
	for _, list := range [3]*[]Component{&dst.Components, &dst.Extensions, &dst.Components2} {
		if len(*list) == 0 {
			continue
		}
		*list = slices.Clone(*list)
		for i := range *list {
			c := &(*list)[i]
			if err := d.buildComponent(c, seen); err != nil {
				return fmt.Errorf("component %s: %w", c.Name, err)
			}
		}
	}
	return nil
}

// buildComponent resolves c.Schema from a [ComponentSchema] reference. Foreign
// schemas that are already resolved are not mutated and keep their pointer.
func (d *schemaDeps) buildComponent(c *Component, seen map[*Schema]*Schema) error {
	if c.Schema == nil {
		return nil
	}
	if c.Constraints != nil {
		cc := c.Constraints.clone()
		c.Constraints = &cc
	}
	if isUnresolved(c.Taggings) {
		c.Taggings = slices.Clone(c.Taggings)
		d.taggings = append(d.taggings, c)
	}
	if s := c.Schema; s.ref != nil {
		if s.Name != "" || s.Builtin != 0 || len(s.Taggings) > 0 || s.Constraints != nil ||
			s.Elem != nil || len(s.Components) > 0 || s.Extensible ||
			len(s.Extensions) > 0 || len(s.Components2) > 0 || len(s.NamedNumbers) > 0 {
			return errors.New("ComponentSchema must not be modified")
		}
		d.nodes = append(d.nodes, s.ref)
		c.Schema = &s.ref.schema
		return nil
	}
	if cloned, ok := seen[c.Schema]; ok {
		c.Schema = cloned
		return nil
	}
	if !containsUnresolved(c.Schema, nil) {
		return nil
	}
	cloned := new(Schema)
	if err := d.buildComponents(cloned, c.Schema, seen); err != nil {
		return err
	}
	c.Schema = cloned
	return nil
}

// containsUnresolved reports whether s or any schema reachable from it contains an
// unresolved [ComponentSchema] reference or tagging.
func containsUnresolved(s *Schema, seen map[*Schema]bool) bool {
	if s == nil || seen[s] {
		return false
	}
	if s.ref != nil {
		return true
	}
	if s.Elem == nil && len(s.Components) == 0 && len(s.Extensions) == 0 && len(s.Components2) == 0 {
		return false
	}
	if seen == nil {
		seen = make(map[*Schema]bool)
	}
	seen[s] = true
	for c := range s.components() {
		if isUnresolved(c.Taggings) || containsUnresolved(c.Schema, seen) {
			return true
		}
	}
	return false
}

// isUnresolved reports whether the mode of a tagging in taggings is not set.
func isUnresolved(taggings []Tagging) bool {
	return slices.ContainsFunc(taggings, func(t Tagging) bool { return t.unresolved })
}
