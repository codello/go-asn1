// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package binding maps Go types to ASN.1 [asn1.Schema] definitions for
// encoding rules. It contains the shared logic for all encoding rules.
//
// Bindings are built around the [Cache] type. A cache is parameterized by an
// optional rule-specific codec type C (or struct{} if none is needed) to be
// used in [Cache.Codec] to register rule-specific escape hatches.
//
// # Encoding
//
// To encode a Go value, obtain the top-level [Use] from [Cache.BindEncode]. For
// each [Use], dereference the Go value with [Deref]. If [Binding.IsDeferred] is
// true, resolve the concrete type with [Binding.BindDeferred] and recurse.
// Otherwise, encode the value by checking, in order:
//
//   - Custom [Binding.Codec], if it handles encoding.
//   - [Binding.Valuer], via [Binding.InvokeValuer].
//   - Standard hooks for Binding.Schema.Builtin.
//
// The standard encoding hooks are:
//
//   - SEQUENCE and SET: Components, Extensions, and Components2 via
//     [Component.Present] and [Component.Field].
//   - CHOICE: Components and Extensions via GetChoice.
//   - SEQUENCE OF and SET OF: Elem via Len and Index, or Elems.
//   - Scalars: Get, or AppendBytes for OCTET STRING.
//
// # Decoding
//
// To decode into a pointer, obtain the top-level [Use] and target from
// [Cache.BindDecode] (or [Cache.BindDecodeAll] for a stream of elements). For
// each [Use], if [Binding.IsDeferred] is true, resolve the target with
// [Binding.DecodeDeferred] (providing an openAny fallback if the encoding rule
// can choose a Go type for an any target with [asn1.BuiltinOpen]) and recurse.
// Otherwise, decode the value by checking, in order:
//
//   - Custom [Binding.Codec], if it handles decoding.
//   - [Binding.ValueSetter], via [Binding.InvokeValueSetter].
//   - Standard hooks for Binding.Schema.Builtin.
//
// Allocate nil pointers with [Alloc] before calling Codec, ValueSetter, or any
// standard hook other than SetChoice (which allocates its own target).
//
// The standard decoding hooks are:
//
//   - SEQUENCE and SET: Components, Extensions, and Components2 via
//     Component.Schema, [Component.AllocField], and Component.SetDefault.
//   - CHOICE: match an alternative in Components or Extensions and call
//     SetChoice.
//   - SEQUENCE OF and SET OF: Elem via Reset, Append, and Finalize.
//   - Scalars: decode to Binding.Kind and assign via Set.
package binding

import (
	"errors"
	"fmt"
	"iter"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/fields"
	"codello.dev/asn1/internal/options"
)

// Binding describes the mapping between a Go type and its [*asn1.Schema]. C is
// the encoding-rule-specific codec type associated with the owning [Cache].
//
// A Binding can either be immediate or deferred:
//
//   - An immediate binding is fully resolved at bind time and populates the
//     hooks for its schema.
//   - A deferred binding maps an interface Go type (other than a CHOICE) whose
//     concrete value is only known at runtime. Encoding rules resolve it at
//     runtime from the dynamic value using [Binding.BindDeferred] (when
//     encoding) or [Binding.DecodeDeferred] (when decoding), with optional
//     encoding-specific fallbacks. When Schema.Builtin is [asn1.BuiltinOpen],
//     the concrete type supplies its own schema and tags, otherwise it is bound
//     against Schema.
type Binding[C any] struct {
	cache *Cache[C]

	Type   reflect.Type // the dereferenced Go type
	Schema *asn1.Schema // the resolved ASN.1 schema

	explicitTags []asn1.Tag // precomputed outer EXPLICIT tags for Schema
	valueTag     asn1.Tag   // precomputed innermost value tag for Schema (0 for CHOICE / open)

	// Codec holds encoding-rule-specific codec data returned by [Cache.Codec]
	// for Type, or the zero value of C if no custom codec applies.
	Codec C

	// Valuer and ValueSetter wrap [asn1.Valuer] and [asn1.ValueSetter] when
	// implemented by Type or *Type. When either is non-nil, it is used during
	// encoding or decoding respectively.
	Valuer      func(v reflect.Value) (any, error)
	ValueSetter func(v reflect.Value, decode func(target any) error) error

	// Scalar types. Kind identifies the canonical [Kind] produced by Get and
	// expected by Set. Either Get or Set may be nil if only one direction is
	// supported.
	//
	// Get may return a [Value] that aliases slice or big-number backing memory
	// owned by v. Set may retain slice or big-number backing memory referenced
	// by x. Callers that reuse x's backing memory must clone x first.
	Kind        Kind
	Get         func(v reflect.Value) (Value, error)
	Set         func(v reflect.Value, x Value) error
	AppendBytes func(v reflect.Value, dst []byte) ([]byte, error) // optional OCTET STRING fast path (BinaryAppender)

	// SEQUENCE, SET, CHOICE components.
	Components  []Component[C]
	Extensions  []Component[C]
	Components2 []Component[C]

	// CHOICE hooks for BuiltinChoice bindings
	GetChoice func(v reflect.Value) (*Component[C], reflect.Value, error)
	SetChoice func(v reflect.Value, comp *Component[C], set func(target reflect.Value) error) error

	// SEQUENCE OF, SET OF.
	Elem     Use[C]
	Len      func(v reflect.Value) int                               // -1 if not known (iter.Seq)
	Index    func(v reflect.Value, i int) reflect.Value              // encoding fixed-length lists (nil for iter.Seq)
	Elems    func(v reflect.Value) iter.Seq[reflect.Value]           // encoding lists of unknown length (nil for slices and arrays)
	Reset    func(v reflect.Value)                                   // decoding: prepare slice before appending (nil for arrays and iter.Seq)
	Append   func(v reflect.Value, index int) (reflect.Value, error) // decoding: return addressable element slot (nil if not decodable)
	Finalize func(v reflect.Value, count int) error                  // decoding: verify final count (nil for slices)
}

// IsDeferred reports whether b is a deferred binding (an interface type other
// than a CHOICE) that must be resolved at runtime rather than an immediate
// binding.
func (b *Binding[C]) IsDeferred() bool {
	return b.Type.Kind() == reflect.Interface && b.GetChoice == nil
}

// Use represents a specific occurrence of a [Binding]: a component of a
// SEQUENCE, SET, or CHOICE, the element of a SEQUENCE OF or SET OF, a top-level
// value (possibly with [asn1.Implicit]/[asn1.Explicit] options), or a
// runtime-resolved deferred value.
//
// While a [Binding] corresponds to a type definition and is shared across all
// occurrences of the same (Go type, schema) pair, a Use carries the effective
// tags for that specific occurrence after applying any outer tagging.
type Use[C any] struct {
	Binding *Binding[C]

	ExplicitTags []asn1.Tag // effective outer EXPLICIT tags, outermost first
	ValueTag     asn1.Tag   // innermost value tag, or 0 for CHOICE and open types
}

// OuterTag returns the outermost tag of u, or 0 for an untagged CHOICE or open
// type.
func (u Use[C]) OuterTag() asn1.Tag {
	if len(u.ExplicitTags) > 0 {
		return u.ExplicitTags[0]
	}
	return u.ValueTag
}

// MatchesTag reports whether tag is accepted by u. A tag is accepted if it
// matches [Use.OuterTag] or it matches the tag of any of the choice
// alternatives of u.
func (u Use[C]) MatchesTag(tag asn1.Tag) bool {
	if want := u.OuterTag(); want != 0 {
		return tag == want
	}
	for t := range u.acceptedTags() {
		if t == 0 || t == tag {
			return true
		}
	}
	return false
}

// MinAcceptedTag returns the smallest canonical tag (Rec. ITU-T X.680, section
// 8.6) accepted by u, or 0 for an untagged open type.
func (u Use[C]) MinAcceptedTag() asn1.Tag {
	if tag := u.OuterTag(); tag != 0 {
		return tag
	}
	var best asn1.Tag
	for t := range u.acceptedTags() {
		if t == 0 {
			return 0
		}
		if best == 0 || t < best {
			best = t
		}
	}
	return best
}

// acceptedTags iterates the possible outermost tags accepted by u, yielding 0
// for an untagged open type.
func (u Use[C]) acceptedTags() iter.Seq[asn1.Tag] {
	return func(yield func(asn1.Tag) bool) {
		if tag := u.OuterTag(); tag != 0 {
			yield(tag)
			return
		}
		walkAcceptedTags(u.Binding.Schema, 0, nil, yield)
	}
}

func walkAcceptedTags(s *asn1.Schema, depth int, seen map[*asn1.Schema]bool, yield func(asn1.Tag) bool) bool {
	if s == nil {
		return true
	}
	if tag := s.Tag(); tag != 0 {
		return yield(tag)
	}
	if s.Builtin == asn1.BuiltinOpen {
		return yield(0)
	}
	if s.Builtin != asn1.BuiltinChoice || seen[s] {
		return true
	}
	if depth >= startDetectingCyclesAfter {
		if seen == nil {
			seen = map[*asn1.Schema]bool{s: true}
		} else {
			seen[s] = true
		}
	}
	for _, list := range [2][]asn1.Component{s.Components, s.Extensions} {
		for i := range list {
			c := &list[i]
			if tag := c.Tag(); tag != 0 {
				if !yield(tag) {
					return false
				}
				continue
			}
			if !walkAcceptedTags(c.Schema, depth+1, seen, yield) {
				return false
			}
		}
	}
	return true
}

// Component binds one component of a SEQUENCE, SET, or CHOICE schema to a Go
// struct field.
type Component[C any] struct {
	Use[C]
	Schema *asn1.Component

	field   *fields.Field[asn1.Tag]
	present func(v reflect.Value) (bool, error) // nil for mandatory direct fields

	// SetDefault assigns the component's DEFAULT value to v. It is non-nil only
	// when the schema component has a non-nil Default.
	SetDefault func(v reflect.Value) error
}

// Field returns the struct field of v without allocating nil pointers. A nil
// extension addition group pointer returns the zero [reflect.Value] and a nil
// error. Any other nil pointer returns an error.
func (c *Component[C]) Field(v reflect.Value) (reflect.Value, error) {
	return fields.Lookup(v, c.field, false)
}

// AllocField returns the struct field of v, allocating any nil pointers along
// the path.
func (c *Component[C]) AllocField(v reflect.Value) (reflect.Value, error) {
	return fields.Lookup(v, c.field, true)
}

// Present reports whether v is considered present under c. It handles extension
// addition group pointers, OPTIONAL fields, and DEFAULT values.
func (c *Component[C]) Present(v reflect.Value) (bool, error) {
	if c.present == nil {
		return true, nil
	}
	return c.present(v)
}

// DefaultUse returns the [Use] for b with no component or top-level tag
// overrides.
func (b *Binding[C]) DefaultUse() Use[C] {
	return Use[C]{Binding: b, ExplicitTags: b.explicitTags, ValueTag: b.valueTag}
}

// Use returns a [Use] for b with any top-level options from opts applied. It
// returns an error if opts indicate an invalid use in ASN.1.
func (b *Binding[C]) Use(opts options.TypeOptions) (Use[C], error) {
	if opts.Tag == 0 {
		return b.DefaultUse(), nil
	}
	tag := asn1.Tag(opts.Tag)
	if opts.Explicit {
		explicitTags := make([]asn1.Tag, 1+len(b.explicitTags))
		explicitTags[0] = tag
		copy(explicitTags[1:], b.explicitTags)
		return Use[C]{Binding: b, ExplicitTags: explicitTags, ValueTag: b.valueTag}, nil
	}
	if len(b.explicitTags) == 0 && b.valueTag == 0 {
		return Use[C]{}, errors.New("asn1: invalid options: IMPLICIT tag for an untagged CHOICE or open type")
	}
	if len(b.explicitTags) == 0 {
		return Use[C]{Binding: b, ValueTag: tag}, nil
	}
	explicitTags := slices.Clone(b.explicitTags)
	explicitTags[0] = tag
	return Use[C]{Binding: b, ExplicitTags: explicitTags, ValueTag: b.valueTag}, nil
}

// newUse returns a [Use] for b with the precomputed effective tags of comp.
func newUse[C any](b *Binding[C], comp *asn1.Component) Use[C] {
	explicitTags, valueTag := splitTags(comp.Taggings, comp.Schema)
	return Use[C]{
		Binding:      b,
		ExplicitTags: explicitTags,
		ValueTag:     valueTag,
	}
}

// splitTags computes the effective outer EXPLICIT tags (outermost first) and
// innermost value tag (0 for CHOICE and open types) from outer component
// taggings and schema s.
func splitTags(outer []asn1.Tagging, s *asn1.Schema) (explicitTags []asn1.Tag, valueTag asn1.Tag) {
	var tags []asn1.Tag
	emit := true
	for _, t := range outer {
		if emit {
			tags = append(tags, t.Tag)
		}
		emit = t.Explicit
	}
	for _, t := range s.Taggings {
		if emit {
			tags = append(tags, t.Tag)
		}
		emit = t.Explicit
	}
	if base := s.Builtin.Tag(); base != 0 {
		if emit {
			return tags, base
		}
		if len(tags) == 1 {
			return nil, tags[0]
		}
		return tags[:len(tags)-1], tags[len(tags)-1]
	}
	return tags, 0
}

//region binding cache

// cacheKey identifies a cached [Binding] by Go type and schema pointer.
type cacheKey struct {
	typ    reflect.Type
	schema *asn1.Schema
}

// Cache stores resolved [Binding] graphs per (dereferenced Go type, schema)
// pair. If [Cache.Codec] is set, it can provide a custom binding using the
// codec type C. This can be used for encoding-rule specific bindings, such as
// [codello.dev/asn1/ber.Marshaler].
//
// The zero Cache is ready to use with no custom codecs. A Cache must not be
// copied after first use, and Codec must not be modified after first use.
type Cache[C any] struct {
	// Codec returns encoding-rule-specific codec data for the dereferenced Go
	// type t and indicates whether it handles encoding, decoding or both. The
	// returned codec value is stored on [Binding.Codec].
	Codec func(t reflect.Type) (codec C, encode, decode bool)

	m sync.Map // cacheKey -> *bindingNode[C]

	// derived maps a Go type to its binding with the derived schema. It saves
	// the schema lookup for the common case.
	derived sync.Map // reflect.Type -> *Binding[C]
}

// BindEncode resolves the top-level [Use] for encoding v with opts.
func (c *Cache[C]) BindEncode(v reflect.Value, opts options.TypeOptions) (Use[C], error) {
	if !v.IsValid() {
		return Use[C]{}, &asn1.UnsupportedTypeError{}
	}
	schema, _ := opts.Schema.(*asn1.Schema)
	t := v.Type()
	if schema != nil && schema.Builtin == asn1.BuiltinOpen {
		// reflect.ValueOf(any) unwraps interfaces to their dynamic type, so we
		// bind against any to allow any concrete value at the top level.
		t = reflect.TypeFor[any]()
	}
	b, err := c.BindType(t, schema)
	if err != nil {
		return Use[C]{}, &asn1.UnsupportedTypeError{Type: v.Type(), Err: err}
	}
	return b.Use(opts)
}

// BindDecode resolves the top-level [Use] and target element for decoding into
// the pointer value v with opts.
func (c *Cache[C]) BindDecode(v reflect.Value, opts options.TypeOptions) (Use[C], reflect.Value, error) {
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return Use[C]{}, reflect.Value{}, &asn1.InvalidDecodeError{Value: v}
	}
	elem := v.Elem()
	schema, _ := opts.Schema.(*asn1.Schema)
	b, err := c.BindType(elem.Type(), schema)
	if err != nil {
		return Use[C]{}, reflect.Value{}, &asn1.InvalidDecodeError{Value: elem, Err: err}
	}
	u, err := b.Use(opts)
	if err != nil {
		return Use[C]{}, reflect.Value{}, err
	}
	return u, elem, nil
}

// BindDecodeAll resolves a lightweight list [Binding] for decoding a stream of
// elements into the target slice or array behind the pointer value v. opts are
// applied to each element.
func (c *Cache[C]) BindDecodeAll(v reflect.Value, opts options.TypeOptions) (Binding[C], reflect.Value, error) {
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return Binding[C]{}, reflect.Value{}, &asn1.InvalidDecodeError{Value: v}
	}
	target := v.Elem()
	k := target.Kind()
	if k != reflect.Slice && k != reflect.Array {
		return Binding[C]{}, reflect.Value{}, &asn1.InvalidDecodeError{Value: v, Err: fmt.Errorf("cannot decode all values into %s", target.Type())}
	}
	schema, _ := opts.Schema.(*asn1.Schema)
	elem, err := c.BindType(target.Type().Elem(), schema)
	if err != nil {
		return Binding[C]{}, reflect.Value{}, &asn1.InvalidDecodeError{Value: target, Err: err}
	}
	u, err := elem.Use(opts)
	if err != nil {
		return Binding[C]{}, reflect.Value{}, err
	}
	b := Binding[C]{Type: target.Type(), Elem: u}
	if k == reflect.Slice {
		b.Reset = sliceReset
		b.Append = sliceAppend
	} else {
		b.Append = arrayAppend
		b.Finalize = arrayFinalize
	}
	return b, target, nil
}

// BindDeferred binds the concrete type t for a deferred binding b and returns
// the resulting [Use]. valueTag is the enclosing [Use.ValueTag] (or 0 if the
// encoding rule does not use tags).
func (b *Binding[C]) BindDeferred(t reflect.Type, valueTag asn1.Tag) (Use[C], error) {
	if b.Schema.Builtin == asn1.BuiltinOpen {
		cb, err := b.cache.BindType(t, nil)
		if err != nil {
			return Use[C]{}, err
		}
		return cb.DefaultUse(), nil
	}
	cb, err := b.cache.BindType(t, b.Schema)
	if err != nil {
		return Use[C]{}, err
	}
	return Use[C]{Binding: cb, ValueTag: valueTag}, nil
}

// DecodeDeferred resolves a deferred empty-interface target v by choosing a
// default Go type for b.Schema. The value is decoded by invoking
// decode(u, target) on a new value of that type and assigning it to v on
// success. Non-empty interfaces (interfaces other than any) return an error.
//
// When b.Schema is [asn1.BuiltinOpen], DecodeDeferred calls openAny(dv) instead.
// openAny is responsible for setting dv to an appropriate value.
func (b *Binding[C]) DecodeDeferred(
	v reflect.Value,
	decode func(u Use[C], target reflect.Value) error,
	openAny func(dv reflect.Value) error,
) error {
	dv, err := Alloc(v)
	if err != nil {
		return &asn1.InvalidDecodeError{Value: v, Err: err}
	}
	if dv.Type().NumMethod() > 0 {
		return &asn1.InvalidDecodeError{Value: dv}
	}
	if b.Schema.Builtin == asn1.BuiltinOpen {
		if openAny == nil {
			return &asn1.InvalidDecodeError{Value: dv}
		}
		return openAny(dv)
	}
	goType := defaultGoType(b.Schema.Builtin)
	if goType == nil {
		return &asn1.InvalidDecodeError{Value: dv}
	}
	cb, err := b.cache.BindType(goType, b.Schema)
	if err != nil {
		return &asn1.InvalidDecodeError{Value: dv, Err: err}
	}
	x := reflect.New(goType).Elem()
	if err := decode(Use[C]{Binding: cb}, x); err != nil {
		return err
	}
	dv.Set(x)
	return nil
}

// InvokeValuer invokes b.Valuer on dv, dereferences the returned value, and
// binds it to a [Use]. It enforces the contract of [asn1.Valuer].
func (b *Binding[C]) InvokeValuer(dv reflect.Value, valueTag asn1.Tag) (Use[C], reflect.Value, error) {
	val, err := b.Valuer(dv)
	if err != nil {
		return Use[C]{}, reflect.Value{}, err
	}
	if val == nil {
		return Use[C]{}, reflect.Value{}, errors.New("ASN1Value returned nil")
	}
	raw := reflect.ValueOf(val)
	rv, err := Deref(raw)
	if err != nil {
		return Use[C]{}, reflect.Value{}, err
	}
	dt := derefType(raw.Type())
	u, err := b.BindDeferred(dt, valueTag)
	if err != nil {
		return Use[C]{}, reflect.Value{}, err
	}
	if u.Binding.Valuer != nil || u.Binding.IsDeferred() {
		return Use[C]{}, reflect.Value{}, fmt.Errorf("ASN1Value returned non-native type %s", dt)
	}
	return u, rv, nil
}

// InvokeValueSetter invokes b.ValueSetter on dv with a callback that validates
// and allocates the supplied target pointer, binds it to a [Use], and calls
// decode(u, tdv). It enforces the contract of [asn1.ValueSetter].
func (b *Binding[C]) InvokeValueSetter(dv reflect.Value, decode func(u Use[C], tdv reflect.Value) error) error {
	called := false
	err := b.ValueSetter(dv, func(target any) error {
		if called {
			return errors.New("asn1: SetASN1Value: decode called more than once")
		}
		called = true
		tv := reflect.ValueOf(target)
		if tv.Kind() != reflect.Pointer || tv.IsNil() {
			return &asn1.InvalidDecodeError{Value: tv}
		}
		tdv, err := Alloc(tv)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: tv, Err: err}
		}
		u, err := b.BindDeferred(tdv.Type(), 0)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: tdv, Err: err}
		}
		if u.Binding.ValueSetter != nil || u.Binding.IsDeferred() {
			return &asn1.InvalidDecodeError{Value: tdv, Err: fmt.Errorf("SetASN1Value: decode target %s is a non-native type", tdv.Type())}
		}
		return decode(u, tdv)
	})
	if err != nil {
		return err
	}
	if !called {
		return fmt.Errorf("asn1: %s.SetASN1Value: did not call decode", b.Type)
	}
	return nil
}

// Bind returns the cached [Binding] pairing the Go type T with s. If s is nil,
// the schema is derived with [asn1.SchemaForType].
func (c *Cache[C]) Bind[T any](s *asn1.Schema) (*Binding[C], error) {
	return c.BindType(reflect.TypeFor[T](), s)
}

// BindType returns the cached [Binding] pairing the Go type t with s. If s is
// nil, the schema is derived with [asn1.SchemaForType].
func (c *Cache[C]) BindType(t reflect.Type, s *asn1.Schema) (*Binding[C], error) {
	if s == nil && t != nil {
		if b, ok := c.derived.Load(t); ok {
			return b.(*Binding[C]), nil
		}
	}
	return c.bindTypeSlow(t, s)
}

// bindTypeSlow resolves and caches the [Binding] for (t, s) when it is not
// found in the derived fast-path cache.
func (c *Cache[C]) bindTypeSlow(t reflect.Type, s *asn1.Schema) (*Binding[C], error) {
	if t == nil {
		return nil, errors.New("nil type")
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
		if derived {
			c.derived.Store(t, &n.binding)
		}
		return &n.binding, nil
	}
	if !derived {
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("invalid schema: %w", err)
		}
	}
	resolved := make(map[*bindingNode[C]]bool)
	if err := n.resolve(resolved); err != nil {
		return nil, err
	}
	for node := range resolved {
		node.resolved.Store(true)
	}
	if derived {
		c.derived.Store(t, &n.binding)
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
	if s.Name == "" && len(s.Taggings) == 0 && s.Elem == nil &&
		len(s.Components) == 0 && len(s.Extensions) == 0 && len(s.Components2) == 0 &&
		!s.Extensible && len(s.NamedNumbers) == 0 && int(s.Builtin) < len(builtinSchemas) &&
		builtinSchemas[s.Builtin].Builtin != 0 {
		return &builtinSchemas[s.Builtin]
	}
	return s
}

// bindingNode holds the cached [Binding] for one (Go type, schema) pair.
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

// bind populates n.binding and n.deps without inspecting child bindings.
func (n *bindingNode[C]) bind() {
	c := n.binding.cache
	n.binding, n.deps, n.err = c.newBinding(n.key.schema, n.key.typ)
	n.binding.cache = c
	if n.err == nil {
		n.binding.explicitTags, n.binding.valueTag = splitTags(nil, n.key.schema)
	}
}

//endregion

//region binding construction

// errCannotBind is returned by new*Binding helpers when t is not a supported
// Go type for the schema's built-in.
var errCannotBind = errors.New("cannot bind")

// newBinding returns the Binding for the dereferenced Go type t and ASN.1
// schema s. For composite types, it also returns the dependencies of the
// binding.
func (c *Cache[C]) newBinding(s *asn1.Schema, t reflect.Type) (b Binding[C], deps []*bindingNode[C], err error) {
	defer func() {
		if err == nil {
			b.Type = t
			b.Schema = s
		}
	}()
	switch t.Kind() {
	case reflect.Pointer:
		return Binding[C]{}, nil, errors.New("the type points to itself")
	case reflect.Interface:
		if s.Builtin == asn1.BuiltinChoice {
			return c.newChoiceInterfaceBinding(s, t)
		}
		return Binding[C]{}, nil, nil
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
		return Binding[C]{Codec: codec, Valuer: valuer, ValueSetter: valueSetter}, nil, nil
	}

	switch s.Builtin {
	case asn1.BuiltinSequence, asn1.BuiltinSet:
		b, deps, err = c.newStructBinding(s, t)
	case asn1.BuiltinSequenceOf, asn1.BuiltinSetOf:
		b, deps, err = c.newListBinding(s, t)
	case asn1.BuiltinChoice:
		b, deps, err = c.newChoiceStructBinding(s, t)
	case asn1.BuiltinOpen:
		err = errCannotBind
	case asn1.BuiltinBoolean:
		b, err = c.newBoolBinding(t)
	case asn1.BuiltinInteger, asn1.BuiltinEnumerated:
		b, err = c.newIntBinding(t)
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
			if errors.Is(err, errCannotBind) {
				err = fmt.Errorf("cannot bind %s to %s", t, s.Builtin)
			}
			return b, deps, err
		}
	}
	b.Codec = codec
	b.Valuer = valuer
	b.ValueSetter = valueSetter
	return b, deps, nil
}

// newStructBinding creates a [Binding] for the Go struct type t and ASN.1
// SEQUENCE or SET schema s, matching struct fields to s.Components,
// s.Extensions, and s.Components2 by order.
func (c *Cache[C]) newStructBinding(s *asn1.Schema, t reflect.Type) (Binding[C], []*bindingNode[C], error) {
	if t.Kind() != reflect.Struct {
		return Binding[C]{}, nil, errCannotBind
	}
	layout, err := fields.Of[asn1.Tag](t)
	if err != nil {
		return Binding[C]{}, nil, err
	}
	total := len(s.Components) + len(s.Extensions) + len(s.Components2)
	if len(layout.Fields) != total {
		return Binding[C]{}, nil, fmt.Errorf("struct %s has %d fields, schema %s has %d components", t, len(layout.Fields), s.Builtin, total)
	}
	if total == 0 {
		return Binding[C]{}, nil, nil
	}

	components := make([]Component[C], total)
	deps := make([]*bindingNode[C], total)

	i := 0
	for _, list := range [3][]asn1.Component{s.Components, s.Extensions, s.Components2} {
		for j := range list {
			sc := &list[j]
			vf := &layout.Fields[i]
			childNode := c.nodeFor(vf.Type, sc.Schema)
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

			childBinding := &childNode.binding

			var presentFn func(reflect.Value) (bool, error)
			switch {
			case hasDefault:
				schema := sc.Schema
				presentFn = func(v reflect.Value) (bool, error) {
					fv, err := fields.Lookup(v, vf, false)
					if err != nil || !fv.IsValid() {
						return false, err
					}
					val, err := childBinding.readScalar(fv)
					if err != nil {
						return false, err
					}
					return !val.EqualFor(defaultVal, schema), nil
				}
			case sc.Optional && isNilable(vf.Type.Kind()) && len(vf.Index) == 1:
				fi := vf.Index[0]
				presentFn = func(v reflect.Value) (bool, error) {
					return !v.Field(fi).IsNil(), nil
				}
			case sc.Optional && isNilable(vf.Type.Kind()):
				presentFn = func(v reflect.Value) (bool, error) {
					fv, err := fields.Lookup(v, vf, false)
					if err != nil || !fv.IsValid() {
						return false, err
					}
					return !fv.IsNil(), nil
				}
			case len(vf.Index) == 1:
				// nil presentFn means always present.
			default:
				presentFn = func(v reflect.Value) (bool, error) {
					fv, err := fields.Lookup(v, vf, false)
					return fv.IsValid(), err
				}
			}

			var setDefaultFn func(reflect.Value) error
			if hasDefault {
				setDefaultFn = func(v reflect.Value) error {
					fv, err := fields.Lookup(v, vf, true)
					if err != nil {
						return err
					}
					return childBinding.writeScalar(fv, defaultVal.Clone())
				}
			}

			components[i] = Component[C]{
				Use:        newUse(childBinding, sc),
				Schema:     sc,
				field:      vf,
				present:    presentFn,
				SetDefault: setDefaultFn,
			}
			i++
		}
	}
	extStart := len(s.Components)
	extEnd := extStart + len(s.Extensions)
	return Binding[C]{
		Components:  components[:extStart:extStart],
		Extensions:  components[extStart:extEnd:extEnd],
		Components2: components[extEnd:total:total],
	}, deps, nil
}

// newChoiceStructBinding creates a [Binding] for a Go struct type t and ASN.1
// CHOICE schema s. Each struct field corresponds to one alternative in
// s.Components or s.Extensions and must have a nilable type.
func (c *Cache[C]) newChoiceStructBinding(s *asn1.Schema, t reflect.Type) (Binding[C], []*bindingNode[C], error) {
	if t.Kind() != reflect.Struct {
		return Binding[C]{}, nil, errCannotBind
	}
	layout, err := fields.Of[asn1.Tag](t)
	if err != nil {
		return Binding[C]{}, nil, err
	}
	total := len(s.Components) + len(s.Extensions)
	if len(layout.Fields) != total {
		return Binding[C]{}, nil, fmt.Errorf("struct %s has %d fields, CHOICE schema has %d alternatives", t, len(layout.Fields), total)
	}
	components := make([]Component[C], total)
	deps := make([]*bindingNode[C], total)
	i := 0
	for _, list := range [2][]asn1.Component{s.Components, s.Extensions} {
		for j := range list {
			sc := &list[j]
			vf := &layout.Fields[i]
			if vf.Group > 0 {
				return Binding[C]{}, nil, fmt.Errorf("CHOICE alternative %s cannot use an extension group", vf.Name)
			}
			if !isNilable(vf.Type.Kind()) {
				return Binding[C]{}, nil, fmt.Errorf("CHOICE alternative %s of type %s must be nilable", vf.Name, vf.Type)
			}
			childNode := c.nodeFor(vf.Type, sc.Schema)
			deps[i] = childNode
			components[i] = Component[C]{
				Use:    newUse(&childNode.binding, sc),
				Schema: sc,
				field:  vf,
			}
			i++
		}
	}
	return Binding[C]{
		Components: components[:len(s.Components):len(s.Components)],
		Extensions: components[len(s.Components):total:total],
		GetChoice: func(v reflect.Value) (*Component[C], reflect.Value, error) {
			var selected *Component[C]
			var selectedVal reflect.Value
			for idx := range components {
				fv, err := components[idx].Field(v)
				if err != nil {
					return nil, reflect.Value{}, err
				}
				if fv.IsNil() {
					continue
				}
				if selected != nil {
					return nil, reflect.Value{}, fmt.Errorf("CHOICE %s has multiple alternatives set (%s and %s)", t, selected.Schema.Name, components[idx].Schema.Name)
				}
				selected = &components[idx]
				selectedVal = fv
			}
			if selected == nil {
				return nil, reflect.Value{}, fmt.Errorf("CHOICE %s has no alternative set", t)
			}
			return selected, selectedVal, nil
		},
		SetChoice: func(v reflect.Value, comp *Component[C], set func(target reflect.Value) error) error {
			dv, err := Alloc(v)
			if err != nil {
				return &asn1.InvalidDecodeError{Value: v, Err: err}
			}
			for idx := range components {
				if &components[idx] == comp {
					continue
				}
				if other, err := components[idx].Field(dv); err == nil && !other.IsNil() {
					other.SetZero()
				}
			}
			fv, err := comp.AllocField(dv)
			if err != nil {
				return &asn1.InvalidDecodeError{Value: dv, Err: err}
			}
			return set(fv)
		},
	}, deps, nil
}

// newChoiceInterfaceBinding creates a [Binding] for a CHOICE interface type t.
// If t does not have a CHOICE marker method, it returns a deferred Binding to
// bind the dynamic value in the interface.
func (c *Cache[C]) newChoiceInterfaceBinding(s *asn1.Schema, t reflect.Type) (Binding[C], []*bindingNode[C], error) {
	if t.Kind() != reflect.Interface {
		return Binding[C]{}, nil, errCannotBind
	}
	alts, err := fields.FindChoiceStruct(t)
	if err != nil || alts == nil {
		return Binding[C]{}, nil, err
	}
	layout, err := fields.Of[asn1.Tag](alts)
	if err != nil {
		return Binding[C]{}, nil, err
	}
	total := len(s.Components) + len(s.Extensions)
	if len(layout.Fields) != total {
		return Binding[C]{}, nil, fmt.Errorf("CHOICE struct %s has %d fields, schema has %d alternatives", alts, len(layout.Fields), total)
	}

	components := make([]Component[C], total)
	deps := make([]*bindingNode[C], total)
	byType := make(map[reflect.Type]*Component[C], total)
	var ptrAlts map[*Component[C]]bool

	i := 0
	for _, list := range [2][]asn1.Component{s.Components, s.Extensions} {
		for j := range list {
			sc := &list[j]
			vf := &layout.Fields[i]
			if vf.Group > 0 {
				return Binding[C]{}, nil, fmt.Errorf("CHOICE alternative %s cannot use an extension group", vf.Name)
			}
			base := derefType(vf.Type)
			if base.Kind() == reflect.Interface {
				// We cannot represent a choice option as an interface, because interface values don't exist
				return Binding[C]{}, nil, fmt.Errorf("CHOICE interface %s alternative %s cannot be interface type %s", t, sc.Name, base)
			}
			if _, dup := byType[base]; dup {
				// Valid for ASN.1 CHOICE, but same-type options cannot be distinguished in Go.
				return Binding[C]{}, nil, fmt.Errorf("CHOICE interface %s has duplicate alternative type %s", t, base)
			}
			var usePtr bool
			switch {
			case base.Implements(t):
			case reflect.PointerTo(base).Implements(t):
				usePtr = true
			default:
				return Binding[C]{}, nil, fmt.Errorf("CHOICE alternative %s (%s) does not implement %s", sc.Name, base, t)
			}
			childNode := c.nodeFor(base, sc.Schema)
			deps[i] = childNode
			components[i] = Component[C]{
				Use:    newUse(&childNode.binding, sc),
				Schema: sc,
			}
			comp := &components[i]
			byType[base] = comp
			if usePtr {
				if ptrAlts == nil {
					ptrAlts = make(map[*Component[C]]bool)
				}
				ptrAlts[comp] = true
			}
			i++
		}
	}
	return Binding[C]{
		Components: components[:len(s.Components):len(s.Components)],
		Extensions: components[len(s.Components):total:total],
		GetChoice: func(v reflect.Value) (*Component[C], reflect.Value, error) {
			dv, err := Deref(v)
			if err != nil {
				return nil, reflect.Value{}, err
			}
			if comp, ok := byType[dv.Type()]; ok {
				return comp, dv, nil
			}
			return nil, reflect.Value{}, fmt.Errorf("type %s is not an alternative of CHOICE %s", dv.Type(), t)
		},
		SetChoice: func(v reflect.Value, comp *Component[C], set func(target reflect.Value) error) error {
			dv, err := Alloc(v)
			if err != nil {
				return &asn1.InvalidDecodeError{Value: v, Err: err}
			}
			ptr := reflect.New(comp.Binding.Type)
			if err := set(ptr.Elem()); err != nil {
				return err
			}
			if ptrAlts[comp] {
				dv.Set(ptr)
			} else {
				dv.Set(ptr.Elem())
			}
			return nil
		},
	}, deps, nil
}

// newListBinding creates a [Binding] for a slice, array, or iter.Seq type t and
// ASN.1 SEQUENCE OF or SET OF schema s.
func (c *Cache[C]) newListBinding(s *asn1.Schema, t reflect.Type) (Binding[C], []*bindingNode[C], error) {
	switch t.Kind() {
	case reflect.Slice:
		elemNode := c.nodeFor(t.Elem(), s.Elem.Schema)
		b := Binding[C]{
			Elem:   newUse(&elemNode.binding, s.Elem),
			Len:    reflect.Value.Len,
			Index:  reflect.Value.Index,
			Reset:  sliceReset,
			Append: sliceAppend,
		}
		return b, []*bindingNode[C]{elemNode}, nil

	case reflect.Array:
		elemNode := c.nodeFor(t.Elem(), s.Elem.Schema)
		b := Binding[C]{
			Elem:     newUse(&elemNode.binding, s.Elem),
			Len:      reflect.Value.Len,
			Index:    reflect.Value.Index,
			Append:   arrayAppend,
			Finalize: arrayFinalize,
		}
		return b, []*bindingNode[C]{elemNode}, nil

	case reflect.Func:
		if t.CanSeq() && t.In(0).NumIn() == 1 {
			elemNode := c.nodeFor(t.In(0).In(0), s.Elem.Schema)
			b := Binding[C]{
				Elem: newUse(&elemNode.binding, s.Elem),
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
	return Binding[C]{}, nil, errCannotBind
}

// sliceReset resets the slice v to length 0, allocating an empty non-nil slice
// if v is nil.
func sliceReset(v reflect.Value) {
	if v.IsNil() {
		v.Set(reflect.MakeSlice(v.Type(), 0, 0))
	} else {
		v.SetLen(0)
	}
}

// sliceAppend grows the slice v to include index and returns its zeroed slot.
func sliceAppend(v reflect.Value, index int) (reflect.Value, error) {
	if index >= v.Cap() {
		n := index - v.Len() + 1
		if v.Cap() == 0 {
			// grow by at least 8 to avoid many small allocations
			n = max(n, 8)
		}
		v.Grow(n)
	}
	v.SetLen(index + 1)
	elem := v.Index(index)
	elem.SetZero()
	return elem, nil
}

// arrayAppend returns the zeroed slot at index in array v, or an error if index
// is out of bounds.
func arrayAppend(v reflect.Value, index int) (reflect.Value, error) {
	if index >= v.Len() {
		return reflect.Value{}, fmt.Errorf("too many elements for %s", v.Type())
	}
	elem := v.Index(index)
	elem.SetZero()
	return elem, nil
}

// arrayFinalize checks that all elements of array v were decoded.
func arrayFinalize(v reflect.Value, count int) error {
	if count < v.Len() {
		return fmt.Errorf("not enough elements for %s: got %d, want %d", v.Type(), count, v.Len())
	}
	return nil
}

//endregion
