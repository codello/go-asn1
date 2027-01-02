// Package binding maps Go types to ASN.1 [asn1.Schema] definitions for
// encoding rules. It contains the shared logic for all encoding rules.
//
// Bindings are built around the [Cache] type. A cache is parameterized by an
// optional rule-specific codec type C (or struct{} if none is needed) to be
// used in [Cache.Codec] to register rule-specific escape hatches.
//
// # Encoding
//
// To encode a Go value, obtain the top-level [Binding] from [Cache.BindEncode].
// For each [Binding], dereference the Go value with [Deref]. If
// [Binding.IsDeferred] is true, resolve the concrete type with
// [Binding.BindDeferred] and recurse. Otherwise, encode the value by checking,
// in order:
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
// To decode into a pointer, obtain the top-level [Binding] and target from
// [Cache.BindDecode] (or [Cache.BindDecodeAll] for a stream of elements). For
// each [Binding], if [Binding.IsDeferred] is true, resolve the target with
// [Binding.AllocOpen] (for [asn1.BuiltinOpen], supplying an
// encoding-rule-chosen Go type and schema) or [Binding.AllocDeferred], decode
// into target.Value, and call [Target.Commit]. Otherwise, decode the value by
// checking, in order:
//
//   - Custom [Binding.Codec], if it handles decoding.
//   - [Binding.ValueSetter], via [Binding.InvokeValueSetter].
//   - Standard hooks for Binding.Schema.Builtin.
//
// Allocate nil pointers with [Alloc] before calling Codec, ValueSetter, or any
// standard hook other than AllocChoice (which allocates its own target).
//
// The standard decoding hooks are:
//
//   - SEQUENCE and SET: Components, Extensions, and Components2 via
//     Component.Schema, [Component.AllocField], and Component.SetDefault.
//   - CHOICE: match an alternative in Components or Extensions, call
//     AllocChoice, decode into target.Value, and call [Target.Commit].
//   - SEQUENCE OF and SET OF: Elem via Reset, Append, and Finalize.
//   - Scalars: decode to Binding.Kind and assign via Set.
package binding

import (
	"cmp"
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

// Target holds an addressable decoding target prepared by
// [typeBinding.AllocChoice], [Binding.AllocDeferred], or [Binding.AllocOpen].
// Callers decode into Value and call [Target.Commit] on success.
type Target struct {
	Value reflect.Value
	dst   reflect.Value
	val   reflect.Value
}

// Commit stores the decoded value into its destination interface, if any.
func (t Target) Commit() {
	if t.dst.IsValid() {
		t.dst.Set(t.val)
	}
}

// typeBinding holds the cached mapping between a dereferenced Go type and an
// [*asn1.Schema].
type typeBinding[C any] struct {
	cache *Cache[C]

	Type   reflect.Type // the dereferenced Go type
	Schema *asn1.Schema // the resolved ASN.1 schema

	defaultExplicitTags []asn1.Tag           // precomputed outer EXPLICIT tags for Schema
	defaultValueTag     asn1.Tag             // precomputed innermost value tag for Schema (0 for CHOICE / open)
	defaultConstraints  *compiledConstraints // precomputed data constraints and closed ENUMERATED values

	// Codec holds encoding-rule-specific codec data returned by [Cache.Codec]
	// for Type, or the zero value of C if no custom codec applies.
	Codec C

	// Valuer and ValueSetter wrap [asn1.Valuer] and [asn1.ValueSetter] when
	// implemented by Type or *Type. validate wraps [asn1.Validator].
	Valuer      func(v reflect.Value) (any, error)
	ValueSetter func(v reflect.Value, decode func(target any) error) error
	validate    func(v reflect.Value, opts asn1.Options) error

	// Scalar types. Kind identifies the canonical [Kind] produced by Get and
	// expected by Set. Either Get or Set may be nil if only one direction is
	// supported.
	//
	// Get may return a [Value] that aliases slice or big-number backing memory
	// owned by v. Set may retain slice or big-number backing memory referenced
	// by x. Callers that reuse x's backing memory must clone x first. Set
	// retains the bytes of a [KindBytes] value only if v is a nil slice.
	Kind        Kind
	Get         func(v reflect.Value) (Value, error)
	Set         func(v reflect.Value, x Value) error
	AppendBytes func(v reflect.Value, dst []byte) ([]byte, error) // optional OCTET STRING fast path (BinaryAppender)

	// SEQUENCE, SET, CHOICE components. For SET, Components contains all
	// extension root components in canonical tag order.
	Components  []Component[C]
	Extensions  []Component[C]
	Components2 []Component[C]

	// CHOICE hooks for BuiltinChoice bindings
	GetChoice   func(v reflect.Value) (*Component[C], reflect.Value, error)
	AllocChoice func(v reflect.Value, comp *Component[C]) (Target, error)

	// SEQUENCE OF, SET OF.
	Elem     Binding[C]
	Len      func(v reflect.Value) int                               // -1 if not known (iter.Seq)
	Index    func(v reflect.Value, i int) reflect.Value              // encoding fixed-length lists (nil for iter.Seq)
	Elems    func(v reflect.Value) iter.Seq[reflect.Value]           // encoding lists of unknown length (nil for slices and arrays)
	Reset    func(v reflect.Value)                                   // decoding: prepare slice before appending (nil for arrays and iter.Seq)
	Append   func(v reflect.Value, index int) (reflect.Value, error) // decoding: return addressable element slot (nil if not decodable)
	Finalize func(v reflect.Value, count int) error                  // decoding: finalize decoded list and verify final count
}

// Binding describes the mapping between a Go type and an [*asn1.Schema]. C is
// the encoding-rule-specific codec type associated with the owning [Cache].
//
// A Binding can either be immediate or deferred:
//
//   - An immediate binding is fully resolved at bind time and populates its
//     hooks for its schema.
//   - A deferred binding maps an interface Go type (other than a CHOICE) whose
//     concrete value is only known at runtime. Encoding rules resolve it at
//     runtime from the dynamic value using [Binding.BindDeferred] (when
//     encoding) or [Binding.AllocDeferred] (when decoding), with optional
//     encoding-specific fallbacks. When Schema.Builtin is [asn1.BuiltinOpen],
//     the concrete type supplies its own schema and tags, otherwise it is bound
//     against Schema.
type Binding[C any] struct {
	*typeBinding[C]

	ExplicitTags []asn1.Tag // effective outer EXPLICIT tags, outermost first
	ValueTag     asn1.Tag   // innermost value tag, or 0 for CHOICE and open types
	constraints  *compiledConstraints
}

// IsDeferred reports whether b is a deferred binding (an interface type other
// than a CHOICE) that must be resolved at runtime rather than an immediate
// binding.
func (b Binding[C]) IsDeferred() bool {
	return b.Type.Kind() == reflect.Interface && b.GetChoice == nil
}

// Validate invokes [asn1.Validator.ASN1Validate] on v unless
// [asn1.SkipValidation] is set in opts. If v is a nil pointer or nil
// interface, Validate returns nil.
func (b Binding[C]) Validate(v reflect.Value, opts asn1.Options) error {
	if b.validate == nil {
		return nil
	}
	return b.validate(v, opts)
}

// SchemaValueTag returns the innermost value tag of b.Schema before any
// component or top-level tag overrides, or 0 for CHOICE and open types.
func (b Binding[C]) SchemaValueTag() asn1.Tag {
	return b.defaultValueTag
}

// OuterTag returns the outermost tag of b, or 0 for an untagged CHOICE or open
// type.
func (b Binding[C]) OuterTag() asn1.Tag {
	if len(b.ExplicitTags) > 0 {
		return b.ExplicitTags[0]
	}
	return b.ValueTag
}

// MatchesTag reports whether tag is accepted by b. A tag is accepted if it
// matches [Binding.OuterTag] or it matches the tag of any of the choice
// alternatives of b.
func (b Binding[C]) MatchesTag(tag asn1.Tag) bool {
	if want := b.OuterTag(); want != 0 {
		return tag == want
	}
	matched := false
	walkOuterTags(b.Schema, true, 0, nil, func(t asn1.Tag) bool {
		if t == 0 || t == tag {
			matched = true
			return false
		}
		return true
	})
	return matched
}

// MinOuterTag returns the smallest canonical outermost tag (Rec. ITU-T X.680,
// section 8.6) accepted by b, or 0 for an untagged open type. If
// includeExtensions is false, CHOICE extension alternatives are not considered.
func (b Binding[C]) MinOuterTag(includeExtensions bool) asn1.Tag {
	if tag := b.OuterTag(); tag != 0 {
		return tag
	}
	return minOuterTag(b.Schema, includeExtensions)
}

// minOuterTag returns the smallest canonical outermost tag of s, or 0 for an
// untagged open type. If includeExtensions is false, CHOICE extension
// alternatives are skipped.
func minOuterTag(s *asn1.Schema, includeExtensions bool) asn1.Tag {
	var best asn1.Tag
	walkOuterTags(s, includeExtensions, 0, nil, func(t asn1.Tag) bool {
		if t == 0 {
			best = 0
			return false
		}
		if best == 0 || t < best {
			best = t
		}
		return true
	})
	return best
}

// walkOuterTags visits the possible outermost tags of s, yielding 0 for an
// untagged open type. If includeExtensions is false, CHOICE extension
// alternatives are skipped.
func walkOuterTags(s *asn1.Schema, includeExtensions bool, depth int, seen map[*asn1.Schema]bool, yield func(asn1.Tag) bool) bool {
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
	for i, list := range [2][]asn1.Component{s.Components, s.Extensions} {
		if i == 1 && !includeExtensions {
			break
		}
		for j := range list {
			c := &list[j]
			if tag := c.Tag(); tag != 0 {
				if !yield(tag) {
					return false
				}
				continue
			}
			if !walkOuterTags(c.Schema, includeExtensions, depth+1, seen, yield) {
				return false
			}
		}
	}
	return true
}

// WithOptions returns a [Binding] derived from b with any top-level options
// from opts applied. It returns an error if opts are invalid in ASN.1.
func (b Binding[C]) WithOptions(opts options.TypeOptions) (Binding[C], error) {
	switch c := opts.Constraints.(type) {
	case nil:
	case error:
		return Binding[C]{}, fmt.Errorf("asn1: invalid options: %w", c)
	case asn1.Constraints:
		if err := c.Validate(b.Schema.Builtin); err != nil {
			return Binding[C]{}, fmt.Errorf("asn1: invalid options: %w", err)
		}
		if base := b.Constraints(); base != nil {
			var err error
			if c, err = base.Merge(c); err != nil {
				return Binding[C]{}, fmt.Errorf("asn1: invalid options: %w", err)
			}
		}
		b.constraints = compileConstraints(b.Schema, &c)
	default:
		return Binding[C]{}, fmt.Errorf("asn1: invalid options: invalid constraints type %T", opts.Constraints)
	}
	if opts.Tag == 0 {
		return b, nil
	}
	tag := asn1.Tag(opts.Tag)
	if opts.Explicit {
		explicitTags := make([]asn1.Tag, 1+len(b.ExplicitTags))
		explicitTags[0] = tag
		copy(explicitTags[1:], b.ExplicitTags)
		b.ExplicitTags = explicitTags
		return b, nil
	}
	if len(b.ExplicitTags) == 0 && b.ValueTag == 0 {
		return Binding[C]{}, errors.New("asn1: invalid options: IMPLICIT tag for an untagged CHOICE or open type")
	}
	if len(b.ExplicitTags) == 0 {
		b.ValueTag = tag
		return b, nil
	}
	explicitTags := slices.Clone(b.ExplicitTags)
	explicitTags[0] = tag
	b.ExplicitTags = explicitTags
	return b, nil
}

// Component binds one component of a SEQUENCE, SET, or CHOICE schema to a Go
// struct field.
type Component[C any] struct {
	Binding[C]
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
// copied after first use, and its exported fields must not be modified after
// first use.
type Cache[C any] struct {
	// Codec returns encoding-rule-specific codec data for the dereferenced Go
	// type t and indicates whether it handles encoding, decoding or both. The
	// returned codec value is stored on [Binding.Codec].
	Codec func(t reflect.Type) (codec C, encode, decode bool)

	// IgnoreName allows bare built-in schemas that differ only in
	// [asn1.Schema.Name] to share a cached [Binding]. When true,
	// Binding.Schema.Name can be empty for bare built-in schemas.
	IgnoreName bool

	m sync.Map // cacheKey -> *bindingNode[C]

	// derived maps a Go type to its binding with the derived schema. It saves
	// the schema lookup for the common case.
	derived sync.Map // reflect.Type -> *typeBinding[C]
}

// BindEncode resolves the top-level [Binding] for encoding v with opts.
func (c *Cache[C]) BindEncode(v reflect.Value, opts options.TypeOptions) (Binding[C], error) {
	if !v.IsValid() {
		return Binding[C]{}, &asn1.UnsupportedTypeError{}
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
		return Binding[C]{}, &asn1.UnsupportedTypeError{Type: v.Type(), Err: err}
	}
	return b.WithOptions(opts)
}

// BindDecode resolves the top-level [Binding] and target element for decoding
// into the pointer value v with opts.
func (c *Cache[C]) BindDecode(v reflect.Value, opts options.TypeOptions) (Binding[C], reflect.Value, error) {
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return Binding[C]{}, reflect.Value{}, &asn1.InvalidDecodeError{Value: v}
	}
	elem := v.Elem()
	schema, _ := opts.Schema.(*asn1.Schema)
	b, err := c.BindType(elem.Type(), schema)
	if err != nil {
		return Binding[C]{}, reflect.Value{}, &asn1.InvalidDecodeError{Value: elem, Err: err}
	}
	b, err = b.WithOptions(opts)
	if err != nil {
		return Binding[C]{}, reflect.Value{}, err
	}
	return b, elem, nil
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
	elem, err = elem.WithOptions(opts)
	if err != nil {
		return Binding[C]{}, reflect.Value{}, err
	}
	tb := &typeBinding[C]{Type: target.Type(), Elem: elem}
	if k == reflect.Slice {
		tb.Reset = sliceReset
		tb.Append = sliceAppend
		tb.Finalize = sliceFinalize
	} else {
		tb.Append = arrayAppend
		tb.Finalize = arrayFinalize
	}
	return Binding[C]{typeBinding: tb}, target, nil
}

// BindDeferred binds the dereferenced value v for a deferred binding b and
// returns the resulting [Binding], preserving b's value tag and constraints
// for non-open schemas.
func (b Binding[C]) BindDeferred(v reflect.Value) (Binding[C], error) {
	if !v.IsValid() {
		return Binding[C]{}, errors.New("invalid value")
	}
	return b.bindDeferredType(v.Type())
}

// bindDeferredType binds t for a deferred binding b and returns the resulting
// [Binding], preserving b's value tag and constraints for non-open schemas.
func (b Binding[C]) bindDeferredType(t reflect.Type) (Binding[C], error) {
	if b.Schema.Builtin == asn1.BuiltinOpen {
		return b.cache.BindType(t, nil)
	}
	tb, err := b.cache.bindType(t, b.Schema)
	if err != nil {
		return Binding[C]{}, err
	}
	return Binding[C]{typeBinding: tb, ValueTag: b.ValueTag, constraints: b.constraints}, nil
}

// AllocDeferred prepares a deferred empty-interface target v for decoding
// using the default Go type for b.Schema.Builtin. It preserves b's constraints
// on the returned inner [Binding] and returns a [Target] whose [Target.Commit]
// assigns the decoded value back into v. Non-empty interfaces and schemas
// without a default Go type (including [asn1.BuiltinOpen]) return an error.
func (b Binding[C]) AllocDeferred(v reflect.Value) (Binding[C], Target, error) {
	return b.allocDeferred(v, defaultGoType(b.Schema.Builtin), b.Schema)
}

// AllocOpen prepares a deferred empty-interface target v for decoding an open
// type as Go type t under schema s. It returns a [Target] whose [Target.Commit]
// assigns the decoded value back into v. Non-empty interfaces return an error.
func (b Binding[C]) AllocOpen(v reflect.Value, t reflect.Type, s *asn1.Schema) (Binding[C], Target, error) {
	return b.allocDeferred(v, t, s)
}

// allocDeferred allocates a value of goType bound to s and returns a [Target]
// whose [Target.Commit] assigns the value to the dereferenced empty interface v.
func (b Binding[C]) allocDeferred(v reflect.Value, goType reflect.Type, s *asn1.Schema) (Binding[C], Target, error) {
	dv, err := Alloc(v)
	if err != nil {
		return Binding[C]{}, Target{}, &asn1.InvalidDecodeError{Value: v, Err: err}
	}
	if dv.Type().NumMethod() > 0 || goType == nil {
		return Binding[C]{}, Target{}, &asn1.InvalidDecodeError{Value: dv}
	}
	tb, err := b.cache.bindType(goType, s)
	if err != nil {
		return Binding[C]{}, Target{}, &asn1.InvalidDecodeError{Value: dv, Err: err}
	}
	x := reflect.New(goType).Elem()
	return Binding[C]{typeBinding: tb, constraints: cmp.Or(b.constraints, tb.defaultConstraints)}, Target{Value: x, dst: dv, val: x}, nil
}

// InvokeValuer invokes b.Valuer on dv, dereferences the returned value, and
// binds it to a [Binding] that preserves b's value tag and constraints. It
// enforces the contract of [asn1.Valuer].
func (b Binding[C]) InvokeValuer(dv reflect.Value) (Binding[C], reflect.Value, error) {
	val, err := b.Valuer(dv)
	if err != nil {
		return Binding[C]{}, reflect.Value{}, err
	}
	if val == nil {
		return Binding[C]{}, reflect.Value{}, errors.New("ASN1Value returned nil")
	}
	raw := reflect.ValueOf(val)
	rv, err := Deref(raw)
	if err != nil {
		return Binding[C]{}, reflect.Value{}, err
	}
	dt := derefType(raw.Type())
	inner, err := b.bindDeferredType(dt)
	if err != nil {
		return Binding[C]{}, reflect.Value{}, err
	}
	if inner.Valuer != nil || inner.IsDeferred() {
		return Binding[C]{}, reflect.Value{}, fmt.Errorf("ASN1Value returned non-native type %s", dt)
	}
	return inner, rv, nil
}

// InvokeValueSetter invokes b.ValueSetter on dv with a callback that validates
// and allocates the supplied target pointer, binds it to a [Binding] that
// preserves b's constraints, and calls decode(inner, tdv). It enforces the
// contract of [asn1.ValueSetter].
func (b Binding[C]) InvokeValueSetter(dv reflect.Value, decode func(b Binding[C], tdv reflect.Value) error) error {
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
		inner, err := b.BindDeferred(tdv)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: tdv, Err: err}
		}
		if b.Schema.Builtin != asn1.BuiltinOpen {
			inner.ValueTag = 0
		}
		if inner.ValueSetter != nil || inner.IsDeferred() {
			return &asn1.InvalidDecodeError{Value: tdv, Err: fmt.Errorf("SetASN1Value: decode target %s is a non-native type", tdv.Type())}
		}
		return decode(inner, tdv)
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
func (c *Cache[C]) Bind[T any](s *asn1.Schema) (Binding[C], error) {
	return c.BindType(reflect.TypeFor[T](), s)
}

// BindType returns the cached [Binding] pairing the Go type t with s. If s is
// nil, the schema is derived with [asn1.SchemaForType].
func (c *Cache[C]) BindType(t reflect.Type, s *asn1.Schema) (Binding[C], error) {
	tb, err := c.bindType(t, s)
	if err != nil {
		return Binding[C]{}, err
	}
	return Binding[C]{
		typeBinding:  tb,
		ExplicitTags: tb.defaultExplicitTags,
		ValueTag:     tb.defaultValueTag,
		constraints:  tb.defaultConstraints,
	}, nil
}

// bindType returns the cached [typeBinding] pairing t with s.
func (c *Cache[C]) bindType(t reflect.Type, s *asn1.Schema) (*typeBinding[C], error) {
	if s == nil && t != nil {
		if tb, ok := c.derived.Load(t); ok {
			return tb.(*typeBinding[C]), nil
		}
	}
	return c.bindTypeSlow(t, s)
}

// bindTypeSlow resolves and caches the [typeBinding] for (t, s) when it is not
// found in the derived fast-path cache.
func (c *Cache[C]) bindTypeSlow(t reflect.Type, s *asn1.Schema) (*typeBinding[C], error) {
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
	s = c.canonicalSchema(s)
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
func (c *Cache[C]) canonicalSchema(s *asn1.Schema) *asn1.Schema {
	if (c.IgnoreName || s.Name == "") && len(s.Taggings) == 0 && s.Constraints == nil && s.Elem == nil &&
		len(s.Components) == 0 && len(s.Extensions) == 0 && len(s.Components2) == 0 &&
		!s.Extensible && len(s.NamedNumbers) == 0 && int(s.Builtin) < len(builtinSchemas) &&
		builtinSchemas[s.Builtin].Builtin != 0 {
		return &builtinSchemas[s.Builtin]
	}
	return s
}

// bindingNode holds the cached [typeBinding] for one (Go type, schema) pair.
type bindingNode[C any] struct {
	key cacheKey

	resolved atomic.Bool    // all nodes reachable from binding are bound and valid
	binding  typeBinding[C] // populated once by bind
	deps     []*bindingNode[C]

	bindOnce sync.Once
	err      error
}

// nodeFor returns the cached [bindingNode] for (derefType(t), s), creating it
// if needed.
func (c *Cache[C]) nodeFor(t reflect.Type, s *asn1.Schema) *bindingNode[C] {
	k := cacheKey{typ: derefType(t), schema: c.canonicalSchema(s)}
	if n, ok := c.m.Load(k); ok {
		return n.(*bindingNode[C])
	}
	v, _ := c.m.LoadOrStore(k, &bindingNode[C]{key: k, binding: typeBinding[C]{cache: c}})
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
		n.binding.defaultExplicitTags, n.binding.defaultValueTag = splitTags(nil, n.key.schema)
		n.binding.defaultConstraints = compileConstraints(n.key.schema, n.key.schema.Constraints)
	}
}

// bindingFor returns a [Binding] backed by n with the effective tags and merged
// constraints of comp.
func (n *bindingNode[C]) bindingFor(comp *asn1.Component) Binding[C] {
	explicitTags, valueTag := splitTags(comp.Taggings, comp.Schema)
	raw := comp.Schema.Constraints
	if comp.Constraints != nil {
		if raw == nil {
			raw = comp.Constraints
		} else {
			merged, err := raw.Merge(*comp.Constraints)
			if err != nil {
				panic("binding: invalid pre-validated constraints: " + err.Error())
			}
			raw = &merged
		}
	}
	return Binding[C]{
		typeBinding:  &n.binding,
		ExplicitTags: explicitTags,
		ValueTag:     valueTag,
		constraints:  compileConstraints(comp.Schema, raw),
	}
}

//endregion

//region binding construction

// errCannotBind is returned by new*Binding helpers when t is not a supported
// Go type for the schema's built-in.
var errCannotBind = errors.New("cannot bind")

// newBinding returns the typeBinding for the dereferenced Go type t and ASN.1
// schema s. For composite types, it also returns the dependencies of the
// binding.
func (c *Cache[C]) newBinding(s *asn1.Schema, t reflect.Type) (b typeBinding[C], deps []*bindingNode[C], err error) {
	defer func() {
		if err == nil {
			b.Type = t
			b.Schema = s
		}
	}()
	switch t.Kind() {
	case reflect.Pointer:
		return typeBinding[C]{}, nil, errors.New("the type points to itself")
	case reflect.Interface:
		if s.Builtin == asn1.BuiltinChoice {
			return c.newChoiceInterfaceBinding(s, t)
		}
		return typeBinding[C]{}, nil, nil
	}

	var codec C
	var customEncode, customDecode bool
	if c.Codec != nil {
		codec, customEncode, customDecode = c.Codec(t)
	}

	var valuer func(reflect.Value) (any, error)
	if needAddr, ok := Implements[asn1.Valuer](t); ok {
		valuer = func(v reflect.Value) (any, error) {
			return Receiver(v, needAddr).(asn1.Valuer).ASN1Value()
		}
	}
	var valueSetter func(reflect.Value, func(any) error) error
	if needAddr, ok := Implements[asn1.ValueSetter](t); ok {
		valueSetter = func(v reflect.Value, decode func(target any) error) error {
			return settableReceiver(v, needAddr).(asn1.ValueSetter).SetASN1Value(decode)
		}
	}
	var validate func(reflect.Value, asn1.Options) error
	if needAddr, ok := Implements[asn1.Validator](t); ok {
		validate = func(v reflect.Value, opts asn1.Options) error {
			if options.Test(opts, options.FlagSkipValidation) {
				return nil
			}
			v, err := Deref(v)
			if err != nil {
				return nil //nolint:nilerr // A nil pointer or interface has no value to validate.
			}
			return Receiver(v, needAddr).(asn1.Validator).ASN1Validate()
		}
	}
	hasEncode := valuer != nil || customEncode
	hasDecode := valueSetter != nil || customDecode
	if hasEncode && hasDecode {
		// Both directions are handled by Valuer/ValueSetter or an encoding-rule
		// codec; the Go type does not need to match the schema shape.
		return typeBinding[C]{Codec: codec, Valuer: valuer, ValueSetter: valueSetter, validate: validate}, nil, nil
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
		b, deps = typeBinding[C]{}, nil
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
	b.validate = validate
	return b, deps, nil
}

// newStructBinding creates a [typeBinding] for the Go struct type t and ASN.1
// SEQUENCE or SET schema s, matching struct fields to s.Components,
// s.Extensions, and s.Components2 by order.
func (c *Cache[C]) newStructBinding(s *asn1.Schema, t reflect.Type) (typeBinding[C], []*bindingNode[C], error) {
	if t.Kind() != reflect.Struct {
		return typeBinding[C]{}, nil, errCannotBind
	}
	layout, err := fields.Of[asn1.Tag](t)
	if err != nil {
		return typeBinding[C]{}, nil, err
	}
	total := len(s.Components) + len(s.Extensions) + len(s.Components2)
	if len(layout.Fields) != total {
		return typeBinding[C]{}, nil, fmt.Errorf("struct %s has %d fields, schema %s has %d components", t, len(layout.Fields), s.Builtin, total)
	}
	if total == 0 {
		return typeBinding[C]{}, nil, nil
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

			compBinding := childNode.bindingFor(sc)

			var defaultVal Value
			hasDefault := sc.Default != nil
			if hasDefault {
				if !isScalarBuiltin(sc.Schema.Builtin) {
					return typeBinding[C]{}, nil, fmt.Errorf("component %s: default values are not supported for %s", sc.Name, sc.Schema.Builtin)
				}
				rv := reflect.ValueOf(sc.Default)
				db, err := c.BindType(rv.Type(), sc.Schema)
				if err != nil {
					return typeBinding[C]{}, nil, fmt.Errorf("component %s: invalid default: %w", sc.Name, err)
				}
				if defaultVal, err = db.readScalar(rv); err != nil {
					return typeBinding[C]{}, nil, fmt.Errorf("component %s: invalid default: %w", sc.Name, err)
				}
				if err := compBinding.ValidateValue(defaultVal); err != nil {
					return typeBinding[C]{}, nil, fmt.Errorf("component %s: invalid default: %w", sc.Name, err)
				}
				defaultVal = defaultVal.Clone()
			}

			var presentFn func(reflect.Value) (bool, error)
			switch {
			case hasDefault:
				schema := sc.Schema
				presentFn = func(v reflect.Value) (bool, error) {
					fv, err := fields.Lookup(v, vf, false)
					if err != nil || !fv.IsValid() {
						return false, err
					}
					val, err := compBinding.readScalar(fv)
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
					return compBinding.writeScalar(fv, defaultVal.Clone())
				}
			}

			components[i] = Component[C]{
				Binding:    compBinding,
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
	if s.Builtin == asn1.BuiltinSet {
		var root []Component[C]
		if len(s.Components2) == 0 {
			root = components[:extStart:extStart]
		} else {
			root = make([]Component[C], 0, len(s.Components)+len(s.Components2))
			root = append(root, components[:extStart]...)
			root = append(root, components[extEnd:total]...)
		}
		slices.SortFunc(root, func(a, b Component[C]) int {
			ta, tb := a.Schema.Tag(), b.Schema.Tag()
			if ta == 0 {
				ta = minOuterTag(a.Schema.Schema, false)
			}
			if tb == 0 {
				tb = minOuterTag(b.Schema.Schema, false)
			}
			return cmp.Compare(ta, tb)
		})
		return typeBinding[C]{
			Components: root,
			Extensions: components[extStart:extEnd:extEnd],
		}, deps, nil
	}
	return typeBinding[C]{
		Components:  components[:extStart:extStart],
		Extensions:  components[extStart:extEnd:extEnd],
		Components2: components[extEnd:total:total],
	}, deps, nil
}

// newChoiceStructBinding creates a [typeBinding] for a Go struct type t and
// ASN.1 CHOICE schema s. Each struct field corresponds to one alternative in
// s.Components or s.Extensions and must have a nilable type.
func (c *Cache[C]) newChoiceStructBinding(s *asn1.Schema, t reflect.Type) (typeBinding[C], []*bindingNode[C], error) {
	if t.Kind() != reflect.Struct {
		return typeBinding[C]{}, nil, errCannotBind
	}
	layout, err := fields.Of[asn1.Tag](t)
	if err != nil {
		return typeBinding[C]{}, nil, err
	}
	total := len(s.Components) + len(s.Extensions)
	if len(layout.Fields) != total {
		return typeBinding[C]{}, nil, fmt.Errorf("struct %s has %d fields, CHOICE schema has %d alternatives", t, len(layout.Fields), total)
	}
	components := make([]Component[C], total)
	deps := make([]*bindingNode[C], total)
	i := 0
	for _, list := range [2][]asn1.Component{s.Components, s.Extensions} {
		for j := range list {
			sc := &list[j]
			vf := &layout.Fields[i]
			if vf.Group > 0 {
				return typeBinding[C]{}, nil, fmt.Errorf("CHOICE alternative %s cannot use an extension group", vf.Name)
			}
			if !isNilable(vf.Type.Kind()) {
				return typeBinding[C]{}, nil, fmt.Errorf("CHOICE alternative %s of type %s must be nilable", vf.Name, vf.Type)
			}
			childNode := c.nodeFor(vf.Type, sc.Schema)
			deps[i] = childNode
			components[i] = Component[C]{
				Binding: childNode.bindingFor(sc),
				Schema:  sc,
				field:   vf,
			}
			i++
		}
	}
	return typeBinding[C]{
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
		AllocChoice: func(v reflect.Value, comp *Component[C]) (Target, error) {
			dv, err := Alloc(v)
			if err != nil {
				return Target{}, &asn1.InvalidDecodeError{Value: v, Err: err}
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
				return Target{}, &asn1.InvalidDecodeError{Value: dv, Err: err}
			}
			return Target{Value: fv}, nil
		},
	}, deps, nil
}

// newChoiceInterfaceBinding creates a [typeBinding] for a CHOICE interface type
// t. If t does not have a CHOICE marker method, it returns a deferred binding
// to bind the dynamic value in the interface.
func (c *Cache[C]) newChoiceInterfaceBinding(s *asn1.Schema, t reflect.Type) (typeBinding[C], []*bindingNode[C], error) {
	if t.Kind() != reflect.Interface {
		return typeBinding[C]{}, nil, errCannotBind
	}
	alts, err := fields.FindChoiceStruct(t)
	if err != nil || alts == nil {
		return typeBinding[C]{}, nil, err
	}
	layout, err := fields.Of[asn1.Tag](alts)
	if err != nil {
		return typeBinding[C]{}, nil, err
	}
	total := len(s.Components) + len(s.Extensions)
	if len(layout.Fields) != total {
		return typeBinding[C]{}, nil, fmt.Errorf("CHOICE struct %s has %d fields, schema has %d alternatives", alts, len(layout.Fields), total)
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
				return typeBinding[C]{}, nil, fmt.Errorf("CHOICE alternative %s cannot use an extension group", vf.Name)
			}
			base := derefType(vf.Type)
			if base.Kind() == reflect.Interface {
				// We cannot represent a choice option as an interface, because interface values don't exist
				return typeBinding[C]{}, nil, fmt.Errorf("CHOICE interface %s alternative %s cannot be interface type %s", t, sc.Name, base)
			}
			if _, dup := byType[base]; dup {
				// Valid for ASN.1 CHOICE, but same-type options cannot be distinguished in Go.
				return typeBinding[C]{}, nil, fmt.Errorf("CHOICE interface %s has duplicate alternative type %s", t, base)
			}
			var usePtr bool
			switch {
			case base.Implements(t):
			case reflect.PointerTo(base).Implements(t):
				usePtr = true
			default:
				return typeBinding[C]{}, nil, fmt.Errorf("CHOICE alternative %s (%s) does not implement %s", sc.Name, base, t)
			}
			childNode := c.nodeFor(base, sc.Schema)
			deps[i] = childNode
			components[i] = Component[C]{
				Binding: childNode.bindingFor(sc),
				Schema:  sc,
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
	return typeBinding[C]{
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
		AllocChoice: func(v reflect.Value, comp *Component[C]) (Target, error) {
			dv, err := Alloc(v)
			if err != nil {
				return Target{}, &asn1.InvalidDecodeError{Value: v, Err: err}
			}
			ptr := reflect.New(comp.Type)
			val := ptr.Elem()
			if ptrAlts[comp] {
				val = ptr
			}
			return Target{Value: ptr.Elem(), dst: dv, val: val}, nil
		},
	}, deps, nil
}

// newListBinding creates a [typeBinding] for a slice, array, or iter.Seq type t
// and ASN.1 SEQUENCE OF or SET OF schema s.
func (c *Cache[C]) newListBinding(s *asn1.Schema, t reflect.Type) (typeBinding[C], []*bindingNode[C], error) {
	switch t.Kind() {
	case reflect.Slice:
		elemNode := c.nodeFor(t.Elem(), s.Elem.Schema)
		b := typeBinding[C]{
			Elem:     elemNode.bindingFor(s.Elem),
			Len:      reflect.Value.Len,
			Index:    reflect.Value.Index,
			Reset:    sliceReset,
			Append:   sliceAppend,
			Finalize: sliceFinalize,
		}
		return b, []*bindingNode[C]{elemNode}, nil

	case reflect.Array:
		elemNode := c.nodeFor(t.Elem(), s.Elem.Schema)
		b := typeBinding[C]{
			Elem:     elemNode.bindingFor(s.Elem),
			Len:      reflect.Value.Len,
			Index:    reflect.Value.Index,
			Append:   arrayAppend,
			Finalize: arrayFinalize,
		}
		return b, []*bindingNode[C]{elemNode}, nil

	case reflect.Func:
		if t.CanSeq() && t.In(0).NumIn() == 1 {
			elemNode := c.nodeFor(t.In(0).In(0), s.Elem.Schema)
			b := typeBinding[C]{
				Elem: elemNode.bindingFor(s.Elem),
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
	return typeBinding[C]{}, nil, errCannotBind
}

// sliceReset resets a non-nil slice v to length 0 so its backing array can be
// reused. Nil slices are left nil until [sliceAppend] or [sliceFinalize].
func sliceReset(v reflect.Value) {
	if !v.IsNil() {
		v.SetLen(0)
	}
}

// sliceAppend grows the slice v to include index and returns its zeroed slot.
func sliceAppend(v reflect.Value, index int) (reflect.Value, error) {
	if index >= v.Cap() {
		n := index - v.Len() + 1
		if v.Cap() == 0 {
			n = max(n, 4)
		}
		v.Grow(n)
	}
	v.SetLen(index + 1)
	elem := v.Index(index)
	elem.SetZero()
	return elem, nil
}

// sliceFinalize ensures an empty decoded slice is non-nil.
func sliceFinalize(v reflect.Value, count int) error {
	if count == 0 && v.IsNil() {
		v.Set(reflect.MakeSlice(v.Type(), 0, 0))
	}
	return nil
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
