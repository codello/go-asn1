// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"cmp"
	"encoding"
	"errors"
	"fmt"
	"reflect"
	"sync"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/fields"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

// matchTag returns a match function that accepts only data values with tag t.
func matchTag(t asn1.Tag) func(reflect.Value, asn1.Tag) bool {
	return func(_ reflect.Value, tag asn1.Tag) bool { return tag == t }
}

//region type codec

// marshalFunc adds the data value for v to p. If tag is not zero, it replaces
// the tag of the data value.
type marshalFunc func(p *encodePlan, v reflect.Value, tag asn1.Tag) error

// unmarshalFunc decodes the next data value of d into v. v must be settable.
type unmarshalFunc func(d *tlv.Decoder, v reflect.Value) error

// A codec encodes and decodes values of one Go type as one ASN.1 type. Codecs
// are cached per [reflect.Type]. If a Go type cannot be encoded or decoded, the
// marshal or unmarshal function returns an error.
type codec struct {
	marshal   marshalFunc
	unmarshal unmarshalFunc

	// match reports whether a data value with the tag matches v. If match is
	// nil, all data values match.
	match func(v reflect.Value, tag asn1.Tag) bool

	// isZero reports whether v is zero.
	isZero func(v reflect.Value) bool
}

// matches reports whether a data value with the tag can be decoded into v with
// params. c must be the codec for the type of v.
func (c *codec) matches(v reflect.Value, params fieldParameters, tag asn1.Tag) bool {
	switch {
	case params.Tag != 0:
		return tag == params.Tag
	case params.Nullable && tag == asn1.TagNull:
		return true
	}
	return c.match == nil || c.match(v, tag)
}

type zeroer interface{ IsZero() bool }

var (
	marshalerType         = reflect.TypeFor[Marshaler]()
	unmarshalerType       = reflect.TypeFor[Unmarshaler]()
	matcherType           = reflect.TypeFor[Matcher]()
	binaryMarshalerType   = reflect.TypeFor[encoding.BinaryMarshaler]()
	binaryUnmarshalerType = reflect.TypeFor[encoding.BinaryUnmarshaler]()
	zeroerType            = reflect.TypeFor[zeroer]()
)

// nullCodec is the codec for nil values and zero values that are encoded as
// NULL.
var nullCodec = makeNullCodec()

// codecCache maps types to their *codec.
var codecCache sync.Map

// codecFor returns the codec for values of type t.
//
// The methods of t and *t take precedence over the built-in codecs in this
// order: [Marshaler] and [Unmarshaler], known types of the asn1 package and
// this package, [encoding.BinaryMarshaler] and [encoding.BinaryUnmarshaler],
// types selected by their kind.
func codecFor(t reflect.Type) *codec {
	if c, ok := codecCache.Load(t); ok {
		return c.(*codec)
	}
	var c *codec
	switch t.Kind() {
	case reflect.Pointer:
		c = makePointerCodec(t)
	case reflect.Interface:
		c = makeInterfaceCodec(t)
	default:
		c = makeKnownTypeCodec(t)
		if c == nil {
			c = makeKindCodec(t)
			c = makeBinaryCodec(t, c)
		}
		c = makeMethodCodec(t, c)
		if c.marshal == nil {
			c.marshal = func(*encodePlan, reflect.Value, asn1.Tag) error {
				return &UnsupportedTypeError{Type: t}
			}
		}
		if c.unmarshal == nil {
			c.unmarshal = func(_ *tlv.Decoder, v reflect.Value) error {
				return &InvalidDecodeError{Value: v}
			}
		}
		if c.isZero == nil {
			c.isZero = reflect.Value.IsZero
		}
	}
	actual, _ := codecCache.LoadOrStore(t, c)
	return actual.(*codec)
}

// makePointerCodec returns the codec for the pointer type t. It uses the codec
// of the element type. A nil pointer cannot be encoded. Decoding allocates a
// new value for a nil pointer. A pointer is zero if it is nil, or if the
// element type has an IsZero method that reports true.
func makePointerCodec(t reflect.Type) *codec {
	// The element codec is resolved on first use, so that recursive types do
	// not recurse in codecFor.
	elem := sync.OnceValue(func() *codec { return codecFor(t.Elem()) })
	// A pointer to an interface can refer to itself:
	//     var v any
	//     v = &v
	selfRef := func(v reflect.Value) bool {
		return t.Elem().Kind() == reflect.Interface && v.Elem().Elem() == v
	}
	_, hasIsZero := implements(t.Elem(), zeroerType)
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			if v.IsNil() {
				return &EncodeError{v, errors.New("nil pointer")}
			}
			if selfRef(v) {
				return &UnsupportedTypeError{Type: t.Elem(), msg: "cannot encode self-referential value"}
			}
			return elem().marshal(p, v.Elem(), tag)
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			if v.IsNil() {
				v.Set(reflect.New(t.Elem()))
			} else if selfRef(v) {
				// Decode as if the interface was nil.
				return unmarshalAny(d, v.Elem())
			}
			return elem().unmarshal(d, v.Elem())
		},
		match: func(v reflect.Value, tag asn1.Tag) bool {
			c := elem()
			switch {
			case c.match == nil:
				return true
			case v.IsNil():
				return c.match(reflect.Zero(t.Elem()), tag)
			case selfRef(v):
				// unmarshalAny accepts all tags.
				return true
			}
			return c.match(v.Elem(), tag)
		},
		isZero: func(v reflect.Value) bool {
			return v.IsNil() || hasIsZero && elem().isZero(v.Elem())
		},
	}
}

// makeInterfaceCodec returns the codec for the interface type t. It uses the
// codec of the dynamic type. A nil interface cannot be encoded. Decoding into a
// nil empty interface selects the Go type by the tag. Decoding into a non-nil
// interface keeps the dynamic type. An interface is zero if it is nil.
func makeInterfaceCodec(t reflect.Type) *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			if v.IsNil() {
				return &EncodeError{v, errors.New("nil interface")}
			}
			return codecFor(v.Elem().Type()).marshal(p, v.Elem(), tag)
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			if v.IsNil() {
				if t.NumMethod() == 0 {
					return unmarshalAny(d, v)
				}
				return &InvalidDecodeError{Value: v}
			}
			e := v.Elem()
			if e.Kind() == reflect.Pointer && !e.IsNil() {
				// The pointer does not change. A pointer can refer to v itself.
				return codecFor(e.Type()).unmarshal(d, e)
			}
			// The value of an interface is not addressable, so decode into a
			// copy.
			e = addressable(e)
			err := codecFor(e.Type()).unmarshal(d, e)
			v.Set(e)
			return err
		},
		match: func(v reflect.Value, tag asn1.Tag) bool {
			if v.IsNil() {
				// unmarshalAny accepts all tags. Otherwise, unmarshal reports
				// the error.
				return true
			}
			c := codecFor(v.Elem().Type())
			return c.match == nil || c.match(v.Elem(), tag)
		},
		isZero: func(v reflect.Value) bool { return v.IsNil() },
	}
}

// makeMethodCodec returns c with the functions replaced that the methods of t
// or *t provide. c can be nil.
func makeMethodCodec(t reflect.Type, c *codec) *codec {
	if c == nil {
		c = new(codec)
	}
	if needAddr, ok := implements(t, marshalerType); ok {
		c.marshal = func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			h, w, err := receiver(v, needAddr).(Marshaler).MarshalBER(p.opts)
			if err != nil {
				if _, ok := errors.AsType[*EncodeError](err); !ok {
					err = &EncodeError{v, err}
				}
				return err
			}
			h.Tag = cmp.Or(tag, h.Tag)
			switch {
			case h.Tag == 0:
				return &EncodeError{v, errors.New("missing class or tag")}
			case !h.Constructed && h.Length == tlv.LengthIndefinite:
				return &EncodeError{v, errors.New("primitive, indefinite length encoding")}
			case w == nil:
				return &EncodeError{v, errors.New("nil DataValue")}
			}
			p.values = append(p.values, planEntry{h: h, dv: w})
			return nil
		}
	}
	if needAddr, ok := implements(t, unmarshalerType); ok {
		name := t.String()
		if needAddr {
			name = "*" + name
		}
		c.unmarshal = func(d *tlv.Decoder, v reflect.Value) error {
			depth := d.StackDepth()
			_, count := d.StackIndex(depth)
			if err := receiver(v, needAddr).(Unmarshaler).UnmarshalBER(d); err != nil {
				return err
			}
			// Exactly one data value must have been read completely.
			single := tlvinternal.FinishPrimitive(d) == nil && d.StackDepth() == depth
			if single {
				_, n := d.StackIndex(depth)
				single = n == count+1
			}
			if !single {
				return fmt.Errorf("ber: %s.UnmarshalBER: must read exactly one data value", name)
			}
			return nil
		}
		c.match = nil
	}
	if needAddr, ok := implements(t, matcherType); ok {
		c.match = func(v reflect.Value, tag asn1.Tag) bool {
			return receiver(v, needAddr).(Matcher).MatchBER(tag)
		}
	}
	if needAddr, ok := implements(t, zeroerType); ok {
		c.isZero = func(v reflect.Value) bool {
			return receiver(v, needAddr).(zeroer).IsZero()
		}
	}
	return c
}

//endregion

//region helpers

// implements reports whether t or *t implements iface. needAddr reports whether
// only *t implements iface.
func implements(t, iface reflect.Type) (needAddr, ok bool) {
	switch {
	case t.Implements(iface):
		return false, true
	case reflect.PointerTo(t).Implements(iface):
		return true, true
	}
	return false, false
}

// receiver returns the receiver for a method of v. If needAddr is true, the
// receiver is a pointer to v, or to a copy of v if v is not addressable.
func receiver(v reflect.Value, needAddr bool) any {
	if needAddr {
		return addressable(v).Addr().Interface()
	}
	return v.Interface()
}

// valueOf returns the value of v as a T. The underlying type of v must be the
// underlying type of T. This is effectively equal to v.Interface().(T), but it
// avoids an allocation if v is addressable.
func valueOf[T any](v reflect.Value) T {
	if v.CanAddr() {
		return *(*T)(v.Addr().UnsafePointer())
	}
	if x, ok := reflect.TypeAssert[T](v); ok {
		return x
	}
	// The type of v is a different named type, so a copy is needed.
	return *pointerTo[T](v)
}

// pointerTo returns a pointer to the value of v as a T. If v is not
// addressable, the pointer points to a copy. The underlying type of v must be
// the underlying type of T.
func pointerTo[T any](v reflect.Value) *T {
	return (*T)(addressable(v).Addr().UnsafePointer())
}

// addressable returns v if it is addressable. Otherwise, it returns an
// addressable copy of v.
func addressable(v reflect.Value) reflect.Value {
	if v.CanAddr() {
		return v
	}
	c := reflect.New(v.Type()).Elem()
	c.Set(v)
	return c
}

// ensureFieldByIndex returns the nested field of the struct v with the index sequence
// index. It sets nil embedded or inline struct pointers to new values.
func ensureFieldByIndex(v reflect.Value, index []int) (reflect.Value, error) {
	for i, x := range index {
		if i > 0 && v.Kind() == reflect.Pointer {
			if v.IsNil() {
				if !v.CanSet() {
					return reflect.Value{}, &InvalidDecodeError{Value: v,
						msg: "cannot set embedded pointer to unexported struct type " + v.Type().Elem().String()}
				}
				v.Set(reflect.New(v.Type().Elem()))
			}
			v = v.Elem()
		}
		v = v.Field(x)
	}
	return v, nil
}

//endregion

// fieldParameters is the parsed representation of the asn1 struct tag of a
// struct field.
type fieldParameters = fields.Parameters[asn1.Tag]

// structField is a struct field that holds an ASN.1 data value, an extension
// marker, or an extension addition group.
type structField = fields.Field[asn1.Tag]

var extensibleType = reflect.TypeFor[asn1.Extensible]()

// structFields returns the fields of the struct type t.
func structFields(t reflect.Type) ([]structField, error) {
	return fields.Struct[asn1.Tag](t)
}

// newFieldParameters returns the parameters that the [options.TypeOption]
// values in opts give. It ignores other options. newFieldParameters returns an
// error if the parameters are invalid.
func newFieldParameters[O options.Option](opts ...O) (fieldParameters, error) {
	v := options.NewTypeOptions(opts...)
	p := fieldParameters{Tag: asn1.Tag(v.Tag), Explicit: v.Explicit, Nullable: v.Nullable}
	return p, p.Validate()
}
