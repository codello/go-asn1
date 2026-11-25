// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"encoding"
	"reflect"
	"sync"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
)

// makeEncoder walks down v through pointers and interfaces and returns the
// marshal function for the value that it finds. If v is to be omitted, the
// function is nil.
func makeEncoder(v reflect.Value, params internal.FieldParameters) (marshalFunc, reflect.Value, error) {
	if !v.IsValid() {
		return nil, v, &UnsupportedTypeError{}
	}
	// If v is a named type and is addressable, start with its address, so that if
	// the type has pointer methods, we find them.
	if v.Kind() != reflect.Pointer && v.Type().Name() != "" && v.CanAddr() {
		v = v.Addr()
	}
	for (v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer) && !v.IsNil() {
		if v.Kind() == reflect.Pointer {
			// For a pointer type, only Marshaler and encoding.BinaryMarshaler
			// provide a codec.
			if c := codecFor(v.Type()); c != nil {
				return c.marshal, v, nil
			}
			// Prevent infinite loop if v is an interface pointing to its own address:
			//     var v interface{}
			//     v = &v
			if v.Elem().Kind() == reflect.Interface && v.Elem().Elem() == v {
				return nil, v, &UnsupportedTypeError{Type: v.Elem().Type(), msg: "cannot encode self-referential value"}
			}
		}
		v = v.Elem()
	}

	var c *codec
	if v.Kind() != reflect.Interface && v.Kind() != reflect.Pointer {
		c = codecFor(v.Type())
	}
	if params.OmitZero || params.Nullable {
		if c == nil || (c.isZero != nil && c.isZero(v)) || (c.isZero == nil && v.IsZero()) {
			if params.OmitZero {
				return nil, v, nil
			}
			return nullCodec.marshal, v, nil
		}
	}
	if c == nil {
		return nil, v, &UnsupportedTypeError{Type: v.Type()}
	}
	return c.marshal, v, nil
}

//region type codec

// marshalFunc adds the data value for v to p. If tag is not zero, it replaces
// the tag of the data value.
type marshalFunc func(p *encodePlan, v reflect.Value, tag asn1.Tag) error

// A codec encodes values of one Go type as one ASN.1 type. Codecs are cached
// per [reflect.Type].
type codec struct {
	marshal marshalFunc

	// isZero reports whether v is zero. If isZero is nil, [reflect.Value.IsZero]
	// decides.
	isZero func(v reflect.Value) bool
}

type zeroer interface{ IsZero() bool }

var (
	marshalerType       = reflect.TypeFor[Marshaler]()
	binaryMarshalerType = reflect.TypeFor[encoding.BinaryMarshaler]()
	zeroerType          = reflect.TypeFor[zeroer]()
)

// nullCodec is the codec for nil values and zero values that are encoded as
// NULL.
var nullCodec = makeNullCodec()

// codecCache maps types to their *codec.
var codecCache sync.Map

// codecFor returns the codec for values of type t, or nil if t is not
// supported.
func codecFor(t reflect.Type) *codec {
	if c, ok := codecCache.Load(t); ok {
		return c.(*codec)
	}
	var c *codec
	switch {
	case t.Implements(marshalerType):
		c = makeMarshalerCodec()
	case t.Implements(binaryMarshalerType):
		c = makeBinaryMarshalerCodec()
	default:
		c = builtinCodec(t)
	}
	if c != nil && t.Implements(zeroerType) {
		c.isZero = func(v reflect.Value) bool { return v.Interface().(zeroer).IsZero() }
	}
	actual, _ := codecCache.LoadOrStore(t, c)
	return actual.(*codec)
}

//endregion

// valueOf returns the value of v as a T. The underlying type of v must be the
// underlying type of T. This is effectively equal t o v.Interface().(T), but it
// avoids an allocation if v is addressable.
func valueOf[T any](v reflect.Value) T {
	if v.CanAddr() {
		return *(*T)(v.Addr().UnsafePointer())
	}
	if x, ok := v.Interface().(T); ok {
		return x
	}
	// The type of v is a different named type, so a copy is needed.
	return *pointerTo[T](v)
}

// pointerTo returns a pointer to the value of v as a T. If v is not
// addressable, the pointer points to a copy. The underlying type of v must be
// the underlying type of T.
func pointerTo[T any](v reflect.Value) *T {
	if !v.CanAddr() {
		c := reflect.New(v.Type()).Elem()
		c.Set(v)
		v = c
	}
	return (*T)(v.Addr().UnsafePointer())
}
