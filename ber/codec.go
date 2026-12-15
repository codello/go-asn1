// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

// berCodec holds BER-specific encode/decode hooks for [Marshaler],
// [Unmarshaler], [RawValue], and [Flag].
type berCodec struct {
	marshal   func(p *encodePlan, b *binding.Binding[*berCodec], v reflect.Value, tag asn1.Tag) error
	unmarshal func(d *tlv.Decoder, v reflect.Value) error
	isFlag    bool // true for Flag, which also accepts an empty EXPLICIT tag
}

// bindings caches [binding.Binding] graphs for BER encoding and decoding.
var bindings = binding.Cache[*berCodec]{Codec: makeCustomCodec}

var (
	// flagCodec is the [berCodec] for [Flag].
	flagCodec = &berCodec{
		marshal: func(_ *encodePlan, _ *binding.Binding[*berCodec], v reflect.Value, _ asn1.Tag) error {
			return &EncodeError{v, errors.New("type Flag cannot be encoded")}
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			if _, _, err := d.ReadHeader(); err != nil {
				return err
			}
			v.SetBool(true)
			return d.Skip()
		},
		isFlag: true,
	}
	// rawValueCodec is the [berCodec] for [RawValue].
	rawValueCodec = &berCodec{
		marshal: func(p *encodePlan, _ *binding.Binding[*berCodec], v reflect.Value, tag asn1.Tag) error {
			rv := valueOf[RawValue](v)
			var h tlv.Header
			var err error
			h.Tag, h.Constructed, h.Length, err = tlvinternal.ValidateRawValue(rv, p.opts)
			if err != nil {
				return &EncodeError{v, err}
			}
			if tag != 0 && tag != h.Tag {
				return &EncodeError{v, fmt.Errorf("tag %s differs from IMPLICIT tag %s", h.Tag, tag)}
			}
			p.values = append(p.values, planEntry{h: h, data: rv, raw: true})
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			_, r, err := d.ReadRawValue()
			if err != nil {
				return err
			}
			rv := pointerTo[RawValue](v)
			b, err := r.AppendTo((*rv)[:0])
			if err != nil {
				return err
			}
			*rv = b
			return nil
		},
	}
)

// makeCustomCodec is the [binding.Cache.Codec] hook for BER. It detects
// [RawValue], [Flag], [Marshaler], and [Unmarshaler] on the dereferenced type
// t.
func makeCustomCodec(t reflect.Type) (codec *berCodec, encode, decode bool) {
	switch t {
	case reflect.TypeFor[Flag]():
		return flagCodec, true, true
	case reflect.TypeFor[RawValue]():
		return rawValueCodec, true, true
	}
	var c berCodec
	if needAddr, ok := implements[Marshaler](t); ok {
		c.marshal = makeMarshalerFunc(needAddr)
		encode = true
	}
	if needAddr, ok := implements[Unmarshaler](t); ok {
		c.unmarshal = makeUnmarshalerFunc(t, needAddr)
		decode = true
	}
	if !encode && !decode {
		return nil, false, false
	}
	return new(c), encode, decode
}

// makeMarshalerFunc returns the marshal hook for a type implementing
// [Marshaler].
func makeMarshalerFunc(needAddr bool) func(p *encodePlan, b *binding.Binding[*berCodec], v reflect.Value, tag asn1.Tag) error {
	return func(p *encodePlan, b *binding.Binding[*berCodec], v reflect.Value, tag asn1.Tag) error {
		h, w, err := receiver(v, needAddr).(Marshaler).MarshalBER(p.opts)
		if err != nil {
			if _, ok := errors.AsType[*EncodeError](err); !ok {
				err = &EncodeError{v, err}
			}
			return err
		}
		switch {
		case h.Tag == 0:
			return &EncodeError{v, errors.New("missing class or tag")}
		case !h.Constructed && h.Length == tlv.LengthIndefinite:
			return &EncodeError{v, errors.New("primitive, indefinite length encoding")}
		case w == nil:
			return &EncodeError{v, errors.New("nil DataValue")}
		}
		if base := b.Schema.Builtin.Tag(); base != 0 {
			if want := b.DefaultUse().ValueTag; h.Tag != base && h.Tag != want {
				return &EncodeError{v, fmt.Errorf("tag %s does not match schema tag %s", h.Tag, want)}
			}
		}
		h.Tag = cmp.Or(tag, h.Tag)
		p.values = append(p.values, planEntry{h: h, dv: w})
		return nil
	}
}

// makeUnmarshalerFunc returns the unmarshal hook for a type implementing
// [Unmarshaler].
func makeUnmarshalerFunc(t reflect.Type, needAddr bool) func(d *tlv.Decoder, v reflect.Value) error {
	name := t.String()
	if needAddr {
		name = "*" + name
	}
	return func(d *tlv.Decoder, v reflect.Value) error {
		depth := d.StackDepth()
		_, count := d.StackIndex(depth)
		if err := receiver(v, needAddr).(Unmarshaler).UnmarshalBER(d); err != nil {
			return err
		}
		// Exactly one data value must have been read completely.
		if err := tlvinternal.FinishPrimitive(d); err != nil {
			return fmt.Errorf("ber: %s.UnmarshalBER: %w", name, err)
		}
		if d.StackDepth() > depth {
			return fmt.Errorf("ber: %s.UnmarshalBER: unclosed constructed data value (missing EndOfContents)", name)
		}
		if d.StackDepth() != depth {
			return fmt.Errorf("ber: %s.UnmarshalBER: must read exactly one data value", name)
		}
		if _, n := d.StackIndex(depth); n != count+1 {
			return fmt.Errorf("ber: %s.UnmarshalBER: must read exactly one data value", name)
		}
		return nil
	}
}

//region reflection helpers

// implements reports whether t or *t implements the interface I. needAddr
// reports whether only *t implements I.
func implements[I any](t reflect.Type) (needAddr, ok bool) {
	iface := reflect.TypeFor[I]()
	switch {
	case t.Implements(iface):
		return false, true
	case reflect.PointerTo(t).Implements(iface):
		return true, true
	}
	return false, false
}

// receiver returns the receiver for a method of v. If v is an addressable
// concrete value, it returns a pointer to v to avoid boxing a copy onto the
// heap. If needAddr is true and v is not addressable, it returns a pointer to a
// copy of v.
func receiver(v reflect.Value, needAddr bool) any {
	if v.CanAddr() && v.Kind() != reflect.Interface && v.Kind() != reflect.Pointer {
		return v.Addr().Interface()
	}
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
	return *pointerTo[T](v)
}

// pointerTo returns a pointer to the value of v as a T. If v is not
// addressable, the pointer points to a copy.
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

//endregion
