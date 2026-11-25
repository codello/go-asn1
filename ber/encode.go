// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"reflect"
	"strings"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

// Marshaler is the interface implemented by types that can encode themselves
// into BER. Encoding has two steps, because the headers of all data values are
// needed before the first byte is written. MarshalBER returns the header of the
// data value and a [Writer]. Later, the Writer writes the data value.
//
// The length in the header indicates the length of the contents. A constructed
// data value can use [tlv.LengthIndefinite] if the length is not known.
type Marshaler interface {
	MarshalBER() (tlv.Header, Writer, error)
}

// Writer writes a data value whose header was returned by [Marshaler.MarshalBER].
//
// WriteBER must write exactly one data value to e, including its header and, for a
// constructed data value, the end-of-contents. The header of the data value
// must be exactly h. This is the header from MarshalBER, with an IMPLICIT tag
// if one is used.
type Writer interface {
	WriteBER(e *tlv.Encoder, h tlv.Header) error
}

// WriterFunc is an adapter that lets an ordinary function be used as a
// [Writer].
type WriterFunc func(e *tlv.Encoder, h tlv.Header) error

// WriteBER calls f(e, h).
func (f WriterFunc) WriteBER(e *tlv.Encoder, h tlv.Header) error {
	return f(e, h)
}

//region error types

// UnsupportedTypeError indicates that a value was passed to Marshal or an
// Encode function that cannot be encoded to BER.
type UnsupportedTypeError struct {
	Type reflect.Type
	msg  string
}

func (e *UnsupportedTypeError) Error() string {
	if e.msg != "" {
		return "ber: " + e.msg
	}
	if e.Type == nil {
		return "ber: cannot encode or marshal nil value"
	}
	if e.Type.Kind() == reflect.Pointer {
		return "ber: cannot encode nil pointer of type: " + e.Type.String()
	} else if e.Type.Kind() == reflect.Interface {
		return "ber: cannot encode nil interface of type: " + e.Type.String()
	}
	return "ber: cannot encode value of type " + e.Type.String() + ": unsupported Go type"
}

// EncodeError indicates that a value failed validation during encoding. Errors
// returned from a [Marshaler] are wrapped in an EncodeError.
type EncodeError struct {
	Value reflect.Value
	Err   error
}

func (e *EncodeError) Error() string {
	var s strings.Builder
	s.WriteString("ber: encode error")
	if e.Value.IsValid() {
		s.WriteString(" for ")
		s.WriteString(e.Value.Type().String())
	}
	s.WriteString(": ")
	s.WriteString(e.Err.Error())
	return s.String()
}

func (e *EncodeError) Unwrap() error {
	return e.Err
}

//endregion

//region codecs for structured types

// makeMarshalerCodec returns the codec for values that implement [Marshaler].
func makeMarshalerCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			h, w, err := v.Interface().(Marshaler).MarshalBER()
			if err != nil {
				if !errors.As(err, new(*EncodeError)) {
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
				return &EncodeError{v, errors.New("nil Writer")}
			}
			p.values = append(p.values, dataValue{h: h, w: w})
			return nil
		},
	}
}

// makeSequenceCodec returns the codec for slices and arrays as SEQUENCE OF.
func makeSequenceCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			p.beginConstructed(cmp.Or(tag, asn1.TagSequence))
			defer p.endConstructed()
			for j := range v.Len() {
				if err := p.addValue(v.Index(j), internal.FieldParameters{}); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

// makeStructCodec returns the codec for the struct type t. The fields are the
// elements of a SEQUENCE.
func makeStructCodec(t reflect.Type) *codec {
	fields := internal.StructFields(t)
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			p.beginConstructed(cmp.Or(tag, asn1.TagSequence))
			defer p.endConstructed()
			for _, f := range fields {
				if f.Type == internal.ExtensibleType {
					continue
				}
				if err := p.addValue(v.FieldByIndex(f.Index), f.Params); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

//endregion

//region type Sequence

// Sequence is a [Marshaler] for a constructed data value. It helps to implement
// [Marshaler] for types that use the constructed encoding:
//
//	func (v *myType) MarshalBER() (tlv.Header, ber.Writer, error) {
//		s := ber.Sequence{Tag: asn1.ClassApplication | 15}
//		s.Append(v.Name)
//		s.Append(v.ID, ber.Implicit(asn1.ClassContextSpecific|0))
//		return s.MarshalBER()
//	}
//
// The zero value is an empty SEQUENCE. Despite its name, a Sequence can encode
// any constructed data value, for example a SET.
type Sequence struct {
	Tag asn1.Tag // if zero, [UNIVERSAL 16] is used

	elements []sequenceElement
}

// sequenceElement is an element of a [Sequence].
type sequenceElement struct {
	v      reflect.Value
	params internal.FieldParameters
}

// Append adds v to the end of s. The options apply to v. Append does not encode
// v. If v cannot be encoded, [Sequence.MarshalBER] returns the error.
func (s *Sequence) Append(v any, opts ...Option) {
	e := sequenceElement{v: reflect.ValueOf(v)}
	e.params.Apply(opts...)
	s.elements = append(s.elements, e)
}

// MarshalBER implements [Marshaler]. If the length of an element is not known,
// the length of s is [tlv.LengthIndefinite].
func (s *Sequence) MarshalBER() (tlv.Header, Writer, error) {
	// Each element is at least one data value.
	p := &encodePlan{values: make([]dataValue, 0, len(s.elements))}
	h := tlv.Header{Tag: cmp.Or(s.Tag, asn1.TagSequence), Constructed: true}
	for _, e := range s.elements {
		if err := p.addValue(e.v, e.params); err != nil {
			return tlv.Header{}, nil, err
		}
	}
	h.Length = p.finalize()
	return h, p, nil
}

//endregion

//region encoding functions

// Marshal returns the BER encoding of v. The options apply to the data value.
//
// Marshal uses the reflect package. See the package documentation of the asn1
// package for how Go types translate to ASN.1 types. If a value cannot be
// encoded, Marshal returns an [UnsupportedTypeError]. If a value is not valid
// for its ASN.1 type, Marshal returns an [EncodeError].
func Marshal(v any, opts ...Option) ([]byte, error) {
	s := newEncodeState()
	defer s.release()
	var params internal.FieldParameters
	params.Apply(opts...)
	if err := s.addValue(reflect.ValueOf(v), params); err != nil {
		return nil, err
	}
	if n := s.finalize(); n != tlv.LengthIndefinite {
		s.out.Grow(n)
	}
	s.enc.Reset(&s.out)
	err := s.write(&s.enc)
	b := s.out.Bytes()
	// The caller owns b, so the buffer must not be reused.
	s.out = bytes.Buffer{}
	if err != nil {
		return nil, err
	}
	return b, nil
}

// MarshalWrite writes the BER encoding of v to w. Nothing is written if v cannot
// be encoded. See [Marshal] for details.
func MarshalWrite(w io.Writer, v any, opts ...Option) error {
	s := newEncodeState()
	defer s.release()
	var params internal.FieldParameters
	params.Apply(opts...)
	if err := s.addValue(reflect.ValueOf(v), params); err != nil {
		return err
	}
	s.finalize()
	s.enc.Reset(w)
	return s.write(&s.enc)
}

// MarshalEncode writes the BER encoding of v to e. The options apply to the data
// value. Nothing is written if v cannot be encoded. See [Marshal] for details.
func MarshalEncode(e *tlv.Encoder, v any, opts ...Option) error {
	s := newEncodeState()
	defer s.release()
	var params internal.FieldParameters
	params.Apply(opts...)
	if err := s.addValue(reflect.ValueOf(v), params); err != nil {
		return err
	}
	s.finalize()
	if err := s.write(e); err != nil {
		return err
	}
	// The data value is complete, so e can advance past it.
	return tlvinternal.FinishPrimitive(e)
}

//endregion
