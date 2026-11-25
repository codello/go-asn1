// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"cmp"
	"encoding"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

// Unmarshaler is the interface implemented by types that can decode themselves
// from BER. In addition, types can implement the [Matcher] interface to support
// OPTIONAL fields and CHOICE types.
//
// UnmarshalBER decodes exactly one data value from d, including its header.
// It must not reject the data value because of its tag: the data value can use
// an IMPLICIT tag. If the data value does not fit the type, UnmarshalBER
// returns an error, usually a [SyntaxError] or a [StructuralError].
type Unmarshaler interface {
	UnmarshalBER(d *tlv.Decoder) error
}

// Matcher can be implemented by types to support OPTIONAL fields and CHOICE
// types. If no tag is given by struct tags or options, MatchBER is called
// before the data value is decoded. MatchBER reports whether a data value with
// the specified tag matches the intrinsic tag of the type. Without a Matcher, a
// custom [Unmarshaler] matches all data values.
type Matcher interface {
	MatchBER(tag asn1.Tag) bool
}

var (
	// errTagMismatch indicates that a Go type does not match a data value. It is
	// returned before any part of the data value is read.
	errTagMismatch = errors.New("tag does not match")

	// errConstructed indicates the constructed encoding of a type that only
	// supports the primitive encoding.
	errConstructed = errors.New("constructed encoding")

	// errPrimitive indicates the primitive encoding of a type that only supports
	// the constructed encoding.
	errPrimitive = errors.New("primitive encoding")
)

//region error types

// InvalidDecodeError indicates that an invalid value was passed to an Unmarshal
// or Decode function. The invalid value might be nested within the passed
// value.
type InvalidDecodeError struct {
	Value reflect.Value
	msg   string // optional
}

func (e *InvalidDecodeError) Error() string {
	if e.msg != "" {
		return "ber: " + e.msg
	}
	if !e.Value.IsValid() {
		return "ber: cannot decode into nil value"
	}
	if e.Value.Kind() == reflect.Interface {
		if e.Value.IsNil() {
			return "ber: cannot decode into nil interface of type " + e.Value.Type().String()
		}
		el := e.Value.Elem()
		if el.Kind() != reflect.Pointer {
			return "ber: cannot decode into non-addressable interface value of type " + el.Type().String()
		}
		if el.IsNil() {
			return "ber: cannot decode into non-addressable nil pointer of type " + el.Type().String()
		}
	} else if e.Value.Kind() == reflect.Pointer && e.Value.IsNil() {
		return "ber: cannot decode into nil pointer of type " + e.Value.Type().String()
	} else if !e.Value.CanAddr() {
		return "ber: cannot decode into non-pointer type " + e.Value.Type().String()
	}
	return "ber: unsupported Go type: " + e.Value.Type().String()
}

// A SyntaxError indicates that the contents of a data value are not a valid
// encoding of its ASN.1 type, for example an INTEGER that is not minimally
// encoded. Errors in the TLV structure are reported as [tlv.SyntaxError].
//
// Custom decoders can return a SyntaxError. If Tag or ByteOffset is zero, the
// decoding functions of this package set it to the tag or offset of the data
// value that the custom decoder was called for.
//
// For data that is valid but does not fit the Go type, see [StructuralError].
type SyntaxError struct {
	Tag        asn1.Tag // tag of the data value
	ByteOffset int64    // absolute input offset of the error
	Err        error    // underlying error
}

func (e *SyntaxError) Error() string {
	var s strings.Builder
	s.WriteString("ber: syntax error")
	if e.Tag != 0 {
		s.WriteString(" decoding ")
		s.WriteString(e.Tag.String())
	}
	if e.ByteOffset > 0 {
		s.WriteString(" at offset ")
		s.WriteString(strconv.FormatInt(e.ByteOffset, 10))
	}
	if e.Err != nil {
		s.WriteString(": ")
		s.WriteString(e.Err.Error())
	}
	return s.String()
}

func (e *SyntaxError) Unwrap() error {
	return e.Err
}

// A StructuralError suggests that the ASN.1 data is valid, but the Go type
// which is receiving it doesn't match or can't fit the data.
//
// See also [SyntaxError].
type StructuralError struct {
	Tag        asn1.Tag     // tag of the data value
	Type       reflect.Type // Go type that receives the data value
	ByteOffset int64        // absolute input offset of the error
	Err        error        // underlying error
}

func (e *StructuralError) Error() string {
	var s strings.Builder
	s.WriteString("ber: structural error")
	if e.Tag != 0 || e.Type != nil {
		s.WriteString(" decoding")
		if e.Tag != 0 {
			s.WriteByte(' ')
			s.WriteString(e.Tag.String())
		}
		if e.Type != nil {
			s.WriteString(" into ")
			s.WriteString(e.Type.String())
		}
	}
	if e.ByteOffset > 0 {
		s.WriteString(" at offset ")
		s.WriteString(strconv.FormatInt(e.ByteOffset, 10))
	}
	if e.Err != nil {
		s.WriteString(": ")
		s.WriteString(e.Err.Error())
	}
	return s.String()
}

func (e *StructuralError) Unwrap() error {
	return e.Err
}

//endregion

//region decoding of data values

// decodeValue decodes the next data value of d into v. If v does not match the
// data value, decodeValue returns an error wrapping errTagMismatch before it
// reads any part of the data value.
//
// A zero Tag or ByteOffset of a SyntaxError or StructuralError is set to the
// tag or offset of the data value.
func decodeValue(d *tlv.Decoder, v reflect.Value, params internal.FieldParameters) error {
	h, err := d.PeekHeader()
	if err != nil {
		return err
	}
	if h.Tag == tlv.TagEndOfContents {
		return &SyntaxError{Tag: params.Tag, ByteOffset: d.InputOffset(), Err: errors.New("missing data value")}
	}
	if params.Tag != 0 && h.Tag != params.Tag {
		return &StructuralError{Tag: h.Tag, Type: v.Type(), ByteOffset: d.InputOffset(),
			Err: fmt.Errorf("expected %s: %w", params.Tag.String(), errTagMismatch)}
	}
	if params.Explicit {
		return decodeExplicit(d, h, v, params)
	}
	dec, err := makeDecoder(h, v, params)
	if err != nil {
		return err
	}

	// Run the decoder and check that it holds up its contract
	offset := d.InputOffset()
	depth := d.StackDepth()
	_, count := d.StackIndex(depth)
	err = dec.UnmarshalBER(d)
	if err == nil {
		// Exactly one data value must have been read completely. The decoding of
		// the data value is done, so d can advance past it.
		single := tlvinternal.FinishPrimitive(d) == nil && d.StackDepth() == depth
		if single {
			_, n := d.StackIndex(depth)
			single = n == count+1
		}
		if !single {
			err = fmt.Errorf("ber: %T.UnmarshalBER: must read exactly one data value", dec)
		}
	}

	var se *SyntaxError
	if errors.As(err, &se) {
		se.Tag, se.ByteOffset = cmp.Or(se.Tag, h.Tag), cmp.Or(se.ByteOffset, offset)
	}
	var ste *StructuralError
	if errors.As(err, &ste) {
		ste.Tag, ste.ByteOffset = cmp.Or(ste.Tag, h.Tag), cmp.Or(ste.ByteOffset, offset)
	}
	return err
}

// decodeExplicit decodes a data value with the EXPLICIT tag h into v.
func decodeExplicit(d *tlv.Decoder, h tlv.Header, v reflect.Value, params internal.FieldParameters) error {
	offset := d.InputOffset()
	if !h.Constructed {
		return &SyntaxError{Tag: h.Tag, ByteOffset: offset, Err: errors.New("primitive encoding of EXPLICIT tag")}
	}
	if _, _, err := d.ReadHeader(); err != nil {
		return err
	}
	inner, err := d.PeekHeader()
	if err != nil {
		return err
	}
	if inner.Tag == tlv.TagEndOfContents {
		// an empty EXPLICIT data value can only be decoded into a Flag
		if v.Type() != flagType {
			return &StructuralError{Tag: h.Tag, Type: v.Type(), ByteOffset: offset, Err: errors.New("empty EXPLICIT tag")}
		}
		v.SetBool(true)
	} else {
		params.Tag, params.Explicit = 0, false
		if err = decodeValue(d, v, params); err != nil {
			return err
		}
	}
	end, _, err := d.ReadHeader()
	if err != nil {
		return err
	}
	if end.Tag != tlv.TagEndOfContents {
		return &SyntaxError{Tag: h.Tag, ByteOffset: offset, Err: errors.New("EXPLICIT tag with multiple data values")}
	}
	return nil
}

// flagType is the type of Flag.
var flagType = reflect.TypeFor[Flag]()

// makeDecoder walks down v allocating pointers as needed, until it gets to a
// non-pointer. If it encounters a type that implements [Unmarshaler] or
// [encoding.BinaryUnmarshaler], makeDecoder stops and returns that. If the
// decoder for v does not match h, an error wrapping errTagMismatch is
// returned. If no decoder is available for v, makeDecoder returns an
// InvalidDecodeError.
func makeDecoder(h tlv.Header, v reflect.Value, params internal.FieldParameters) (ret Unmarshaler, err error) {
	if params.Nullable && h.Tag == asn1.TagNull {
		return nullDecoder{ref: v}, nil
	}

	// if we encounter a (potentially nested) nil pointer we store it in field and
	// continue to operate on a newValue. If we find a match we set field to the
	// newValue.
	var field, fieldValue reflect.Value
	// matcher is the Matcher of the Go value, if any
	var matcher Matcher

	defer func() {
		if ret == nil {
			return
		}
		// A tag from struct tags or options has already been checked.
		if params.Tag == 0 && v.Kind() != reflect.Interface {
			if matcher == nil {
				matcher, _ = ret.(Matcher)
			}
			if matcher != nil && !matcher.MatchBER(h.Tag) {
				ret = nil
				err = &StructuralError{Tag: h.Tag, Type: v.Type(), Err: errTagMismatch}
				return
			}
		}
		if field.IsValid() {
			field.Set(fieldValue)
		}
	}()

	// Issue #24153 indicates that it is generally not a guaranteed property
	// that you may round-trip a reflect.Value by calling Value.Addr().Elem()
	// and expect the value to still be settable for values derived from
	// unexported embedded struct fields.
	//
	// The logic below effectively does this when it first addresses the value
	// (to satisfy possible pointer methods) and continues to dereference
	// subsequent pointers as necessary.
	//
	// After the first round-trip, we set v back to the original value to
	// preserve the original RW flags contained in reflect.Value.
	v0 := v
	haveAddr := false

	// If v is a named type and is addressable, start with its address, so that if
	// the type has pointer methods, we find them.
	if v.Kind() != reflect.Pointer && v.Type().Name() != "" && v.CanAddr() {
		v = v.Addr()
		haveAddr = true
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if v.Kind() == reflect.Interface {
			if v.IsNil() {
				if v.NumMethod() == 0 {
					// v has type interface{}
					return decoderFor(v, nil, h.Tag), nil
				}
			} else if e := v.Elem(); e.Kind() == reflect.Pointer && !e.IsNil() {
				// Load value from interface, but only if the result will be usefully
				// addressable.
				haveAddr = false
				v = e
				continue
			}
			return nil, &InvalidDecodeError{Value: v}
		}

		// Prevent infinite loop if v is an interface pointing to its own address:
		//     var v interface{}
		//     v = &v
		// In this case we pretend the value was set to nil and continue.
		if v.Elem().Kind() == reflect.Interface && v.Elem().Elem() == v {
			v = v.Elem()
			return decoderFor(v, nil, h.Tag), nil
		}
		if v.IsNil() {
			// Allocate a value for the pointer so that we can invoke methods. We do not set
			// the value immediately because we don't know yet if the value matches the type.
			if field.IsValid() {
				v.Set(reflect.New(v.Type().Elem()))
			} else {
				field = v
				fieldValue = reflect.New(v.Type().Elem())
				v = fieldValue
			}
		}
		vif := v.Interface()
		if m, ok := vif.(Matcher); ok && matcher == nil {
			matcher = m
		}
		switch vv := vif.(type) {
		case Unmarshaler:
			return vv, nil
		case encoding.BinaryUnmarshaler:
			return binaryUnmarshalerDecoder{v, vv}, nil
		}

		if haveAddr {
			v = v0 // restore original value after round-trip Value.Addr().Elem()
			haveAddr = false
		} else {
			v = v.Elem()
		}
	}

	vif := v.Interface()
	if m, ok := vif.(Matcher); ok && matcher == nil {
		matcher = m
	}
	// handle value types that implement these interfaces and known Go types
	switch vv := vif.(type) {
	case Unmarshaler:
		return vv, nil
	case encoding.BinaryUnmarshaler:
		return binaryUnmarshalerDecoder{v, vv}, nil
	}
	if dec := decoderFor(v, vif, params.Tag); dec != nil {
		return dec, nil
	}

	switch v.Kind() {
	case reflect.Slice, reflect.Array:
		return sequenceDecoder{v, vif}, nil
	case reflect.Struct:
		return structDecoder{v, vif}, nil
	default:
		return nil, &InvalidDecodeError{Value: v}
	}
}

//endregion

//region type sequenceDecoder

// sequenceDecoder decodes a constructed data value into a slice or array.
// Decoding overwrites any previous contents of the slice or array. Decoding
// into an array requires exactly as many data values as the array has
// elements.
type sequenceDecoder decoder[any] // slice or array type

// MatchBER reports whether tag indicates a SEQUENCE or SET.
func (sequenceDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagSequence || tag == asn1.TagSet
}

func (c sequenceDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, _, err := d.ReadHeader()
	if err != nil {
		return err
	}
	if !h.Constructed {
		return &SyntaxError{Err: errPrimitive}
	}
	return decodeElements(d, c.ref, internal.FieldParameters{})
}

// decodeElements decodes the remaining data values of the current constructed
// data value of d into the slice or array v. decodeElements also reads the
// end-of-contents. At the top level of d, decodeElements reads until io.EOF.
func decodeElements(d *tlv.Decoder, v reflect.Value, params internal.FieldParameters) error {
	slice := v
	if v.Kind() == reflect.Slice {
		if v.IsNil() {
			slice = reflect.MakeSlice(v.Type(), 0, 10)
		} else {
			slice = slice.Slice(0, 0)
		}
	}
	i := 0
	for ; ; i++ {
		h, err := d.PeekHeader()
		if err == io.EOF && d.StackDepth() == 0 {
			break
		} else if err != nil {
			return err
		}
		if h.Tag == tlv.TagEndOfContents {
			if _, _, err = d.ReadHeader(); err != nil {
				return err
			}
			break
		}
		if v.Kind() == reflect.Array && i == v.Len() {
			return &StructuralError{Type: v.Type(), Err: errors.New("too many values")}
		}
		// allocate a new addressable zero value
		vp := reflect.New(v.Type().Elem())
		if err = decodeValue(d, vp.Elem(), params); err != nil {
			return err
		}
		if v.Kind() == reflect.Slice {
			slice = reflect.Append(slice, vp.Elem())
		} else {
			slice.Index(i).Set(vp.Elem())
		}
	}
	if v.Kind() == reflect.Array && i < v.Len() {
		return &StructuralError{Type: v.Type(), Err: errors.New("not enough values")}
	}
	v.Set(slice)
	return nil
}

//endregion

//region type structDecoder

// structDecoder decodes a constructed data value into the fields of a struct.
// Anonymous struct fields are processed recursively.
type structDecoder decoder[any] // struct type

// MatchBER reports whether tag indicates a SEQUENCE.
func (structDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagSequence
}

func (c structDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, _, err := d.ReadHeader()
	if err != nil {
		return err
	}
	if !h.Constructed {
		return &SyntaxError{Err: errPrimitive}
	}
	extensible := false
	for _, f := range internal.StructFields(c.ref.Type()) {
		if f.Type == internal.ExtensibleType {
			extensible = true
			continue
		}
		next, err := d.PeekHeader()
		if err != nil {
			return err
		}
		if next.Tag == tlv.TagEndOfContents {
			if !f.Params.Optional {
				return &StructuralError{Type: c.ref.Type(), Err: errors.New("not enough values")}
			}
			continue
		}
		offset := d.InputOffset()
		err = decodeValue(d, c.ref.FieldByIndex(f.Index), f.Params)
		if f.Params.Optional && errors.Is(err, errTagMismatch) && d.InputOffset() == offset {
			continue
		} else if err != nil {
			return err
		}
	}

	for {
		next, err := d.PeekHeader()
		if err != nil {
			return err
		}
		if next.Tag == tlv.TagEndOfContents {
			break
		}
		if !extensible {
			return &StructuralError{Type: c.ref.Type(), Err: errors.New("too many values")}
		}
		// skip the unknown extension
		if _, _, err = d.ReadHeader(); err != nil {
			return err
		}
		if err = d.Skip(); err != nil {
			return err
		}
	}
	_, _, err = d.ReadHeader() // end-of-contents
	return err
}

//endregion

//region decoding functions

// Unmarshal decodes the BER-encoded data value in b into the value pointed to
// by v. The options apply to the data value. If b contains more data after the
// data value, an error is returned.
//
// Unmarshal uses the reflect package. The struct types being written to must
// use exported (upper case) field names. If v is nil or not a pointer,
// Unmarshal returns an [InvalidDecodeError].
func Unmarshal(b []byte, v any, opts ...Option) error {
	return UnmarshalRead(bytes.NewReader(b), v, opts...)
}

// UnmarshalRead decodes the BER-encoded data value from r into the value
// pointed to by v. UnmarshalRead reads r until io.EOF. If r contains more data
// after the data value, an error is returned. See [Unmarshal] for details.
func UnmarshalRead(r io.Reader, v any, opts ...Option) error {
	d := tlv.NewDecoder(r)
	err := UnmarshalDecode(d, v, opts...)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	} else if err != nil {
		return err
	}
	// Any data after the data value is an error, whether it is valid or not.
	_, err = d.PeekHeader()
	if err == io.EOF {
		return nil
	} else if err == nil || err == io.ErrUnexpectedEOF || errors.As(err, new(*tlv.SyntaxError)) {
		return errors.New("ber: extra data after data value")
	}
	return err
}

// UnmarshalDecode decodes the next data value from d into the value pointed to
// by v. The options apply to the data value. If d is at the end of its input,
// UnmarshalDecode returns io.EOF. See [Unmarshal] for details.
func UnmarshalDecode(d *tlv.Decoder, v any, opts ...Option) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return &InvalidDecodeError{Value: rv}
	}
	var params internal.FieldParameters
	params.Apply(opts...)
	return decodeValue(d, rv.Elem(), params)
}

// UnmarshalDecodeAll decodes the remaining data values of the current
// constructed data value of d into the slice or array pointed to by v, in the
// same way as the elements of a SEQUENCE OF. The options apply to each data
// value. At the top level, UnmarshalDecodeAll reads until the end of the input.
// When d is not at the top level, UnmarshalDecodeAll also reads the
// end-of-contents of the current constructed data value.
func UnmarshalDecodeAll(d *tlv.Decoder, v any, opts ...Option) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return &InvalidDecodeError{Value: rv}
	}
	if k := rv.Elem().Kind(); k != reflect.Slice && k != reflect.Array {
		return &InvalidDecodeError{Value: rv, msg: "cannot decode all values into " + rv.Elem().Type().String()}
	}
	var params internal.FieldParameters
	params.Apply(opts...)
	return decodeElements(d, rv.Elem(), params)
}

//endregion
