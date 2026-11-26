// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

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
// UnmarshalBER must not retain d after it returns.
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
	unmarshal, v, err := makeUnmarshaler(h, v, params)
	if err != nil {
		return err
	}

	offset := d.InputOffset()
	err = unmarshal(d, v)
	if err == nil {
		// The decoding of the data value is done, so d can advance past it.
		err = tlvinternal.FinishPrimitive(d)
	}

	if se, ok := errors.AsType[*SyntaxError](err); ok {
		se.Tag, se.ByteOffset = cmp.Or(se.Tag, h.Tag), cmp.Or(se.ByteOffset, offset)
	}
	if ste, ok := errors.AsType[*StructuralError](err); ok {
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

// makeUnmarshaler walks down v allocating pointers as needed, until it gets to a
// non-pointer, and returns the unmarshal function for the value that it finds.
// If the value does not match h, an error wrapping errTagMismatch is returned.
// If v cannot be decoded, makeUnmarshaler returns an InvalidDecodeError.
func makeUnmarshaler(h tlv.Header, v reflect.Value, params internal.FieldParameters) (unmarshalFunc, reflect.Value, error) {
	if params.Nullable && h.Tag == asn1.TagNull {
		return nullCodec.unmarshal, v, nil
	}

	// if we encounter a (potentially nested) nil pointer we store it in field and
	// continue to operate on a newValue. If we find a match we set field to the
	// newValue.
	var field, fieldValue reflect.Value
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if v.Kind() == reflect.Interface {
			if v.IsNil() && v.NumMethod() == 0 {
				return unmarshalAny, v, nil
			}
			// Load value from interface, but only if the result will be usefully
			// addressable.
			if e := v.Elem(); !v.IsNil() && e.Kind() == reflect.Pointer && !e.IsNil() {
				v = e
				continue
			}
			return nil, v, &InvalidDecodeError{Value: v}
		}

		// Prevent infinite loop if v is an interface pointing to its own address:
		//     var v interface{}
		//     v = &v
		// In this case we pretend the value was set to nil and continue.
		if v.Elem().Kind() == reflect.Interface && v.Elem().Elem() == v {
			return unmarshalAny, v.Elem(), nil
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
		v = v.Elem()
	}

	c := codecFor(v.Type())
	if c == nil || c.unmarshal == nil {
		return nil, v, &InvalidDecodeError{Value: v}
	}
	// A tag from struct tags or options has already been checked.
	if params.Tag == 0 && c.match != nil && !c.match(v, h.Tag) {
		return nil, v, &StructuralError{Tag: h.Tag, Type: v.Type(), Err: errTagMismatch}
	}
	if field.IsValid() {
		field.Set(fieldValue)
	}
	return c.unmarshal, v, nil
}

// universalTypes maps UNIVERSAL tags to the Go types that are used when
// decoding into an interface{}. Other data values are decoded as [RawValue].
var universalTypes = map[asn1.Tag]reflect.Type{
	asn1.TagBoolean:         reflect.TypeFor[bool](),
	asn1.TagInteger:         reflect.TypeFor[int](),
	asn1.TagBitString:       reflect.TypeFor[asn1.BitString](),
	asn1.TagOctetString:     reflect.TypeFor[[]byte](),
	asn1.TagOID:             reflect.TypeFor[asn1.ObjectIdentifier](),
	asn1.TagReal:            reflect.TypeFor[float64](),
	asn1.TagEnumerated:      reflect.TypeFor[asn1.Enumerated](),
	asn1.TagUTF8String:      reflect.TypeFor[string](),
	asn1.TagRelativeOID:     reflect.TypeFor[asn1.RelativeOID](),
	asn1.TagTime:            reflect.TypeFor[time.Time](),
	asn1.TagNumericString:   reflect.TypeFor[string](),
	asn1.TagPrintableString: reflect.TypeFor[string](),
	asn1.TagIA5String:       reflect.TypeFor[string](),
	asn1.TagVisibleString:   reflect.TypeFor[string](),
	asn1.TagUTCTime:         reflect.TypeFor[time.Time](),
	asn1.TagGeneralizedTime: reflect.TypeFor[time.Time](),
	asn1.TagUniversalString: reflect.TypeFor[string](),
	asn1.TagBMPString:       reflect.TypeFor[string](),
	asn1.TagDate:            reflect.TypeFor[time.Time](),
	asn1.TagTimeOfDay:       reflect.TypeFor[time.Time](),
	asn1.TagDateTime:        reflect.TypeFor[time.Time](),
	asn1.TagDuration:        reflect.TypeFor[time.Duration](),
}

// unmarshalAny decodes the next data value of d into the interface{} v. The tag
// of the data value selects the Go type. NULL sets v to nil.
func unmarshalAny(d *tlv.Decoder, v reflect.Value) error {
	h, err := d.PeekHeader()
	if err != nil {
		return err
	}
	if h.Tag == asn1.TagNull {
		return nullCodec.unmarshal(d, v)
	}
	t, ok := universalTypes[h.Tag]
	if !ok {
		t = reflect.TypeFor[RawValue]()
	}
	x := reflect.New(t).Elem()
	if err = codecFor(t).unmarshal(d, x); err != nil {
		return err
	}
	v.Set(x)
	return nil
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

//region type decodeState

// decodeState holds the decoder of one call of Unmarshal or UnmarshalRead. It
// is reused through a [sync.Pool] to save allocations.
type decodeState struct {
	dec tlv.Decoder
	r   bytes.Reader // used by Unmarshal
}

var decodeStatePool = sync.Pool{New: func() any { return new(decodeState) }}

// newDecodeState returns a decodeState from the pool. Call
// [decodeState.release] when it is no longer used.
func newDecodeState() *decodeState {
	return decodeStatePool.Get().(*decodeState)
}

// release returns s to the pool. s keeps no reference to the input.
func (s *decodeState) release() {
	s.dec.Reset(nil)
	s.r.Reset(nil)
	decodeStatePool.Put(s)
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
	s := newDecodeState()
	defer s.release()
	s.r.Reset(b)
	s.dec.Reset(&s.r)
	return unmarshalRead(&s.dec, v, opts...)
}

// UnmarshalRead decodes the BER-encoded data value from r into the value
// pointed to by v. UnmarshalRead reads r until io.EOF. If r contains more data
// after the data value, an error is returned. See [Unmarshal] for details.
func UnmarshalRead(r io.Reader, v any, opts ...Option) error {
	s := newDecodeState()
	defer s.release()
	s.dec.Reset(r)
	return unmarshalRead(&s.dec, v, opts...)
}

// unmarshalRead implements [UnmarshalRead] with the decoder d.
func unmarshalRead(d *tlv.Decoder, v any, opts ...Option) error {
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
	}
	if _, syntax := errors.AsType[*tlv.SyntaxError](err); err == nil || err == io.ErrUnexpectedEOF || syntax {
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
