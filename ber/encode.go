// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

// Marshaler is the interface implemented by types that can encode themselves
// into BER. Encoding has two steps, because the headers of all data values are
// needed before the first byte is written. MarshalBER returns the header of the
// data value and a [DataValue]. Later, the DataValue writes itself.
//
// The length in the header indicates the length of the contents. A constructed
// data value can use [tlv.LengthIndefinite] if the length is not known.
//
// If only *T implements Marshaler, values of type T also use its method. If
// such a value is not addressable, the method is called on a copy.
type Marshaler interface {
	MarshalBER() (tlv.Header, DataValue, error)
}

// DataValue is a data value whose header was returned by
// [Marshaler.MarshalBER]. It writes itself in the second step of encoding.
//
// WriteBER must write exactly one data value to e, including its header and, for a
// constructed data value, the end-of-contents. The header of the data value
// must be exactly h. This is the header from MarshalBER, with an IMPLICIT tag
// if one is used. WriteBER must not retain e after it returns.
type DataValue interface {
	WriteBER(e *tlv.Encoder, h tlv.Header) error
}

// DataValueFunc is an adapter that lets an ordinary function be used as a
// [DataValue].
type DataValueFunc func(e *tlv.Encoder, h tlv.Header) error

// WriteBER calls f(e, h).
func (f DataValueFunc) WriteBER(e *tlv.Encoder, h tlv.Header) error {
	return f(e, h)
}

// PrimitiveDataValue returns a [DataValue] for a primitive data value. It
// copies the contents from r. r must supply exactly the number of bytes in the
// header.
func PrimitiveDataValue(r io.Reader) DataValue {
	return DataValueFunc(func(e *tlv.Encoder, h tlv.Header) error {
		w, err := e.WriteHeader(h)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, r)
		return err
	})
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

//region type Sequence

// Sequence is a [Marshaler] for a constructed data value. It helps to implement
// [Marshaler] for types that use the constructed encoding:
//
//	func (v *myType) MarshalBER() (tlv.Header, ber.DataValue, error) {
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
func (s *Sequence) MarshalBER() (tlv.Header, DataValue, error) {
	// Each element is at least one data value.
	p := &encodePlan{values: make([]planEntry, 0, len(s.elements))}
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

//region makeMarshaler

// makeMarshaler walks down v through pointers and interfaces and returns the
// marshal function for the value that it finds. If v is to be omitted, the
// function is nil.
func makeMarshaler(v reflect.Value, params internal.FieldParameters) (marshalFunc, reflect.Value, error) {
	if !v.IsValid() {
		return nil, v, &UnsupportedTypeError{}
	}
	for (v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer) && !v.IsNil() {
		// Prevent infinite loop if v is an interface pointing to its own address:
		//     var v interface{}
		//     v = &v
		if v.Kind() == reflect.Pointer && v.Elem().Kind() == reflect.Interface && v.Elem().Elem() == v {
			return nil, v, &UnsupportedTypeError{Type: v.Elem().Type(), msg: "cannot encode self-referential value"}
		}
		v = v.Elem()
	}

	var c *codec
	if v.Kind() != reflect.Interface && v.Kind() != reflect.Pointer {
		c = codecFor(v.Type())
	}
	if c != nil && c.marshal == nil {
		c = nil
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

//endregion

//region type encodePlan

// An encodePlan is the result of the first step of encoding. It consists of a
// list of data values (including end-of-contents markers) in the order in which
// they are written, so that the lengths of all data values can be computed
// known before the first byte is written.
type encodePlan struct {
	values []planEntry
	buf    []byte // shared buffer for contents of primitive data values, reused to save allocations
}

// addValue adds the data value for v to p. If v is omitted, addValue adds
// nothing to p.
func (p *encodePlan) addValue(v reflect.Value, params internal.FieldParameters) error {
	marshal, v, err := makeMarshaler(v, params)
	if marshal == nil || err != nil {
		return err
	}
	tag := params.Tag
	if params.Explicit {
		p.beginConstructed(tag)
		defer p.endConstructed()
		tag = 0
	}
	return marshal(p, v, tag)
}

// initialBufSize is the capacity of the first shared buffer of an encodePlan.
const initialBufSize = 64

// reserveBuffer returns an empty slice with at least n bytes of free capacity in the
// shared buffer. Append the contents of a primitive data value to it, then call
// [encodePlan.keepBuffer].
func (p *encodePlan) reserveBuffer(n int) []byte {
	if cap(p.buf)-len(p.buf) < n {
		// The contents in the old buffer stay referenced by their data values,
		// so they are not copied.
		p.buf = make([]byte, 0, max(2*cap(p.buf), n, initialBufSize))
	}
	return p.buf[len(p.buf):]
}

// keepBuffer marks b as used, so that later data values do not overwrite it. b must
// be the result of appending to the slice returned by [encodePlan.reserveBuffer].
// keepBuffer returns b.
func (p *encodePlan) keepBuffer(b []byte) []byte {
	if len(b) <= cap(p.buf)-len(p.buf) {
		// append used the free capacity of the shared buffer
		p.buf = p.buf[:len(p.buf)+len(b)]
	}
	// Otherwise, append allocated a new array for b only
	return slices.Clip(b)
}

// addPrimitive adds a primitive data value with the contents data. The data is
// not copied.
func (p *encodePlan) addPrimitive(tag asn1.Tag, data []byte) {
	p.values = append(p.values, planEntry{h: tlv.Header{Tag: tag, Length: len(data)}, data: data})
}

// beginConstructed adds a constructed data value. The following data values are
// its elements until endConstructed is called.
func (p *encodePlan) beginConstructed(tag asn1.Tag) {
	p.values = append(p.values, planEntry{h: tlv.Header{Tag: tag, Constructed: true}})
}

// endConstructed ends the innermost constructed data value that is not ended
// yet. It adds the end-of-contents.
func (p *encodePlan) endConstructed() {
	p.values = append(p.values, planEntry{})
}

// finalize sets the lengths of all constructed data values in p. It must be
// called after the last data value was added and before p is written. finalize
// returns the combined size of the top-level data values.
func (p *encodePlan) finalize() int {
	size := 0
	for i := 0; i < len(p.values); {
		var n int
		n, i = p.measure(i)
		size = tlv.CombinedLength(size, n)
	}
	return size
}

// measure sets the length of the data value at index i, if it is constructed and
// its elements are in p. measure returns the size of the data value (header and
// contents) and the index after it.
func (p *encodePlan) measure(i int) (size, next int) {
	pe := &p.values[i]
	next = i + 1
	if pe.raw {
		return len(pe.data), next
	}
	if pe.h.Constructed && pe.dv == nil {
		length := 0
		for p.values[next].h != (tlv.Header{}) {
			var n int
			n, next = p.measure(next)
			length = tlv.CombinedLength(length, n)
		}
		pe.h.Length = length
		next++ // end-of-contents
	}
	return tlv.CombinedLength(tlv.HeaderSize(pe.h), pe.h.Length), next
}

// write writes the planned data values to e.
func (p *encodePlan) write(e *tlv.Encoder) error {
	for i := range p.values {
		if err := p.values[i].write(e); err != nil {
			return err
		}
	}
	return nil
}

// WriteBER writes a constructed data value with the header h. The planned data
// values are its elements.
func (p *encodePlan) WriteBER(e *tlv.Encoder, h tlv.Header) error {
	if _, err := e.WriteHeader(h); err != nil {
		return err
	}
	if err := p.write(e); err != nil {
		return err
	}
	_, err := e.WriteHeader(tlv.EndOfContents)
	return err
}

//endregion

//region type planEntry

// planEntry is a data value in an encodePlan. If dv is not nil, dv writes the
// data value. Otherwise, the data value is written from h and its contents. If
// raw is true, data is the complete encoding of the data value including the
// header bytes.
type planEntry struct {
	h    tlv.Header
	data []byte // primitive: contents; raw: complete encoding
	dv   DataValue
	raw  bool
}

// write writes pe to e. For a constructed data value without a [DataValue],
// write only writes the header. If pe has a DataValue, write verifies that it
// writes exactly the planned data value.
func (pe *planEntry) write(e *tlv.Encoder) error {
	if pe.raw {
		// The data value was validated when it was planned.
		return tlvinternal.WriteRawValue(e, pe.data, pe.h.Tag, pe.h.Constructed, pe.h.Length)
	}
	if pe.dv == nil {
		w, err := e.WriteHeader(pe.h)
		if err != nil || pe.h.Constructed || pe.h.Length == 0 {
			return err
		}
		_, err = w.Write(pe.data)
		return err
	}

	if err := tlvinternal.FinishPrimitive(e); err != nil {
		return err
	}
	depth := e.StackDepth()
	_, count := e.StackIndex(depth)
	tlvinternal.ExpectHeader(e, pe.h.Tag, pe.h.Constructed, pe.h.Length)
	err := pe.dv.WriteBER(e, pe.h)
	tlvinternal.ExpectHeader(e, 0, false, 0)
	if err != nil {
		return err
	}
	// Exactly one data value must have been written completely.
	single := tlvinternal.FinishPrimitive(e) == nil && e.StackDepth() == depth
	if single {
		_, n := e.StackIndex(depth)
		single = n == count+1
	}
	if !single {
		return fmt.Errorf("ber: %T.WriteBER: must write exactly one data value", pe.dv)
	}
	return nil
}

//endregion

//region type encodeState

// encodeState holds the state of one call of Marshal, MarshalWrite or
// MarshalEncode. It is reused through a [sync.Pool] to save allocations.
type encodeState struct {
	encodePlan
	enc tlv.Encoder  // used by Marshal and MarshalWrite
	out bytes.Buffer // saves an allocation in Marshal
}

var encodeStatePool = sync.Pool{New: func() any { return new(encodeState) }}

// newEncodeState returns an encodeState from the pool. Call
// [encodeState.release] when it is no longer used.
func newEncodeState() *encodeState {
	return encodeStatePool.Get().(*encodeState)
}

// release returns s to the pool. Large slices are not kept, so that the pool
// does not hold memory that a single large value needed.
func (s *encodeState) release() {
	const maxSize = 64 << 10 // like fmt
	if cap(s.values)*int(unsafe.Sizeof(planEntry{})) > maxSize {
		s.values = nil
	} else {
		clear(s.values)
		s.values = s.values[:0]
	}
	if cap(s.buf) > maxSize {
		s.buf = nil
	} else {
		s.buf = s.buf[:0]
	}
	s.enc.Reset(nil)
	encodeStatePool.Put(s)
}

//endregion

//region encoding functions

// Marshal returns the BER encoding of v. The options apply to the data value.
//
// Marshal uses the reflect package. See the package documentation of the asn1
// package for how Go types translate to ASN.1 types. If a value cannot be
// encoded, Marshal returns an [UnsupportedTypeError]. If a value is not valid
// for its ASN.1 type, Marshal returns an [EncodeError].
//
// Encoding consists of two phases. In the first phase, the data values are
// planned (to compute the length of constructed elements). In the second phase
// the planned values are written to the underlying writer. If an error occurs
// during planning, nothing is written.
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

// MarshalWrite writes the BER encoding of v to w. See [Marshal] for details.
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
// value. See [Marshal] for details.
func MarshalEncode(e *tlv.Encoder, v any, opts ...Option) error {
	var params internal.FieldParameters
	params.Apply(opts...)
	return encodeValue(e, reflect.ValueOf(v), params)
}

// encodeValue plans and writes the data value for v to e.
func encodeValue(e *tlv.Encoder, v reflect.Value, params internal.FieldParameters) error {
	s := newEncodeState()
	defer s.release()
	if err := s.addValue(v, params); err != nil {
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
