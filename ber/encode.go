// Copyright 2026 Kim Wittenburg. All rights reserved.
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
	"slices"
	"strings"
	"sync"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
	"codello.dev/asn1/internal/options"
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
	MarshalBER(opts asn1.Options) (tlv.Header, DataValue, error)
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

// MarshalPrimitive returns the header and the [DataValue] of a primitive data
// value with tag and n contents octets. The DataValue copies the contents from
// r. r must supply exactly n bytes.
func MarshalPrimitive(tag asn1.Tag, n int, r io.Reader) (tlv.Header, DataValue, error) {
	if n < 0 {
		return tlv.Header{}, nil, errors.New("ber: negative length")
	}
	return tlv.Header{Tag: tag, Length: n}, DataValueFunc(func(e *tlv.Encoder, h tlv.Header) error {
		w, err := e.WriteHeader(h)
		if err != nil {
			return err
		}
		if _, err = io.Copy(w, r); err != nil {
			return err
		}
		return tlvinternal.FinishPrimitive(e)
	}), nil
}

// MarshalOctetString returns the header and the [DataValue] of an OCTET STRING
// or restricted character string value with tag and n contents octets. The
// DataValue copies the contents from r. r must supply exactly n bytes.
//
// If n is greater than segmentSize, the value uses the constructed form, with
// segments of segmentSize octets. Only the last segment can be shorter. If
// segmentSize is 0, the value uses the primitive form. Rec. ITU-T X.690, 9.2
// requires a segment size of 1000 for CER (see [WithSegmentSize]).
func MarshalOctetString(tag asn1.Tag, n int, r io.Reader, segmentSize int) (tlv.Header, DataValue, error) {
	if segmentSize < 0 {
		return tlv.Header{}, nil, errors.New("ber: negative segment size")
	}
	if segmentSize == 0 || n <= segmentSize {
		return MarshalPrimitive(tag, n, r)
	}
	length := 0
	for rest := n; rest > 0; rest -= segmentSize {
		m := min(rest, segmentSize)
		length += tlv.HeaderSize(tlv.Header{Tag: asn1.TagOctetString, Length: m}) + m
	}
	return tlv.Header{Tag: tag, Constructed: true, Length: length}, DataValueFunc(func(e *tlv.Encoder, h tlv.Header) error {
		if _, err := e.WriteHeader(h); err != nil {
			return err
		}
		for rest := n; rest > 0; rest -= segmentSize {
			m := min(rest, segmentSize)
			w, err := e.WriteHeader(tlv.Header{Tag: asn1.TagOctetString, Length: m})
			if err != nil {
				return err
			}
			if rest > segmentSize {
				_, err = io.CopyN(w, r, int64(m))
				if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
			} else {
				// The last segment also finds extra bytes in r.
				_, err = io.Copy(w, r)
			}
			if err != nil {
				return err
			}
		}
		_, err := e.WriteHeader(tlv.EndOfContents)
		return err
	}), nil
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
//	func (v *myType) MarshalBER(opts asn1.Options) (tlv.Header, ber.DataValue, error) {
//		s := ber.Sequence{Tag: asn1.ClassApplication | 15}
//		s.Append(v.Name)
//		s.Append(v.ID, asn1.Implicit(asn1.ClassContextSpecific|0))
//		return s.MarshalBER(opts)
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
	err    error // invalid options
}

// Append adds v to the end of s. The options apply to v. Append does not encode
// v. If v cannot be encoded or the options are invalid, [Sequence.MarshalBER]
// returns the error.
func (s *Sequence) Append(v any, opts ...asn1.ValueOption) {
	e := sequenceElement{v: reflect.ValueOf(v)}
	var err error
	if e.params, err = internal.NewFieldParameters(opts...); err != nil {
		e.err = errors.New("ber: invalid options: " + err.Error())
	}
	if s.elements == nil {
		// Most sequences have a few elements, so this saves allocations.
		s.elements = make([]sequenceElement, 0, 4)
	}
	s.elements = append(s.elements, e)
}

// MarshalBER implements [Marshaler]. If the length of an element is not known,
// the length of s is [tlv.LengthIndefinite].
func (s *Sequence) MarshalBER(opts asn1.Options) (tlv.Header, DataValue, error) {
	// Each element is at least one data value.
	p := &encodePlan{values: make([]planEntry, 0, len(s.elements)), opts: opts}
	h := tlv.Header{Tag: cmp.Or(s.Tag, asn1.TagSequence), Constructed: true}
	for _, e := range s.elements {
		if e.err != nil {
			return tlv.Header{}, nil, e.err
		}
		if !e.v.IsValid() {
			return tlv.Header{}, nil, &UnsupportedTypeError{}
		}
		if err := codecFor(e.v.Type()).planValue(p, e.v, e.params); err != nil {
			return tlv.Header{}, nil, err
		}
	}
	h.Length = p.finalize()
	return h, p, nil
}

//endregion

//region type encodePlan

// An encodePlan is the result of the first step of encoding. It consists of a
// list of data values (including end-of-contents markers) in the order in which
// they are written, so that the lengths of all data values can be
// computed before the first byte is written.
type encodePlan struct {
	opts asn1.Options

	values []planEntry
	depth  int    // number of constructed data values that are not ended yet
	buf    []byte // shared buffer for contents of primitive data values, reused to save allocations
}

// planValue adds the data value for v to p. c must be the codec for the type of
// v. If v is omitted, planValue adds nothing to p.
func (c *codec) planValue(p *encodePlan, v reflect.Value, params internal.FieldParameters) error {
	if p.depth >= maxDepth {
		return &EncodeError{v, errors.New("data value nested too deeply")}
	}
	marshal := c.marshal
	if (params.OmitZero || params.Nullable) && c.isZero(v) {
		if params.OmitZero {
			return nil
		}
		marshal = nullCodec.marshal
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
	p.depth++
	p.values = append(p.values, planEntry{h: tlv.Header{Tag: tag, Constructed: true}})
}

// endConstructed ends the innermost constructed data value that is not ended
// yet. It adds the end-of-contents.
func (p *encodePlan) endConstructed() {
	p.depth--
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
func newEncodeState(opts asn1.Options) *encodeState {
	s := encodeStatePool.Get().(*encodeState)
	s.opts = opts
	return s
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
	s.depth = 0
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
func Marshal(v any, opts ...asn1.Option) ([]byte, error) {
	params, err := internal.NewFieldParameters(opts...)
	if err != nil {
		return nil, errors.New("ber: invalid options: " + err.Error())
	}
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return nil, &UnsupportedTypeError{}
	}
	_, b, err := codecFor(rv.Type()).encodeToBytes(rv, params, options.New(opts...), 0)
	return b, err
}

// encodeToBytes returns the header and the encoding of v with the options opts.
// c must be the codec for the type of v. depth is the number of constructed data
// values that contain v.
func (c *codec) encodeToBytes(v reflect.Value, params internal.FieldParameters, opts asn1.Options, depth int) (tlv.Header, []byte, error) {
	s := newEncodeState(opts)
	defer s.release()
	s.depth = depth // for max nesting depth
	if err := c.planValue(&s.encodePlan, v, params); err != nil {
		return tlv.Header{}, nil, err
	}
	if n := s.finalize(); n != tlv.LengthIndefinite {
		s.out.Grow(n)
	}
	s.enc.Reset(&s.out, &s.opts)
	err := s.write(&s.enc)
	b := s.out.Bytes()
	// The caller owns b, so the buffer must not be reused.
	s.out = bytes.Buffer{}
	if err != nil {
		return tlv.Header{}, nil, err
	}
	var h tlv.Header
	if len(s.values) > 0 {
		h = s.values[0].h
	}
	// The same conversion as in the tlv encoder.
	if h.Constructed && options.Test(opts, options.FlagTLVIndefiniteLength) {
		h.Length = tlv.LengthIndefinite
	}
	return h, b, nil
}

// MarshalWrite writes the BER encoding of v to w. See [Marshal] for details.
func MarshalWrite(w io.Writer, v any, opts ...asn1.Option) error {
	s := newEncodeState(options.New(opts...))
	defer s.release()
	params, err := internal.NewFieldParameters(opts...)
	if err != nil {
		return errors.New("ber: invalid options: " + err.Error())
	}
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return &UnsupportedTypeError{}
	}
	if err := codecFor(rv.Type()).planValue(&s.encodePlan, rv, params); err != nil {
		return err
	}
	s.finalize()
	s.enc.Reset(w, &s.opts)
	return s.write(&s.enc)
}

// MarshalEncode writes the BER encoding of v to e. See [Marshal] for details.
// opts are merged with existing options on e, with opts taking precedence.
func MarshalEncode(e *tlv.Encoder, v any, opts ...asn1.Option) error {
	params, err := internal.NewFieldParameters(opts...)
	if err != nil {
		return errors.New("ber: invalid options: " + err.Error())
	}
	if o := options.New(opts...); o != (asn1.Options{}) {
		prev := tlvinternal.SetOptions(e, options.New(e.Options(), o))
		defer tlvinternal.SetOptions(e, prev)
	}
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return &UnsupportedTypeError{}
	}
	return codecFor(rv.Type()).encodeTo(e, rv, params)
}

// encodeTo plans and writes the data value for v to e. c must be the codec
// for the type of v.
func (c *codec) encodeTo(e *tlv.Encoder, v reflect.Value, params internal.FieldParameters) error {
	s := newEncodeState(e.Options())
	defer s.release()
	s.depth = e.StackDepth() // for max nesting depth
	if err := c.planValue(&s.encodePlan, v, params); err != nil {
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
