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
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

// Marshaler is the interface implemented by types that can encode themselves
// into BER. Encoding has two steps, because the headers of all data values are
// needed before the first byte is written. MarshalBER returns the header of the
// data value and a [DataValue] to be written in the second phase.
//
// The length in the header indicates the length of the contents. A constructed
// data value can use [tlv.LengthIndefinite] if the length is not known.
//
// MarshalBER must return a header that matches the tag of the type's schema.
// Implement [asn1.SchemaDefiner] to define a custom schema for a type.
type Marshaler interface {
	MarshalBER(opts asn1.Options) (tlv.Header, DataValue, error)
}

// DataValue is a data value whose header was returned by
// [Marshaler.MarshalBER]. It writes itself in the second step of encoding.
//
// WriteBER is called at most once. It must write exactly one data value to e,
// including its header and, for a constructed data value, the end-of-contents.
// The header of the data value must be exactly h. This is the header from
// MarshalBER, with an IMPLICIT tag if one is used. WriteBER must not retain e
// after it returns.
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
// segmentSize is 0, the value uses the primitive form. Rec. ITU-T X.690,
// section 9.2 requires a segment size of 1000 for CER (see [WithSegmentSize]).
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

// EncodeError indicates that a value failed validation during encoding. Errors
// returned from a [Marshaler] are wrapped in an [EncodeError].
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
// [Marshaler] for types that use the constructed encoding.
//
// The zero value is an empty SEQUENCE. Despite its name, a Sequence can encode
// any constructed data value, for example a SET.
type Sequence struct {
	Tag asn1.Tag // if zero, [UNIVERSAL 16] is used

	elements []sequenceElement
}

// ASN1Schema implements [asn1.SchemaDefiner]. A Sequence reports as an open
// type because its tag is chosen dynamically via [Sequence.Tag].
func (*Sequence) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

// sequenceElement is an element of a [Sequence].
type sequenceElement struct {
	v    reflect.Value
	opts options.TypeOptions
}

// Append adds v to the end of s. The options apply to v. If v cannot be encoded
// or the options are invalid, [Sequence.MarshalBER] returns the error.
func (s *Sequence) Append(v any, opts ...asn1.TypeOption) {
	e := sequenceElement{
		v:    reflect.ValueOf(v),
		opts: options.NewTypeOptions(opts...),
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
		b, err := bindings.BindEncode(e.v, e.opts)
		if err != nil {
			return tlv.Header{}, nil, err
		}
		if err = planValue(p, b, e.v); err != nil {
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

// planValue adds the data value for v (under binding b) to p.
func planValue(p *encodePlan, b binding.Binding[*berCodec], v reflect.Value) error {
	if p.depth+len(b.ExplicitTags) >= maxDepth {
		return &EncodeError{v, errors.New("data value nested too deeply")}
	}
	for _, tag := range b.ExplicitTags {
		p.beginConstructed(tag)
	}
	dv, err := binding.Deref(v)
	if err != nil {
		return &EncodeError{v, err}
	}
	if b.IsDeferred() {
		err = planDeferred(p, b, dv)
	} else {
		err = planConcrete(p, b, dv)
	}
	if err != nil {
		return err
	}
	for range b.ExplicitTags {
		p.endConstructed()
	}
	return nil
}

// planDeferred binds the concrete value dv extracted from an interface and
// plans its BER encoding.
func planDeferred(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	inner, err := b.BindDeferred(dv.Type())
	if err != nil {
		return &asn1.UnsupportedTypeError{Type: dv.Type(), Err: err}
	}
	return planValue(p, inner, dv)
}

// planConcrete plans the BER encoding of a concrete dereferenced value dv under
// binding b.
func planConcrete(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	hasMarshal := b.Codec != nil && b.Codec.marshal != nil
	if hasMarshal || b.Valuer != nil {
		if err := b.Validate(dv, p.opts); err != nil {
			return &EncodeError{dv, err}
		}
		if hasMarshal {
			return b.Codec.marshal(p, b, dv)
		}
		return planValuer(p, b, dv)
	}
	var err error
	switch b.Schema.Builtin {
	case asn1.BuiltinSequence:
		err = planSequence(p, b, dv)
	case asn1.BuiltinSet:
		err = planSet(p, b, dv)
	case asn1.BuiltinSequenceOf, asn1.BuiltinSetOf:
		err = planList(p, b, dv)
	case asn1.BuiltinChoice:
		err = planChoice(p, b, dv)
	default:
		if b.Get == nil {
			return &asn1.UnsupportedTypeError{Type: b.Type}
		}
		err = planScalar(p, b, dv)
	}
	if err != nil {
		return err
	}
	if err := b.Validate(dv, p.opts); err != nil {
		return &EncodeError{dv, err}
	}
	return nil
}

// planValuer invokes b.Valuer on dv and plans the returned native Go value.
func planValuer(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	inner, rv, err := b.InvokeValuer(dv)
	if err != nil {
		return &EncodeError{dv, err}
	}
	return planValue(p, inner, rv)
}

// planSequence plans the BER encoding of a SEQUENCE or unsorted SET struct
// value dv.
func planSequence(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	p.beginConstructed(b.ValueTag)
	for _, list := range [3][]binding.Component[*berCodec]{b.Components, b.Extensions, b.Components2} {
		for i := range list {
			comp := &list[i]
			present, err := comp.Present(dv)
			if err != nil {
				return &EncodeError{dv, err}
			}
			if !present {
				continue
			}
			fv, err := comp.Field(dv)
			if err != nil {
				return &EncodeError{dv, err}
			}
			if err = planValue(p, comp.Binding, fv); err != nil {
				return err
			}
		}
	}
	p.endConstructed()
	return nil
}

// setItem holds one present component of a SET while sorting it for DER or CER.
type setItem struct {
	tag  asn1.Tag
	comp *binding.Component[*berCodec]
	fv   reflect.Value
}

// planSet plans the BER, DER, or CER encoding of a SET struct value dv.
func planSet(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	order := options.SetOrder[SetOrder](p.opts)
	if order == SetOrderAny {
		return planSequence(p, b, dv)
	}
	var buf [16]setItem
	items := buf[:0]
	hasDynamic := false
	for _, list := range [3][]binding.Component[*berCodec]{b.Components, b.Extensions, b.Components2} {
		for i := range list {
			comp := &list[i]
			present, err := comp.Present(dv)
			if err != nil {
				return &EncodeError{dv, err}
			}
			if !present {
				continue
			}
			fv, err := comp.Field(dv)
			if err != nil {
				return &EncodeError{dv, err}
			}
			var tag asn1.Tag
			if order == SetOrderCER {
				tag = comp.MinAcceptedTag()
			} else {
				tag = comp.OuterTag()
				hasDynamic = hasDynamic || tag == 0
			}
			items = append(items, setItem{tag: tag, comp: comp, fv: fv})
		}
	}
	if hasDynamic {
		return planDynamicSet(p, items, b.ValueTag)
	}
	slices.SortFunc(items, func(a, b setItem) int { return cmp.Compare(a.tag, b.tag) })
	p.beginConstructed(b.ValueTag)
	for i := range items {
		if err := planValue(p, items[i].comp.Binding, items[i].fv); err != nil {
			return err
		}
	}
	p.endConstructed()
	return nil
}

// planDynamicSet plans a DER SET containing at least one untagged CHOICE or
// open component, sorting the planned component spans by their encoded tag.
func planDynamicSet(p *encodePlan, items []setItem, valueTag asn1.Tag) error {
	type span struct {
		tag        asn1.Tag
		start, end int
	}
	p.beginConstructed(valueTag)
	var spanBuf [16]span
	spans := spanBuf[:0]
	sorted := true
	var prevTag asn1.Tag
	for i := range items {
		start := len(p.values)
		if err := planValue(p, items[i].comp.Binding, items[i].fv); err != nil {
			return err
		}
		tag := p.values[start].h.Tag
		if len(spans) > 0 && tag < prevTag {
			sorted = false
		}
		prevTag = tag
		spans = append(spans, span{tag: tag, start: start, end: len(p.values)})
	}
	if !sorted {
		base := spans[0].start
		slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.tag, b.tag) })
		orig := slices.Clone(p.values[base:])
		dst := base
		for _, sp := range spans {
			dst += copy(p.values[dst:], orig[sp.start-base:sp.end-base])
		}
	}
	p.endConstructed()
	return nil
}

// planChoice plans the BER encoding of a CHOICE value dv.
func planChoice(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	if b.GetChoice == nil {
		return &asn1.UnsupportedTypeError{Type: b.Type}
	}
	comp, av, err := b.GetChoice(dv)
	if err != nil {
		return &EncodeError{dv, err}
	}
	return planValue(p, comp.Binding, av)
}

// planList plans the BER encoding of a SEQUENCE OF or SET OF value dv.
func planList(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	if b.Index == nil && b.Elems == nil {
		return &asn1.UnsupportedTypeError{Type: b.Type}
	}
	if b.Schema.Builtin == asn1.BuiltinSetOf && options.Test(p.opts, options.FlagBERSortedSetOf) {
		return planSortedSetOf(p, b, dv)
	}
	if b.Index == nil {
		h := tlv.Header{Tag: b.ValueTag, Constructed: true, Length: tlv.LengthIndefinite}
		p.values = append(p.values, planEntry{h: h, dv: seqDataValue{v: dv, b: b}})
		return nil
	}
	n := b.Len(dv)
	if err := b.ValidateSize(n); err != nil {
		return &EncodeError{dv, err}
	}
	p.beginConstructed(b.ValueTag)
	for i := range n {
		if err := planValue(p, b.Elem, b.Index(dv, i)); err != nil {
			return err
		}
	}
	p.endConstructed()
	return nil
}

// planSortedSetOf plans a sorted BER/DER SET OF by pre-encoding each element
// and sorting the encoded byte slices lexicographically.
func planSortedSetOf(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	p.beginConstructed(b.ValueTag)
	start := len(p.values)
	s := newEncodeState(p.opts)
	defer s.release()
	encodeElem := func(ev reflect.Value) error {
		h, data, err := s.encodeBytes(b.Elem, ev, p.depth)
		if err != nil {
			return err
		}
		p.values = append(p.values, planEntry{h: h, data: data, raw: true})
		return nil
	}
	if b.Index != nil {
		n := b.Len(dv)
		if err := b.ValidateSize(n); err != nil {
			return &EncodeError{dv, err}
		}
		for i := range n {
			if err := encodeElem(b.Index(dv, i)); err != nil {
				return err
			}
		}
		slices.SortFunc(p.values[start:], func(a, b planEntry) int { return bytes.Compare(a.data, b.data) })
		p.endConstructed()
		return nil
	}
	count := 0
	for ev := range b.Elems(dv) {
		count++
		if err := b.ValidateMaxSize(count); err != nil {
			return &EncodeError{dv, err}
		}
		if err := encodeElem(ev); err != nil {
			return err
		}
	}
	if err := b.ValidateSize(count); err != nil {
		return &EncodeError{dv, err}
	}
	slices.SortFunc(p.values[start:], func(a, b planEntry) int { return bytes.Compare(a.data, b.data) })
	p.endConstructed()
	return nil
}

// initialBufSize is the capacity of the first shared buffer of an encodePlan.
const initialBufSize = 64

// reserveBuffer returns an empty slice with at least n bytes of free capacity
// in the shared buffer. Append the contents of a primitive data value to it,
// then call [encodePlan.keepBuffer].
func (p *encodePlan) reserveBuffer(n int) []byte {
	if cap(p.buf)-len(p.buf) < n {
		// The contents in the old buffer stay referenced by their data values,
		// so they are not copied.
		p.buf = make([]byte, 0, max(2*cap(p.buf), n, initialBufSize))
	}
	return p.buf[len(p.buf):]
}

// keepBuffer marks b as used, so that later data values do not overwrite it. b
// must be the result of appending to the slice returned by
// [encodePlan.reserveBuffer]. keepBuffer returns b.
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
// yet. It adds the end-of-contents to the plan.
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

// measure sets the length of the data value at index i, if it is constructed
// and its elements are in p. measure returns the size of the data value (header
// and contents) and the index after it.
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

// reset clears p for reuse. Large slices are dropped so a single large value
// does not retain memory.
func (p *encodePlan) reset() {
	const maxSize = 64 << 10 // like fmt
	if cap(p.values)*int(unsafe.Sizeof(planEntry{})) > maxSize {
		p.values = nil
	} else {
		clear(p.values)
		p.values = p.values[:0]
	}
	if cap(p.buf) > maxSize {
		p.buf = nil
	} else {
		p.buf = p.buf[:0]
	}
	p.depth = 0
}

// write writes the planned data values to e, advances e past the last data
// value, and resets p.
func (p *encodePlan) write(e *tlv.Encoder) error {
	defer p.reset()
	for i := range p.values {
		if err := p.values[i].write(e); err != nil {
			return err
		}
	}
	// The data value is complete, so e can advance past it.
	return tlvinternal.FinishPrimitive(e)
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

// planEntry is a data value in an [encodePlan]. If dv is not nil, dv writes the
// data value. Otherwise, the data value is written from h and data. If raw is
// true, data is the complete encoding of the data value including the header
// bytes.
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
	if err := tlvinternal.FinishPrimitive(e); err != nil {
		return fmt.Errorf("ber: %T.WriteBER: %w", pe.dv, err)
	}
	if e.StackDepth() > depth {
		return fmt.Errorf("ber: %T.WriteBER: unclosed constructed data value (missing EndOfContents)", pe.dv)
	}
	if e.StackDepth() != depth {
		return fmt.Errorf("ber: %T.WriteBER: must write exactly one data value", pe.dv)
	}
	if _, n := e.StackIndex(depth); n != count+1 {
		return fmt.Errorf("ber: %T.WriteBER: must write exactly one data value", pe.dv)
	}
	return nil
}

//endregion

//region type encodeState

// encodeState holds the state of one call of [Marshal], [MarshalWrite] or
// [MarshalEncode]. It is reused through a [sync.Pool] to save allocations.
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
	s.reset()
	s.enc.Reset(nil)
	encodeStatePool.Put(s)
}

// encodeBytes plans and encodes v under binding b to a fresh byte slice,
// returning the header and encoded bytes. depth is the number of constructed
// data values that contain v. s is reset before returning and can be reused.
func (s *encodeState) encodeBytes(b binding.Binding[*berCodec], v reflect.Value, depth int) (tlv.Header, []byte, error) {
	s.depth = depth // for max nesting depth
	if err := planValue(&s.encodePlan, b, v); err != nil {
		return tlv.Header{}, nil, err
	}
	if n := s.finalize(); n != tlv.LengthIndefinite {
		s.out.Grow(n)
	}
	var h tlv.Header
	if len(s.values) > 0 {
		h = s.values[0].h
	}
	s.enc.Reset(&s.out, &s.opts)
	err := s.write(&s.enc)
	data := s.out.Bytes()
	// The caller owns data, so the buffer must not be reused.
	s.out = bytes.Buffer{}
	if err != nil {
		return tlv.Header{}, nil, err
	}
	// The same conversion as in the tlv encoder.
	if h.Constructed && options.Test(s.opts, options.FlagTLVIndefiniteLength) {
		h.Length = tlv.LengthIndefinite
	}
	return h, data, nil
}

//endregion

//region encoding functions

// Marshal returns the BER encoding of v. The options apply to the data value.
//
// See [codello.dev/asn1] for how ASN.1 schemas and Go values map to each other.
// If v cannot be encoded for its schema, Marshal returns an
// [asn1.UnsupportedTypeError]. If a value is not valid for its ASN.1 type,
// Marshal returns an [EncodeError].
//
// Encoding consists of two phases. In the first phase, the data values are
// planned (to compute the length of constructed elements). In the second phase
// the planned values are written to the underlying writer. If an error occurs
// during planning, nothing is written.
func Marshal(v any, opts ...asn1.Option) ([]byte, error) {
	rv := reflect.ValueOf(v)
	b, err := bindings.BindEncode(rv, options.NewTypeOptions(opts...))
	if err != nil {
		return nil, err
	}
	s := newEncodeState(options.New(opts...))
	defer s.release()
	_, data, err := s.encodeBytes(b, rv, 0)
	return data, err
}

// MarshalWrite writes the BER encoding of v to w. See [Marshal] for details.
func MarshalWrite(w io.Writer, v any, opts ...asn1.Option) error {
	rv := reflect.ValueOf(v)
	b, err := bindings.BindEncode(rv, options.NewTypeOptions(opts...))
	if err != nil {
		return err
	}
	s := newEncodeState(options.New(opts...))
	defer s.release()
	if err := planValue(&s.encodePlan, b, rv); err != nil {
		return err
	}
	s.finalize()
	s.enc.Reset(w, &s.opts)
	return s.write(&s.enc)
}

// MarshalEncode writes the BER encoding of v to e. See [Marshal] for details.
// opts are merged with existing options on e, with opts taking precedence.
func MarshalEncode(e *tlv.Encoder, v any, opts ...asn1.Option) error {
	rv := reflect.ValueOf(v)
	b, err := bindings.BindEncode(rv, options.NewTypeOptions(opts...))
	if err != nil {
		return err
	}
	if o := options.New(opts...); o != (asn1.Options{}) {
		prev := tlvinternal.SetOptions(e, options.New(e.Options(), o))
		defer tlvinternal.SetOptions(e, prev)
	}
	s := newEncodeState(e.Options())
	defer s.release()
	s.depth = e.StackDepth() // for max nesting depth
	if err := planValue(&s.encodePlan, b, rv); err != nil {
		return err
	}
	s.finalize()
	return s.write(e)
}

//endregion
