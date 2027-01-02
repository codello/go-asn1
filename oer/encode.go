package oer

import (
	"bytes"
	"errors"
	"io"
	"math/bits"
	"reflect"
	"slices"
	"strings"
	"sync"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/vlq"
)

//region error types

// EncodeError indicates that a value failed validation or cannot be encoded
// under the active OER options.
type EncodeError struct {
	Value reflect.Value
	Err   error
}

func (e *EncodeError) Error() string {
	var s strings.Builder
	s.WriteString("oer: encode error")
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

//region type encodeState

// elemSpan records the byte range of one encoded SET OF element in an
// [encodeState] buffer.
type elemSpan struct{ start, end int }

// encodeState holds the pooled working state of one [Marshal] or [MarshalWrite]
// call.
type encodeState struct {
	opts  asn1.Options
	buf   []byte
	spans []elemSpan
	depth int
}

var encodeStatePool = sync.Pool{New: func() any { return new(encodeState) }}

// newEncodeState returns a pooled [encodeState] configured with opts. Call
// [encodeState.release] when done.
func newEncodeState(opts asn1.Options) *encodeState {
	e := encodeStatePool.Get().(*encodeState)
	e.opts = opts
	return e
}

// release clears e and returns it to the pool.
func (e *encodeState) release() {
	if cap(e.buf) > maxPooledBufSize {
		e.buf = nil
	} else {
		e.buf = e.buf[:0]
	}
	if cap(e.spans) > maxPooledBufSize/16 {
		e.spans = nil
	} else {
		e.spans = e.spans[:0]
	}
	e.depth = 0
	e.opts = asn1.Options{}
	encodeStatePool.Put(e)
}

// encodeValue encodes v under binding b into e.buf.
func (e *encodeState) encodeValue(b binding.Binding[*oerCodec], v reflect.Value) error {
	if e.depth >= maxDepth {
		return &EncodeError{v, errors.New("data value nested too deeply")}
	}
	dv, err := binding.Deref(v)
	if err != nil {
		return &EncodeError{v, err}
	}
	e.depth++
	if b.IsDeferred() {
		err = e.encodeDeferred(b, dv)
	} else {
		err = e.encodeConcrete(b, dv)
	}
	e.depth--
	return err
}

// encodeDeferred binds the concrete value dv extracted from an interface and
// encodes it, wrapping non-open inner schemas in an open-type length
// determinant.
func (e *encodeState) encodeDeferred(b binding.Binding[*oerCodec], dv reflect.Value) error {
	inner, err := b.BindDeferred(dv)
	if err != nil {
		return &asn1.UnsupportedTypeError{Type: dv.Type(), Err: err}
	}
	if b.Schema.Builtin == asn1.BuiltinOpen && inner.Schema.Builtin != asn1.BuiltinOpen {
		return e.withLengthDeterminant(func(e *encodeState) error {
			return e.encodeConcrete(inner, dv)
		})
	}
	return e.encodeConcrete(inner, dv)
}

// encodeConcrete encodes a concrete dereferenced value dv under binding b.
func (e *encodeState) encodeConcrete(b binding.Binding[*oerCodec], dv reflect.Value) error {
	hasMarshal := b.Codec != nil && b.Codec.marshal != nil
	if hasMarshal || b.Valuer != nil {
		if err := b.Validate(dv, e.opts); err != nil {
			return &EncodeError{dv, err}
		}
		if hasMarshal {
			return b.Codec.marshal(e, b, dv)
		}
		return e.encodeValuer(b, dv)
	}
	var err error
	switch b.Schema.Builtin {
	case asn1.BuiltinSequence, asn1.BuiltinSet:
		err = e.encodeStruct(b, dv)
	case asn1.BuiltinSequenceOf, asn1.BuiltinSetOf:
		err = e.encodeList(b, dv)
	case asn1.BuiltinChoice:
		err = e.encodeChoice(b, dv)
	default:
		if b.Get == nil {
			return &asn1.UnsupportedTypeError{Type: b.Type}
		}
		err = e.encodeScalar(b, dv)
	}
	if err != nil {
		return err
	}
	if err := b.Validate(dv, e.opts); err != nil {
		return &EncodeError{dv, err}
	}
	return nil
}

// encodeValuer invokes b.Valuer on dv and encodes the returned native Go value.
func (e *encodeState) encodeValuer(b binding.Binding[*oerCodec], dv reflect.Value) error {
	inner, rv, err := b.InvokeValuer(dv)
	if err != nil {
		return &EncodeError{dv, err}
	}
	if b.Schema.Builtin == asn1.BuiltinOpen && inner.Schema.Builtin != asn1.BuiltinOpen {
		return e.withLengthDeterminant(func(e *encodeState) error {
			return e.encodeConcrete(inner, rv)
		})
	}
	return e.encodeConcrete(inner, rv)
}

// encodeStruct encodes a SEQUENCE or SET struct value dv (Rec. ITU-T X.696,
// sections 16 and 18).
func (e *encodeState) encodeStruct(b binding.Binding[*oerCodec], dv reflect.Value) error {
	// SET components are already sorted in canonical tag order by the binding.
	if !b.Schema.Extensible || len(b.Extensions) == 0 {
		return e.encodeComponents(dv, b.Components, b.Components2, b.Schema.Extensible, false)
	}

	// extensions has one entry per extension addition, or nil if it is absent.
	extensions := make([][]binding.Component[*oerCodec], 0, 16)
	anyExt := false
	for group := range extensionAdditions(b.Extensions) {
		present := false
		for i := range group {
			p, err := group[i].Present(dv)
			if err != nil {
				return &EncodeError{dv, err}
			}
			if p {
				present = true
				break
			}
		}
		if !present {
			group = nil
		}
		extensions = append(extensions, group)
		anyExt = anyExt || present
	}

	if err := e.encodeComponents(dv, b.Components, b.Components2, true, anyExt); err != nil {
		return err
	}
	if !anyExt {
		return nil
	}

	// Write extension addition presence bitmap (Rec. ITU-T X.696, section 16.4).
	numExts := len(extensions)
	bitmapBytes := (numExts + 7) / 8
	unusedBits := byte(bitmapBytes*8 - numExts)
	e.writeLengthDeterminant(bitmapBytes + 1)
	e.writeByte(unusedBits)
	bitmapStart := len(e.buf)
	for range bitmapBytes {
		e.buf = append(e.buf, 0)
	}

	// Write present extension additions wrapped as open types (section 16.5).
	for idx, group := range extensions {
		if group == nil {
			continue
		}
		bitmap(e.buf[bitmapStart:]).set(idx)
		if comp := &group[0]; comp.Schema.ExtensionGroup == 0 {
			fv, err := comp.Field(dv)
			if err != nil {
				return &EncodeError{dv, err}
			}
			if err := e.withLengthDeterminant(func(e *encodeState) error {
				return e.encodeValue(comp.Binding, fv)
			}); err != nil {
				return err
			}
			continue
		}
		if err := e.withLengthDeterminant(func(e *encodeState) error {
			return e.encodeComponents(dv, group, nil, false, false)
		}); err != nil {
			return err
		}
	}
	return nil
}

// encodeComponents writes the preamble (with optional extension bit) and
// present component values for comps1 followed by comps2.
func (e *encodeState) encodeComponents(dv reflect.Value, comps1, comps2 []binding.Component[*oerCodec], extensible, hasExtensions bool) error {
	optCount := 0
	for _, list := range [2][]binding.Component[*oerCodec]{comps1, comps2} {
		for i := range list {
			sc := list[i].Schema
			if sc.Optional || sc.Default != nil {
				optCount++
			}
		}
	}
	preambleBits := optCount
	if extensible {
		preambleBits++
	}
	preambleStart := len(e.buf)
	preambleBytes := (preambleBits + 7) / 8
	for range preambleBytes {
		e.buf = append(e.buf, 0)
	}

	bitIdx := 0
	if extensible {
		if hasExtensions {
			bitmap(e.buf[preambleStart:]).set(0)
		}
		bitIdx = 1
	}
	for _, list := range [2][]binding.Component[*oerCodec]{comps1, comps2} {
		for i := range list {
			comp := &list[i]
			sc := comp.Schema
			if sc.Optional || sc.Default != nil {
				present, err := comp.Present(dv)
				if err != nil {
					return &EncodeError{dv, err}
				}
				idx := bitIdx
				bitIdx++
				if !present {
					continue
				}
				bitmap(e.buf[preambleStart:]).set(idx)
			}
			fv, err := comp.Field(dv)
			if err != nil {
				return &EncodeError{dv, err}
			}
			if err := e.encodeValue(comp.Binding, fv); err != nil {
				return err
			}
		}
	}
	return nil
}

// encodeChoice encodes a CHOICE value dv (Rec. ITU-T X.696, section 20).
func (e *encodeState) encodeChoice(b binding.Binding[*oerCodec], dv reflect.Value) error {
	if b.GetChoice == nil {
		return &asn1.UnsupportedTypeError{Type: b.Type}
	}
	comp, av, err := b.GetChoice(dv)
	if err != nil {
		return &EncodeError{dv, err}
	}
	tag, err := resolveChoiceTag(comp.Binding, av)
	if err != nil {
		return err
	}
	e.writeTag(tag)
	var isExtension bool
	for i := range b.Extensions {
		if &b.Extensions[i] == comp {
			isExtension = true
			break
		}
	}
	if isExtension {
		return e.withLengthDeterminant(func(e *encodeState) error {
			return e.encodeValue(comp.Binding, av)
		})
	}
	return e.encodeValue(comp.Binding, av)
}

// resolveChoiceTag returns the outermost OER tag for a chosen alternative value
// v under binding b. For an untagged CHOICE alternative it descends until a
// tagged alternative is reached (Rec. ITU-T X.696, section 20.1, Note 3).
func resolveChoiceTag(b binding.Binding[*oerCodec], v reflect.Value) (asn1.Tag, error) {
	for range maxDepth {
		if tag := b.OuterTag(); tag != 0 {
			return tag, nil
		}
		if b.Schema.Builtin == asn1.BuiltinOpen {
			return 0, &asn1.UnsupportedTypeError{
				Type: b.Type,
				Err:  errors.New("untagged open type alternative in CHOICE is not allowed in OER"),
			}
		}
		dv, err := binding.Deref(v)
		if err != nil {
			return 0, &EncodeError{v, err}
		}
		if b.IsDeferred() {
			b, err = b.BindDeferred(dv)
			if err != nil {
				return 0, &asn1.UnsupportedTypeError{Type: dv.Type(), Err: err}
			}
		}
		if b.Valuer != nil {
			var rv reflect.Value
			b, rv, err = b.InvokeValuer(dv)
			if err != nil {
				return 0, &EncodeError{dv, err}
			}
			dv = rv
		}
		if b.GetChoice == nil {
			return 0, &asn1.UnsupportedTypeError{Type: b.Type}
		}
		comp, av, err := b.GetChoice(dv)
		if err != nil {
			return 0, &EncodeError{dv, err}
		}
		b = comp.Binding
		v = av
	}
	return 0, &EncodeError{v, errors.New("data value nested too deeply")}
}

// encodeList encodes a SEQUENCE OF or SET OF value dv (Rec. ITU-T X.696,
// sections 17, 19, and 31.7 to 31.8).
func (e *encodeState) encodeList(b binding.Binding[*oerCodec], dv reflect.Value) error {
	if b.Index == nil && b.Elems == nil {
		return &asn1.UnsupportedTypeError{Type: b.Type}
	}
	if b.Schema.Builtin == asn1.BuiltinSetOf && options.Test(e.opts, options.FlagSortedSetOf) {
		return e.encodeSortedSetOf(b, dv)
	}
	if b.Index != nil {
		n := b.Len(dv)
		if err := b.ValidateSize(n); err != nil {
			return &EncodeError{dv, err}
		}
		e.writeQuantity(n)
		for i := range n {
			if err := e.encodeValue(b.Elem, b.Index(dv, i)); err != nil {
				return err
			}
		}
		return nil
	}

	return e.withQuantity(func(e *encodeState) (int, error) {
		count := 0
		for ev := range b.Elems(dv) {
			count++
			if err := b.ValidateMaxSize(count); err != nil {
				return 0, &EncodeError{dv, err}
			}
			if err := e.encodeValue(b.Elem, ev); err != nil {
				return 0, err
			}
		}
		if err := b.ValidateSize(count); err != nil {
			return 0, &EncodeError{dv, err}
		}
		return count, nil
	})
}

// encodeSortedSetOf encodes each SET OF element into a scratch buffer, sorts
// the encodings using right-zero-padded comparison (Rec. ITU-T X.696, section
// 31.8), and appends the quantity and sorted elements to e.buf.
func (e *encodeState) encodeSortedSetOf(b binding.Binding[*oerCodec], dv reflect.Value) error {
	sub := newEncodeState(e.opts)
	sub.depth = e.depth
	defer sub.release()

	switch {
	case b.Index != nil:
		n := b.Len(dv)
		if err := b.ValidateSize(n); err != nil {
			return &EncodeError{dv, err}
		}
		sub.spans = slices.Grow(sub.spans[:0], n)
		for i := range n {
			start := len(sub.buf)
			if err := sub.encodeValue(b.Elem, b.Index(dv, i)); err != nil {
				return err
			}
			sub.spans = append(sub.spans, elemSpan{start: start, end: len(sub.buf)})
		}
	default:
		count := 0
		for ev := range b.Elems(dv) {
			count++
			if err := b.ValidateMaxSize(count); err != nil {
				return &EncodeError{dv, err}
			}
			start := len(sub.buf)
			if err := sub.encodeValue(b.Elem, ev); err != nil {
				return err
			}
			sub.spans = append(sub.spans, elemSpan{start: start, end: len(sub.buf)})
		}
		if err := b.ValidateSize(count); err != nil {
			return &EncodeError{dv, err}
		}
	}

	slices.SortStableFunc(sub.spans, func(a, b elemSpan) int {
		// An encoding is never a prefix of another encoding of the same type,
		// so the zero padding has no effect on the order.
		return bytes.Compare(sub.buf[a.start:a.end], sub.buf[b.start:b.end])
	})
	e.writeQuantity(len(sub.spans))
	for _, sp := range sub.spans {
		e.writeBytes(sub.buf[sp.start:sp.end])
	}
	return nil
}

// writeByte appends b to e.buf.
func (e *encodeState) writeByte(b byte) {
	e.buf = append(e.buf, b)
}

// writeBytes appends p to e.buf.
func (e *encodeState) writeBytes(p []byte) {
	e.buf = append(e.buf, p...)
}

// writeString appends s to e.buf.
func (e *encodeState) writeString(s string) {
	e.buf = append(e.buf, s...)
}

// writeLengthDeterminant writes the minimal OER length determinant for n (Rec.
// ITU-T X.696, section 8.6). n must be non-negative.
func (e *encodeState) writeLengthDeterminant(n int) {
	e.buf = appendLengthDeterminant(e.buf, n)
}

// writeQuantity writes the minimal OER quantity field for n (Rec. ITU-T X.696,
// section 17.2). n must be non-negative.
func (e *encodeState) writeQuantity(n int) {
	e.buf = appendQuantity(e.buf, n)
}

// writeTag writes the OER encoding of tag (Rec. ITU-T X.696, section 8.7).
func (e *encodeState) writeTag(tag asn1.Tag) {
	classBits := byte(tag.Class() >> 8)
	num := tag.Number()
	if num < 63 {
		e.buf = append(e.buf, classBits|byte(num))
		return
	}
	e.buf = append(e.buf, classBits|0x3F)
	e.buf = vlq.Append(e.buf, num)
}

// withLengthDeterminant runs fn and prefixes the octets appended to e.buf with
// their OER length determinant (Rec. ITU-T X.696, section 8.6).
func (e *encodeState) withLengthDeterminant(fn func(*encodeState) error) error {
	start := len(e.buf)
	e.buf = append(e.buf, 0)
	if err := fn(e); err != nil {
		return err
	}
	n := len(e.buf) - start - 1
	if n < 128 {
		e.buf[start] = byte(n)
		return nil
	}
	var prefix [9]byte
	e.buf = slices.Replace(e.buf, start, start+1, appendLengthDeterminant(prefix[:0], n)...)
	return nil
}

// withQuantity runs fn and prefixes the octets appended to e.buf with the OER
// quantity field for the count returned by fn (Rec. ITU-T X.696, section 17.2).
func (e *encodeState) withQuantity(fn func(*encodeState) (int, error)) error {
	start := len(e.buf)
	e.buf = append(e.buf, 0, 0)
	count, err := fn(e)
	if err != nil {
		return err
	}
	var prefix [9]byte
	e.buf = slices.Replace(e.buf, start, start+2, appendQuantity(prefix[:0], count)...)
	return nil
}

//endregion

//region wire primitives

// appendLengthDeterminant appends the minimal OER length determinant for n to dst (Rec.
// ITU-T X.696, section 8.6). n must be non-negative.
func appendLengthDeterminant(dst []byte, n int) []byte {
	if n < 128 {
		return append(dst, byte(n))
	}
	numBytes := (bits.Len64(uint64(n)) + 7) / 8
	dst = append(dst, 0x80|byte(numBytes))
	for shift := (numBytes - 1) * 8; shift >= 0; shift -= 8 {
		dst = append(dst, byte(n>>shift))
	}
	return dst
}

// appendQuantity appends the minimal OER quantity field (length determinant +
// variable-size unsigned integer) for n to dst (Rec. ITU-T X.696, section
// 17.2). n must be non-negative.
func appendQuantity(dst []byte, n int) []byte {
	numBytes := max(1, (bits.Len64(uint64(n))+7)/8)
	dst = append(dst, byte(numBytes))
	for shift := (numBytes - 1) * 8; shift >= 0; shift -= 8 {
		dst = append(dst, byte(n>>shift))
	}
	return dst
}

//endregion

//region encoding functions

// Marshal returns the OER encoding of v. The options apply to the data value.
//
// See [codello.dev/asn1] for how ASN.1 schemas and Go values map to each other.
// If v cannot be encoded for its schema, Marshal returns an
// [asn1.UnsupportedTypeError]. If a value is not valid for its ASN.1 type,
// Marshal returns an [EncodeError].
func Marshal(v any, opts ...asn1.Option) ([]byte, error) {
	rv := reflect.ValueOf(v)
	b, err := bindings.BindEncode(rv, options.NewTypeOptions(opts...))
	if err != nil {
		return nil, err
	}
	e := newEncodeState(options.New(opts...))
	defer e.release()
	if err := e.encodeValue(b, rv); err != nil {
		return nil, err
	}
	if cap(e.buf) > maxPooledBufSize {
		// The pool does not keep this buffer, so the caller can own it.
		out := e.buf
		e.buf = nil
		return out, nil
	}
	out := make([]byte, len(e.buf))
	copy(out, e.buf)
	return out, nil
}

// MarshalWrite writes the OER encoding of v to w. See [Marshal] for details.
func MarshalWrite(w io.Writer, v any, opts ...asn1.Option) error {
	rv := reflect.ValueOf(v)
	b, err := bindings.BindEncode(rv, options.NewTypeOptions(opts...))
	if err != nil {
		return err
	}
	e := newEncodeState(options.New(opts...))
	defer e.release()
	if err := e.encodeValue(b, rv); err != nil {
		return err
	}
	if len(e.buf) == 0 {
		return nil
	}
	_, err = w.Write(e.buf)
	return err
}

//endregion
