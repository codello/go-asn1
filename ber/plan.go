// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

//region type encodePlan

// An encodePlan is the result of the first step of encoding. It consists of a
// list of data values (including end-of-contents markers) in the order in which
// they are written, so that the lengths of all data values can be computed
// known before the first byte is written.
type encodePlan struct {
	values []dataValue
	buf    []byte // shared buffer for contents of primitive data values, reused to save allocations
}

// addValue adds the data value for v to p. If v is omitted, addValue adds
// nothing to p.
func (p *encodePlan) addValue(v reflect.Value, params internal.FieldParameters) error {
	marshal, v, err := makeEncoder(v, params)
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
	p.values = append(p.values, dataValue{h: tlv.Header{Tag: tag, Length: len(data)}, data: data})
}

// beginConstructed adds a constructed data value. The following data values are
// its elements until endConstructed is called.
func (p *encodePlan) beginConstructed(tag asn1.Tag) {
	p.values = append(p.values, dataValue{h: tlv.Header{Tag: tag, Constructed: true}})
}

// endConstructed ends the innermost constructed data value that is not ended
// yet. It adds the end-of-contents.
func (p *encodePlan) endConstructed() {
	p.values = append(p.values, dataValue{})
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
	dv := &p.values[i]
	next = i + 1
	if dv.h.Constructed && dv.w == nil {
		length := 0
		for p.values[next].h != (tlv.Header{}) {
			var n int
			n, next = p.measure(next)
			length = tlv.CombinedLength(length, n)
		}
		dv.h.Length = length
		next++ // end-of-contents
	}
	return tlv.CombinedLength(tlv.HeaderSize(dv.h), dv.h.Length), next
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

//region type dataValue

// dataValue is a data value in an encodePlan. If w is not nil, w writes the
// data value. Otherwise, the data value is written from h and its contents.
type dataValue struct {
	h    tlv.Header
	data []byte // primitive: contents
	w    Writer
}

// write writes dv to e. For a constructed data value without a [Writer], write
// only writes the header. If dv has a Writer, write verifies that the Writer
// writes exactly the planned data value.
func (dv *dataValue) write(e *tlv.Encoder) error {
	if dv.w == nil {
		w, err := e.WriteHeader(dv.h)
		if err != nil || dv.h.Constructed || dv.h.Length == 0 {
			return err
		}
		_, err = w.Write(dv.data)
		return err
	}

	if err := tlvinternal.FinishPrimitive(e); err != nil {
		return err
	}
	depth := e.StackDepth()
	_, count := e.StackIndex(depth)
	tlvinternal.ExpectHeader(e, dv.h.Tag, dv.h.Constructed, dv.h.Length)
	err := dv.w.WriteBER(e, dv.h)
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
		return fmt.Errorf("ber: %T.WriteBER: must write exactly one data value", dv.w)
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
	if cap(s.values)*int(unsafe.Sizeof(dataValue{})) > maxSize {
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
