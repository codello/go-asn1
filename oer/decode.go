package oer

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/vlq"
)

//region error types

// A SyntaxError indicates that the input bytes are not a valid OER encoding
// under the active options, for example an invalid length determinant.
//
// For data that is valid OER but does not satisfy the target Go type or schema
// constraints, see [StructuralError].
type SyntaxError struct {
	ByteOffset int64 // byte offset within the value being decoded
	Err        error // underlying error
}

func (e *SyntaxError) Error() string {
	var s strings.Builder
	s.WriteString("oer: syntax error")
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

// A StructuralError indicates that the OER data is syntactically valid, but
// does not fit the target Go type.
//
// See also [SyntaxError].
type StructuralError struct {
	Type       reflect.Type // Go type that receives the data value
	ByteOffset int64        // byte offset within the value being decoded
	Err        error        // underlying error
}

func (e *StructuralError) Error() string {
	var s strings.Builder
	s.WriteString("oer: structural error")
	if e.Type != nil {
		s.WriteString(" decoding into ")
		s.WriteString(e.Type.String())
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

//region type decodeReader

// errLimitExceeded is returned by [decodeReader] when a read exceeds the active
// limit.
var errLimitExceeded = errors.New("read exceeds limit")

// decodeReader implements an [io.Reader] and [io.ByteReader] backed by a byte
// slice or another reader. Similar to [io.LimitReader] it can be limited to a
// certain number of bytes before reading returns [errLimitExceeded].
//
// Backing readers are pooled to avoid allocations.
type decodeReader struct {
	r    io.Reader
	bytr io.ByteReader
	raw  bytes.Reader
	br   *bufio.Reader
	one  [1]byte // single-byte buffer when r does not implement io.ByteReader

	offset   int64 // number of bytes read since the last reset
	end      int64 // offset at which the active limit ends
	allowEOF bool  // true before the first byte of an unbuffered read
}

// reset releases backing resources held by r. After reset returns r is not
// usable. Call [decodeReader.resetBytes], [decodeReader.resetBuffered], or
// [decodeReader.resetUnbuffered] before reusing r.
func (r *decodeReader) reset() {
	r.r = nil
	r.bytr = nil
	r.raw.Reset(nil)
	if r.br != nil {
		r.br.Reset(nil)
	}
	r.end = math.MaxInt64
	r.offset = 0
	r.allowEOF = false
}

// resetBytes releases backing resources held by r and prepares it to read from
// the given byte slice.
func (r *decodeReader) resetBytes(b []byte) {
	r.reset()
	r.raw.Reset(b)
	r.r = &r.raw
	r.bytr = &r.raw
}

// resetBuffered releases backing resources held by r and prepares it to read
// from src. Unless src implements [io.ByteReader], r will buffer reads from
// src.
func (r *decodeReader) resetBuffered(src io.Reader) {
	r.reset()
	if br, ok := src.(io.ByteReader); ok {
		r.r = src
		r.bytr = br
		return
	}
	if r.br == nil {
		r.br = bufio.NewReader(src)
	} else {
		r.br.Reset(src)
	}
	r.r = r.br
	r.bytr = r.br
}

// resetUnbuffered releases backing resources held by r and prepares it to read
// from src. For efficient reading, src should implement [io.ByteReader].
func (r *decodeReader) resetUnbuffered(src io.Reader) {
	r.reset()
	r.r = src
	r.bytr, _ = src.(io.ByteReader)
	r.allowEOF = true
}

// pushLimit limits r to the next n bytes and returns the previous limit for
// [decodeReader.popLimit]. It returns [errLimitExceeded] if n exceeds the
// active limit.
func (r *decodeReader) pushLimit(n int) (prev int64, err error) {
	if int64(n) > r.end-r.offset {
		return 0, errLimitExceeded
	}
	prev, r.end = r.end, r.offset+int64(n)
	return prev, nil
}

// popLimit restores the limit prev and returns the number of bytes that were
// left unread within the limit it replaces.
func (r *decodeReader) popLimit(prev int64) int64 {
	rem := r.end - r.offset
	r.end = prev
	return rem
}

// Read implements [io.Reader].
func (r *decodeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.offset == r.end {
		return 0, errLimitExceeded
	}
	p = p[:min(int64(len(p)), r.end-r.offset)]
	n, err := r.r.Read(p)
	r.offset += int64(n)
	if n > 0 {
		r.allowEOF = false
		return n, err
	}
	return 0, r.mapEOF(err)
}

func (r *decodeReader) ReadByte() (byte, error) {
	if r.offset == r.end {
		return 0, errLimitExceeded
	}
	var b byte
	var err error
	if r.bytr != nil {
		b, err = r.bytr.ReadByte()
	} else {
		_, err = io.ReadFull(r.r, r.one[:])
		b = r.one[0]
	}
	if err != nil {
		return 0, r.mapEOF(err)
	}
	r.offset++
	r.allowEOF = false
	return b, nil
}

// AppendTo appends the next n bytes from r to dst and returns the extended
// buffer. If an error occurs, AppendTo returns the bytes that have been
// appended up to the error.
func (r *decodeReader) AppendTo(dst []byte, n int) ([]byte, error) {
	if n < 0 {
		return dst, errors.New("oer: negative count")
	}
	if n == 0 {
		return dst, nil
	}
	for rem := n; rem > 0; {
		chunk := min(rem, maxReadChunk)
		dst = slices.Grow(dst, chunk)
		start := len(dst)
		dst = dst[:start+chunk]
		nr, err := io.ReadFull(r, dst[start:])
		dst = dst[:start+nr]
		if err != nil {
			return dst, err
		}
		rem -= nr
	}
	return dst, nil
}

// Discard skips the next n bytes, returning the number of bytes discarded.
// If Discard skips fewer than n bytes, it also returns an error.
func (r *decodeReader) Discard(n int) (int, error) {
	if n < 0 {
		return 0, errors.New("oer: negative count")
	}
	if n == 0 {
		return 0, nil
	}
	discarded, err := io.CopyN(io.Discard, r, int64(n))
	return int(discarded), r.mapEOF(err)
}

// Offset returns the number of bytes read so far.
func (r *decodeReader) Offset() int64 { return r.offset }

// atEOF reports whether the underlying buffered/slice reader has no unread
// bytes remaining.
func (r *decodeReader) atEOF() (bool, error) {
	_, err := r.bytr.ReadByte()
	if err == io.EOF {
		return true, nil
	}
	return false, err
}

func (r *decodeReader) mapEOF(err error) error {
	if err == io.EOF && !r.allowEOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

//endregion

//region type decodeState

// decodeState holds the pooled working state of one [Unmarshal],
// [UnmarshalRead], or [UnmarshalDecode] call.
type decodeState struct {
	opts  asn1.Options
	r     decodeReader
	depth int

	zeroWidthCount int
	expectedTag    asn1.Tag // required tag for the next nested untagged CHOICE, or 0
	scratch        []byte   // reusable buffer for temporary reads
}

var decodeStatePool = sync.Pool{New: func() any { return new(decodeState) }}

// newDecodeState returns a pooled [decodeState] configured with opts. Call
// [decodeState.release] when done.
func newDecodeState(opts asn1.Options) *decodeState {
	d := decodeStatePool.Get().(*decodeState)
	d.opts = opts
	return d
}

// release clears all input references on d and returns it to the pool.
func (d *decodeState) release() {
	d.opts = asn1.Options{}
	d.r.reset()
	d.depth = 0
	d.zeroWidthCount = 0
	d.expectedTag = 0
	if cap(d.scratch) > maxPooledBufSize {
		d.scratch = nil
	} else {
		d.scratch = d.scratch[:0]
	}
	decodeStatePool.Put(d)
}

// decodeValue decodes one OER value from d into v under binding b.
func (d *decodeState) decodeValue(b binding.Binding[*oerCodec], v reflect.Value) error {
	if d.depth >= maxDepth {
		return &SyntaxError{ByteOffset: d.r.Offset(), Err: errors.New("data value nested too deeply")}
	}
	d.depth++
	var err error
	if b.IsDeferred() {
		err = d.decodeDeferred(b, v)
	} else {
		err = d.decodeConcrete(b, v)
	}
	d.depth--
	return err
}

// decodeDeferred resolves a deferred empty-interface target v and decodes the
// next OER value into it.
func (d *decodeState) decodeDeferred(b binding.Binding[*oerCodec], v reflect.Value) error {
	var inner binding.Binding[*oerCodec]
	var target binding.Target
	var err error
	if b.Schema.Builtin == asn1.BuiltinOpen {
		inner, target, err = b.AllocOpen(v, reflect.TypeFor[RawValue](), &asn1.Schema{Builtin: asn1.BuiltinOpen})
	} else {
		inner, target, err = b.AllocDeferred(v)
	}
	if err != nil {
		return err
	}
	if err := d.decodeConcrete(inner, target.Value); err != nil {
		return err
	}
	target.Commit()
	return nil
}

// decodeConcrete decodes an OER value into v under non-deferred binding b.
func (d *decodeState) decodeConcrete(b binding.Binding[*oerCodec], v reflect.Value) error {
	var dv reflect.Value
	var skipped bool
	var err error
	hasCustom := (b.Codec != nil && b.Codec.unmarshal != nil) || b.ValueSetter != nil
	if !hasCustom && b.Schema.Builtin == asn1.BuiltinChoice {
		skipped, err = d.decodeChoice(b, v)
		dv = v
	} else {
		dv, err = binding.Alloc(v)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: v, Err: err}
		}
		switch {
		case b.Codec != nil && b.Codec.unmarshal != nil:
			err = b.Codec.unmarshal(d, b, dv)
		case b.ValueSetter != nil:
			err = d.decodeValueSetter(b, dv)
		case b.Schema.Builtin == asn1.BuiltinSequence, b.Schema.Builtin == asn1.BuiltinSet:
			err = d.decodeStruct(b, dv)
		case b.Schema.Builtin == asn1.BuiltinSequenceOf, b.Schema.Builtin == asn1.BuiltinSetOf:
			err = d.decodeList(b, dv)
		case b.Set != nil:
			err = d.decodeScalar(b, dv)
		default:
			return &asn1.InvalidDecodeError{Value: dv}
		}
	}
	if err != nil {
		return err
	}
	if skipped {
		return nil
	}
	if err := b.Validate(dv, d.opts); err != nil {
		return &StructuralError{Type: b.Type, ByteOffset: d.r.Offset(), Err: err}
	}
	return nil
}

// decodeValueSetter invokes b.ValueSetter on dv and wraps value-level errors
// returned by SetASN1Value in [*StructuralError].
func (d *decodeState) decodeValueSetter(b binding.Binding[*oerCodec], dv reflect.Value) error {
	var decodeErr error
	err := b.InvokeValueSetter(dv, func(inner binding.Binding[*oerCodec], tdv reflect.Value) error {
		if b.Schema.Builtin == asn1.BuiltinOpen && inner.Schema.Builtin != asn1.BuiltinOpen {
			decodeErr = d.withLengthDeterminant(func(d *decodeState) error {
				return d.decodeValue(inner, tdv)
			})
			return decodeErr
		}
		decodeErr = d.decodeValue(inner, tdv)
		return decodeErr
	})
	if err == nil || (decodeErr != nil && errors.Is(err, decodeErr)) {
		return err
	}
	if _, ok := errors.AsType[*asn1.InvalidDecodeError](err); ok {
		return err
	}
	if _, ok := errors.AsType[*SyntaxError](err); ok {
		return err
	}
	if _, ok := errors.AsType[*StructuralError](err); ok {
		return err
	}
	return &StructuralError{Type: b.Type, ByteOffset: d.r.Offset(), Err: err}
}

// decodeStruct decodes an OER SEQUENCE or SET into struct value dv (Rec. ITU-T
// X.696, sections 16 and 18).
func (d *decodeState) decodeStruct(b binding.Binding[*oerCodec], dv reflect.Value) error {
	extBit, _, err := d.decodeComponents(b.Type, dv, b.Components, b.Components2, b.Schema.Extensible)
	if err != nil {
		return err
	}
	if !b.Schema.Extensible {
		return nil
	}
	if !extBit {
		// Assign DEFAULT values for standalone extension additions.
		for i := range b.Extensions {
			comp := &b.Extensions[i]
			if comp.Schema.ExtensionGroup == 0 && comp.SetDefault != nil {
				if err := comp.SetDefault(dv); err != nil {
					return &StructuralError{Type: b.Type, ByteOffset: d.r.Offset(), Err: err}
				}
			}
		}
		return nil
	}

	// Decode extension addition presence bitmap (Rec. ITU-T X.696, section 16.4).
	bitmapOff := d.r.Offset()
	bitmapLen, err := d.readLengthDeterminant()
	if err != nil {
		return err
	}
	if bitmapLen < 2 {
		return &SyntaxError{ByteOffset: bitmapOff, Err: errors.New("empty extension addition presence bitmap")}
	}
	unusedBits, err := d.r.ReadByte()
	if err != nil {
		return err
	}
	if unusedBits > 7 {
		return &SyntaxError{ByteOffset: bitmapOff, Err: fmt.Errorf("invalid unused bits %d in extension presence bitmap", unusedBits)}
	}
	numOctets := bitmapLen - 1
	var stackBitmap [16]byte
	var presence bitmap
	if numOctets <= len(stackBitmap) {
		presence = stackBitmap[:numOctets]
		for i := range presence {
			presence[i], err = d.r.ReadByte()
			if err != nil {
				return err
			}
		}
	} else {
		presence, err = d.r.AppendTo(nil, numOctets)
		if err != nil {
			return err
		}
	}
	if unusedBits > 0 && presence[len(presence)-1]&((1<<unusedBits)-1) != 0 {
		return &SyntaxError{ByteOffset: bitmapOff, Err: errors.New("non-zero unused bits in extension presence bitmap")}
	}
	if !slices.ContainsFunc(presence, func(x byte) bool { return x != 0 }) {
		return &SyntaxError{ByteOffset: bitmapOff, Err: errors.New("extension bit set with empty extension presence bitmap")}
	}

	bitIdx := 0
	for group := range extensionAdditions(b.Extensions) {
		comp := &group[0]
		isGroup := comp.Schema.ExtensionGroup > 0
		present := presence.get(bitIdx)
		bitIdx++

		if !present {
			if !isGroup && comp.SetDefault != nil {
				if err := comp.SetDefault(dv); err != nil {
					return &StructuralError{Type: b.Type, ByteOffset: d.r.Offset(), Err: err}
				}
			}
			continue
		}
		if isGroup {
			if err := d.withLengthDeterminant(func(d *decodeState) error {
				off := d.r.Offset()
				_, anyPresent, err := d.decodeComponents(b.Type, dv, group, nil, false)
				if err != nil {
					return err
				}
				if !anyPresent {
					return &SyntaxError{ByteOffset: off, Err: errors.New("present extension addition group has no present components")}
				}
				return nil
			}); err != nil {
				return err
			}
			continue
		}
		fv, err := comp.AllocField(dv)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: dv, Err: err}
		}
		if err := d.withLengthDeterminant(func(d *decodeState) error {
			return d.decodeValue(comp.Binding, fv)
		}); err != nil {
			return err
		}
	}

	// Skip unknown trailing extension additions (Rec. ITU-T X.696, section 16.5).
	for ; bitIdx < len(presence)*8; bitIdx++ {
		if presence.get(bitIdx) {
			if err := d.skipLengthPrefixed(); err != nil {
				return err
			}
		}
	}
	return nil
}

// decodeComponents reads the preamble and component values for comps1 followed
// by comps2. If extensible is true, it returns the extension bit and whether at
// least one component was present.
func (d *decodeState) decodeComponents(typ reflect.Type, dv reflect.Value, comps1, comps2 []binding.Component[*oerCodec], extensible bool) (extBit, anyPresent bool, err error) {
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
	preambleBytes := (preambleBits + 7) / 8

	// preambles up to 16 bytes can stay on the stack
	var stackPreamble [16]byte
	preamble := bitmap(stackPreamble[:min(preambleBytes, len(stackPreamble))])
	if preambleBytes > len(stackPreamble) {
		preamble = make([]byte, preambleBytes)
	}
	if preambleBytes > 0 {
		off := d.r.Offset()
		for i := range preamble {
			preamble[i], err = d.r.ReadByte()
			if err != nil {
				return false, false, err
			}
		}
		unused := preambleBytes*8 - preambleBits
		if unused > 0 && preamble[preambleBytes-1]&((1<<unused)-1) != 0 {
			return false, false, &SyntaxError{ByteOffset: off, Err: errors.New("non-zero unused bits in preamble")}
		}
		extBit = extensible && preamble.get(0)
	}

	bitIdx := 0
	if extensible {
		bitIdx = 1
	}
	for _, list := range [2][]binding.Component[*oerCodec]{comps1, comps2} {
		for i := range list {
			comp := &list[i]
			sc := comp.Schema
			present := true
			if sc.Optional || sc.Default != nil {
				present = preamble.get(bitIdx)
				bitIdx++
			}
			if !present {
				if comp.SetDefault != nil {
					if err := comp.SetDefault(dv); err != nil {
						return false, false, &StructuralError{Type: typ, ByteOffset: d.r.Offset(), Err: err}
					}
				}
				continue
			}
			anyPresent = true
			fv, err := comp.AllocField(dv)
			if err != nil {
				return false, false, &asn1.InvalidDecodeError{Value: dv, Err: err}
			}
			if err := d.decodeValue(comp.Binding, fv); err != nil {
				return false, false, err
			}
		}
	}
	return extBit, anyPresent, nil
}

// decodeChoice decodes an OER CHOICE value into v under binding b (Rec. ITU-T
// X.696, section 20). It reports unknown == true when an unknown extension
// alternative was skipped.
func (d *decodeState) decodeChoice(b binding.Binding[*oerCodec], v reflect.Value) (unknown bool, err error) {
	expectedTag := d.expectedTag
	d.expectedTag = 0
	if b.AllocChoice == nil {
		return false, &asn1.InvalidDecodeError{Value: v}
	}
	tagOff := d.r.Offset()
	tag, err := d.readTag()
	if err != nil {
		return false, err
	}
	if expectedTag != 0 && tag != expectedTag {
		return false, &SyntaxError{
			ByteOffset: tagOff,
			Err:        fmt.Errorf("nested untagged CHOICE tag %s does not match outer tag %s", tag, expectedTag),
		}
	}

	for extIdx, list := range [2][]binding.Component[*oerCodec]{b.Components, b.Extensions} {
		for i := range list {
			comp := &list[i]
			if !comp.MatchesTag(tag) {
				continue
			}
			if comp.OuterTag() == 0 && comp.Binding.Schema.Builtin == asn1.BuiltinOpen {
				return false, &asn1.InvalidDecodeError{
					Value: v,
					Err:   errors.New("untagged open type alternative in CHOICE is not allowed in OER"),
				}
			}
			target, err := b.AllocChoice(v, comp)
			if err != nil {
				return false, err
			}
			// Enforce inner tag consistency only when the selected alternative
			// is an untagged CHOICE.
			if comp.OuterTag() == 0 {
				d.expectedTag = tag
			}
			if extIdx == 1 {
				err = d.withLengthDeterminant(func(d *decodeState) error {
					return d.decodeValue(comp.Binding, target.Value)
				})
			} else {
				err = d.decodeValue(comp.Binding, target.Value)
			}
			d.expectedTag = 0
			if err != nil {
				return false, err
			}
			target.Commit()
			return false, nil
		}
	}

	if !b.Schema.Extensible {
		return false, &StructuralError{
			Type:       b.Type,
			ByteOffset: tagOff,
			Err:        fmt.Errorf("unexpected tag %s for CHOICE", tag),
		}
	}

	// Unknown extension alternative: zero target and skip its open-type value.
	dv, err := binding.Alloc(v)
	if err != nil {
		return false, &asn1.InvalidDecodeError{Value: v, Err: err}
	}
	dv.SetZero()
	if err := d.skipLengthPrefixed(); err != nil {
		return false, err
	}
	return true, nil
}

// decodeList decodes an OER SEQUENCE OF or SET OF into slice or array dv (Rec.
// ITU-T X.696, sections 17 and 19).
func (d *decodeState) decodeList(b binding.Binding[*oerCodec], dv reflect.Value) error {
	if b.Append == nil {
		return &asn1.InvalidDecodeError{Value: dv}
	}
	off := d.r.Offset()
	count, err := d.readQuantity()
	if err != nil {
		return err
	}
	if err := b.ValidateSize(count); err != nil {
		return &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
	}
	if b.Reset != nil {
		b.Reset(dv)
	}
	for i := range count {
		elemStart := d.r.Offset()
		slot, err := b.Append(dv, i)
		if err != nil {
			return &StructuralError{Type: b.Type, ByteOffset: d.r.Offset(), Err: err}
		}
		if err := d.decodeValue(b.Elem, slot); err != nil {
			return err
		}
		if d.r.Offset() == elemStart {
			d.zeroWidthCount++
			if d.zeroWidthCount > maxZeroWidthElements {
				return &SyntaxError{ByteOffset: d.r.Offset(), Err: errors.New("too many zero-octet list elements")}
			}
		}
	}
	if b.Finalize != nil {
		if err := b.Finalize(dv, count); err != nil {
			return &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
		}
	}
	return nil
}

// readScratch reads n bytes into d.scratch and returns a temporary view.
// Callers must not retain the returned slice beyond the next readScratch call
// on d.
func (d *decodeState) readScratch(n int) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	bs, err := d.r.AppendTo(d.scratch[:0], n)
	if err != nil {
		return nil, err
	}
	d.scratch = bs
	return bs, nil
}

// readContents reads an OER length determinant and the octets that follow it.
// Callers must not retain the returned slice beyond the next readScratch call
// on d.
func (d *decodeState) readContents() ([]byte, error) {
	n, err := d.readLengthDeterminant()
	if err != nil {
		return nil, err
	}
	return d.readScratch(n)
}

// readLengthDeterminant reads an OER length determinant (Rec. ITU-T X.696,
// section 8.6).
func (d *decodeState) readLengthDeterminant() (int, error) {
	off := d.r.Offset()
	b, err := d.r.ReadByte()
	if err != nil {
		return 0, err
	}
	if b < 0x80 {
		return int(b), nil
	}
	n := int(b & 0x7F)
	if n == 0 {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("invalid length determinant 0x80")}
	}
	minimal := options.Test(d.opts, options.FlagMinimalLength)
	var v uint64
	sig := 0
	for i := range n {
		c, err := d.r.ReadByte()
		if err != nil {
			return 0, err
		}
		if i == 0 && minimal && c == 0 {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("length determinant is not minimally encoded")}
		}
		if sig == 0 && c == 0 {
			continue
		}
		sig++
		if sig > 8 {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("length determinant overflows int")}
		}
		v = v<<8 | uint64(c)
	}
	if v > uint64(math.MaxInt) {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("length determinant overflows int")}
	}
	if minimal && v < 128 {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("length determinant is not minimally encoded")}
	}
	return int(v), nil
}

// readQuantity reads an OER SEQUENCE OF / SET OF quantity field (Rec. ITU-T
// X.696, sections 17.2 and 31.7).
func (d *decodeState) readQuantity() (int, error) {
	off := d.r.Offset()
	nLen, err := d.readLengthDeterminant()
	if err != nil {
		return 0, err
	}
	if nLen == 0 {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("empty quantity field")}
	}
	minimal := options.Test(d.opts, options.FlagMinimalIntegers)
	var v uint64
	sig := 0
	for i := range nLen {
		c, err := d.r.ReadByte()
		if err != nil {
			return 0, err
		}
		if i == 0 && minimal && nLen > 1 && c == 0 {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("quantity is not minimally encoded")}
		}
		if sig == 0 && c == 0 {
			continue
		}
		sig++
		if sig > 8 {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("quantity overflows int")}
		}
		v = v<<8 | uint64(c)
	}
	if v > uint64(math.MaxInt) {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("quantity overflows int")}
	}
	return int(v), nil
}

// readTag reads an OER tag (Rec. ITU-T X.696, section 8.7).
func (d *decodeState) readTag() (asn1.Tag, error) {
	off := d.r.Offset()
	b, err := d.r.ReadByte()
	if err != nil {
		return 0, err
	}
	class := asn1.Class(b&0xC0) << 8
	num := uint(b & 0x3F)
	if num < 0x3F {
		tag := class | asn1.Tag(num)
		if tag == asn1.TagReserved {
			return 0, &SyntaxError{ByteOffset: off, Err: errors.New("reserved tag [UNIVERSAL 0]")}
		}
		return tag, nil
	}
	num, err = vlq.ReadMinimal[uint](&d.r)
	if err != nil {
		if errors.Is(err, vlq.ErrNotMinimal) || errors.Is(err, vlq.ErrOverflow) {
			return 0, &SyntaxError{ByteOffset: off, Err: err}
		}
		return 0, err
	}
	if num < 63 {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("tag number below 63 in long form")}
	}
	if num > asn1.MaxTag {
		return 0, &SyntaxError{ByteOffset: off, Err: errors.New("tag number exceeds maximum")}
	}
	return class | asn1.Tag(num), nil
}

// withLengthDeterminant reads an OER length determinant (Rec. ITU-T X.696,
// section 8.6), runs fn within a bounded window of that exact length, and
// verifies that fn consumed every byte.
func (d *decodeState) withLengthDeterminant(fn func(*decodeState) error) error {
	off := d.r.Offset()
	n, err := d.readLengthDeterminant()
	if err != nil {
		return err
	}
	prev, err := d.r.pushLimit(n)
	if err != nil {
		return &SyntaxError{ByteOffset: off, Err: errors.New("value exceeds enclosing length")}
	}
	err = fn(d)
	rem := d.r.popLimit(prev)
	if err != nil {
		if errors.Is(err, errLimitExceeded) {
			return &SyntaxError{ByteOffset: d.r.Offset(), Err: errors.New("value exceeds declared length")}
		}
		return err
	}
	if rem != 0 {
		return &SyntaxError{ByteOffset: d.r.Offset(), Err: errors.New("trailing bytes in value")}
	}
	return nil
}

// skipLengthPrefixed reads an OER length determinant and skips its payload
// bytes.
func (d *decodeState) skipLengthPrefixed() error {
	n, err := d.readLengthDeterminant()
	if err != nil {
		return err
	}
	_, err = d.r.Discard(n)
	return err
}

//endregion

//region decoding functions

// Unmarshal decodes the OER-encoded data value in b into the value pointed to
// by v. If b contains extra data after the data value, an error is returned.
//
// See [codello.dev/asn1] for how ASN.1 schemas and Go values map to each other.
// If v is nil, not a pointer, or incompatible with its schema, Unmarshal
// returns an [asn1.InvalidDecodeError]. Invalid encodings return a
// [SyntaxError], [StructuralError], or [io.ErrUnexpectedEOF].
func Unmarshal(b []byte, v any, opts ...asn1.Option) error {
	bind, target, err := bindings.BindDecode(reflect.ValueOf(v), options.NewTypeOptions(opts...))
	if err != nil {
		return err
	}
	d := newDecodeState(options.New(opts...))
	defer d.release()
	d.r.resetBytes(b)
	if err := d.decodeValue(bind, target); err != nil {
		return err
	}
	eof, err := d.r.atEOF()
	if err != nil {
		return err
	}
	if !eof {
		return errors.New("oer: extra data after data value")
	}
	return nil
}

// UnmarshalRead decodes the OER-encoded data value from r into the value
// pointed to by v and reads until [io.EOF]. If r does not implement
// [io.ByteReader], UnmarshalRead buffers it internally. If r contains extra
// data after the data value, an error is returned. See [Unmarshal] for details.
func UnmarshalRead(r io.Reader, v any, opts ...asn1.Option) error {
	bind, target, err := bindings.BindDecode(reflect.ValueOf(v), options.NewTypeOptions(opts...))
	if err != nil {
		return err
	}
	d := newDecodeState(options.New(opts...))
	defer d.release()
	d.r.resetBuffered(r)
	if err := d.decodeValue(bind, target); err != nil {
		return err
	}
	eof, err := d.r.atEOF()
	if err != nil {
		return err
	}
	if !eof {
		return errors.New("oer: extra data after data value")
	}
	return nil
}

// UnmarshalDecode decodes one OER-encoded data value from r into the value
// pointed to by v, reading only the bytes belonging to that value without
// reading ahead. For best performance, pass an [io.ByteReader] such as
// [*bufio.Reader] or [*bytes.Reader] to avoid expensive single-byte reads.
//
// If the first byte read from r returns [io.EOF], UnmarshalDecode returns
// [io.EOF]. Zero-octet OER values such as NULL do not read from r and return
// nil. See [Unmarshal] for other details.
func UnmarshalDecode(r io.Reader, v any, opts ...asn1.Option) error {
	bind, target, err := bindings.BindDecode(reflect.ValueOf(v), options.NewTypeOptions(opts...))
	if err != nil {
		return err
	}
	d := newDecodeState(options.New(opts...))
	defer d.release()
	d.r.resetUnbuffered(r)
	return d.decodeValue(bind, target)
}

//endregion
