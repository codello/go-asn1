// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"errors"
	"io"
	"math"
	"slices"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/vlq"
)

//region ValueReader

// ValueReader reads the bytes of a primitive TLV value. At the end of the
// value, ValueReader returns [io.EOF]. This only indicates the end of a single
// value, not the end of the corresponding [Decoder] stream. If the underlying
// reader returns [io.EOF] before the value has been read completely,
// ValueReader returns [io.ErrUnexpectedEOF] instead.
//
// Errors from the underlying reader may be wrapped before being returned.
type ValueReader struct {
	d *Decoder
	n int // remaining number of bytes

	lr io.LimitedReader // used by Discard, saves an allocation
}

// isValid indicates whether v belongs to the current data value of its
// decoder.
func (v *ValueReader) isValid() bool {
	return v.d != nil
}

// Len returns the number of bytes in the unread portion of the value.
func (v *ValueReader) Len() int {
	if !v.isValid() {
		return 0
	}
	return v.n
}

// Header returns the header of the data value that v reads.
func (v *ValueReader) Header() Header {
	if !v.isValid() {
		panic("tlv: ValueReader used after the Decoder has advanced")
	}
	return v.d.curr.header
}

// Read implements [io.Reader].
func (v *ValueReader) Read(p []byte) (int, error) {
	if v.Len() == 0 {
		return 0, io.EOF
	}
	if len(p) > v.Len() {
		p = p[0:v.Len()]
	}
	n, err := v.d.br.Read(p)
	v.n -= n
	if err != nil && err != io.EOF {
		err = &ioError{"read", err}
	}
	if v.n == 0 {
		// if the underlying reader returns io.EOF with data and v.Len() == 0
		// we can pass through the EOF.
		return n, err
	}
	return n, noEOF(err)
}

// ReadByte implements [io.ByteReader].
func (v *ValueReader) ReadByte() (byte, error) {
	if v.Len() == 0 {
		return 0, io.EOF
	}
	b, err := v.d.br.ReadByte()
	if err == io.EOF {
		return 0, io.ErrUnexpectedEOF
	} else if err != nil {
		return 0, &ioError{"read", err}
	}
	v.n--
	return b, nil
}

// AppendTo appends the unread bytes of v to dst and returns the extended
// buffer. If an error occurs, AppendTo returns the bytes that have been
// appended up to the error.
func (v *ValueReader) AppendTo(dst []byte) ([]byte, error) {
	for v.Len() > 0 {
		if len(dst) == cap(dst) {
			dst = slices.Grow(dst, min(v.Len(), max(cap(dst), 512)))
		}
		n, err := v.Read(dst[len(dst):cap(dst)])
		dst = dst[:len(dst)+n]
		if err != nil && err != io.EOF {
			return dst, err
		}
	}
	return dst, nil
}

// Discard discards up to n bytes from v. It returns the number of bytes
// discarded. An error is returned iff discarded < n.
//
// If the underlying reader has a Discard method or implements [io.Seeker],
// Discard uses it to skip the bytes. If such a method returns
// [errors.ErrUnsupported], Discard uses another method.
func (v *ValueReader) Discard(n int) (discarded int, err error) {
	if n < 0 {
		return 0, errors.New("tlv: negative count")
	}

	l := v.Len()
	m := min(n, l)
	if m > 0 {
		discarded, err = discard(v.d.br, m, nil)
		if discarded == 0 && errors.Is(err, errors.ErrUnsupported) {
			// Read the bytes and drop them.
			v.lr = io.LimitedReader{R: v.d.br, N: int64(m)}
			var d int64
			d, err = io.Copy(io.Discard, &v.lr)
			v.lr = io.LimitedReader{}
			discarded = int(d)
			if err == nil && discarded < m {
				err = io.EOF
			}
		}
		v.n -= discarded
	}

	if err != nil && err != io.EOF {
		err = &ioError{"read", err}
	}
	if discarded < m {
		err = noEOF(err)
	} else if n > l {
		err = io.EOF
	}
	return discarded, err
}

//endregion

//region RawReader

// RawReader reads the encoding of one complete data value: the header, the
// contents and, for constructed values, the encodings of all nested values
// including end-of-contents markers. The bytes are identical to the input. At
// the end of the data value, RawReader returns [io.EOF].
//
// RawReader validates the TLV structure of the data value while it reads. It
// does not validate the contents of primitive values.
//
// Errors from the underlying reader may be wrapped before being returned.
type RawReader struct {
	d     *Decoder
	depth int    // stack depth of d before the data value
	hdr   []byte // unread header bytes, refers to d.peekBuf
	end   int64  // input offset after the data value, or -1 for indefinite length
}

// Len returns the number of bytes in the unread portion of the data value. If
// the data value uses the indefinite-length format, Len returns
// [LengthIndefinite].
func (r *RawReader) Len() int {
	if !r.isValid() {
		return 0
	}
	if r.end < 0 {
		return LengthIndefinite
	}
	return int(r.end - r.d.InputOffset())
}

// isValid indicates whether r belongs to the current data value of its
// decoder.
func (r *RawReader) isValid() bool {
	return r.d != nil
}

// done indicates whether all bytes of the data value have been read.
func (r *RawReader) done() bool {
	if len(r.hdr) > 0 {
		return false
	}
	depth := r.d.StackDepth()
	// A constructed data value ends with its end-of-contents. The decoder
	// advances past a primitive data value only in the next peekHeader call.
	return depth == r.depth ||
		depth == r.depth+1 && !r.d.curr.header.Constructed && r.d.val.n == 0
}

// next makes sure that r has unread header bytes or that r.d.val has unread
// content bytes. At the end of the data value, next returns io.EOF.
func (r *RawReader) next() error {
	if !r.isValid() {
		return io.EOF
	}
	for len(r.hdr) == 0 && (!r.d.val.isValid() || r.d.val.n == 0) {
		if r.done() {
			return io.EOF
		}
		h, err := r.d.peekHeader()
		if err != nil {
			return err
		}
		r.hdr = r.d.peekBuf[:r.d.peekLen]
		r.d.consumeHeader(h)
	}
	return nil
}

// Read implements [io.Reader].
func (r *RawReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := r.next(); err != nil {
		return 0, err
	}
	if len(r.hdr) > 0 {
		n := copy(p, r.hdr)
		r.hdr = r.hdr[n:]
		return n, nil
	}
	n, err := r.d.val.Read(p)
	if err == io.EOF {
		// end of a primitive value, not of the encoding
		err = nil
	}
	return n, err
}

// ReadByte implements [io.ByteReader].
func (r *RawReader) ReadByte() (byte, error) {
	if err := r.next(); err != nil {
		return 0, err
	}
	if len(r.hdr) > 0 {
		b := r.hdr[0]
		r.hdr = r.hdr[1:]
		return b, nil
	}
	return r.d.val.ReadByte()
}

// AppendTo appends the unread bytes of r to dst and returns the extended
// buffer. If an error occurs, AppendTo returns the bytes that have been
// appended up to the error.
func (r *RawReader) AppendTo(dst []byte) ([]byte, error) {
	for {
		// At the end of the data value, next finishes it in the decoder.
		if err := r.next(); err == io.EOF {
			return dst, nil
		} else if err != nil {
			return dst, err
		}
		if len(dst) == cap(dst) {
			dst = slices.Grow(dst, MinLength(r.Len(), max(cap(dst), 512)))
		}
		n, err := r.Read(dst[len(dst):cap(dst)])
		dst = dst[:len(dst)+n]
		if err != nil {
			return dst, err
		}
	}
}

// Discard discards up to n bytes from r. It returns the number of bytes
// discarded. An error is returned iff discarded < n. If r reaches the end of
// the data value, the error is [io.EOF].
func (r *RawReader) Discard(n int) (discarded int, err error) {
	if n < 0 {
		return 0, errors.New("tlv: negative count")
	}
	for discarded < n {
		if err = r.next(); err != nil {
			return discarded, err
		}
		var m int
		if len(r.hdr) > 0 {
			m = min(n-discarded, len(r.hdr))
			r.hdr = r.hdr[m:]
		} else if m, err = r.d.val.Discard(n - discarded); err == io.EOF {
			// end of a primitive value, not of the encoding
			err = nil
		}
		discarded += m
		if err != nil {
			return discarded, err
		}
	}
	return discarded, nil
}

//endregion

//region Decoder

// Decoder is a streaming decoder for the TLV format used by ASN.1 encoding
// rules such as BER, DER or CER. It is used to read a stream of top-level
// tag-length-value (TLV) constructs.
//
// Decoder can be used in the presence of transient errors from the underlying
// reader. A failed call can be retried to resume where it left off. This
// includes the [ValueReader] and [RawReader] returned by [Decoder.ReadHeader]
// and [Decoder.ReadRawValue]. Errors from the underlying reader may be wrapped
// before being returned.
type Decoder struct {
	state
	br interface {
		io.Reader
		io.ByteReader
	}
	buf bufferedReader // internal buffering
	val ValueReader    // reused, saves allocations
	raw RawReader      // reused, saves allocations
	opt asn1.Options

	// peekBuf stores the bytes read during the last ReadHeader operation so we can
	// recover from transient I/O errors. These bytes are relative to state.offset.
	// The maximum number of bytes for a valid header is:
	//   - 1 identifier byte
	//   - 2 bytes for the long-form tag (more would be too large or not minimally encoded)
	//   - 1 byte for the number of length bytes
	//   - up to 127 length bytes (leading zeros included)
	// We add 2 extra bytes for "integer too large" bytes and for padding.
	//
	// peekAt indicates the next read position in peekBuf and peekLen the number
	// of valid bytes in peekBuf.

	peekBuf [133]byte
	peekAt  int
	peekLen int
	peeked  Header // last successful peek, or zero value if none
}

// NewDecoder creates a new Decoder reading from r. Decoder buffers reads from
// r, unless r implements [io.ByteReader]. The buffering mechanism of Decoder
// attempts to buffer at most the number of bytes that belong to the current
// top-level TLV. However, if a top-level TLV uses the indefinite length format,
// the Decoder may buffer past the end of the value.
func NewDecoder(r io.Reader, opts ...asn1.Option) *Decoder {
	d := new(Decoder)
	d.Reset(r, opts...)
	return d
}

// Reset resets the state of d to read from r with the options opts. See
// [NewDecoder] for details.
//
// Reset reuses the internal buffer of d which may save some allocations
// compared to [NewDecoder].
func (d *Decoder) Reset(r io.Reader, opts ...asn1.Option) {
	d.reset()
	d.opt = options.New(opts...)

	if br, ok := r.(interface {
		io.Reader
		io.ByteReader
	}); ok {
		// allow previous reader to be garbage-collected, but keep the allocated buffer
		d.buf.Reset(nil)
		d.br = br
	} else {
		d.buf.Reset(r)
		d.br = &d.buf
	}
	d.val.d = nil
	d.raw.d = nil

	d.peekAt = 0
	d.peekLen = 0
	d.peeked = Header{}
}

// Options returns the options of d.
func (d *Decoder) Options() asn1.Options { return d.opt }

// ReadHeader reads the next TLV header from the input. At the end of
// constructed TLVs a Header with [TagEndOfContents] will be returned (for both
// definite and indefinite-length encodings). If an error occurs during decoding
// the TLV header, or it is detected that the TLV structure is invalid, an error
// is returned.
//
// The second return value is non-nil iff the decoded Header indicates the use
// of the primitive encoding. The [ValueReader] reads the contents of the
// primitive TLV. It is only valid until the next call to [Decoder.PeekHeader],
// [Decoder.ReadHeader], [Decoder.ReadRawValue], or [Decoder.Skip]. All bytes of
// the value must be read or discarded before the next call to
// [Decoder.ReadHeader], [Decoder.ReadRawValue] or [Decoder.PeekHeader].
func (d *Decoder) ReadHeader() (Header, *ValueReader, error) {
	h, err := d.PeekHeader()
	if err != nil {
		return h, nil, err
	}
	return h, d.consumeHeader(h), nil
}

// ReadRawValue reads the next data value from the input. It returns the header
// of the data value and a [RawReader] that reads the encoding of the data
// value. If the next header is an end-of-contents marker, ReadRawValue returns
// an error.
//
// The RawReader is only valid until the next call to [Decoder.PeekHeader],
// [Decoder.ReadHeader], [Decoder.ReadRawValue], or [Decoder.Skip]. All bytes of
// the data value must be read or discarded before the next call to
// [Decoder.ReadHeader], [Decoder.ReadRawValue] or [Decoder.PeekHeader].
func (d *Decoder) ReadRawValue() (Header, *RawReader, error) {
	h, err := d.PeekHeader()
	if err != nil {
		return h, nil, err
	}
	if h.Tag == TagEndOfContents {
		return h, nil, errors.New("tlv: unexpected end-of-contents")
	}
	d.raw = RawReader{d: d, depth: d.StackDepth(), hdr: d.peekBuf[:d.peekLen], end: LengthIndefinite}
	if h.Length != LengthIndefinite {
		d.raw.end = d.offset + int64(d.peekLen) + int64(h.Length)
	}
	d.consumeHeader(h)
	return h, &d.raw, nil
}

// consumeHeader advances d past the header h that was returned by the last
// call to peekHeader. It returns the ValueReader for a primitive value.
func (d *Decoder) consumeHeader(h Header) *ValueReader {
	if h.Tag == TagEndOfContents {
		d.pop(d.peekLen)
	} else {
		d.push(h, d.peekLen)
	}
	d.peekLen = 0
	d.peeked = Header{}

	// adjust buffering
	switch {
	case h.Tag != TagEndOfContents && d.StackDepth() == 1:
		// we have just read the start of a top-level data value
		d.buf.SetLimit(d.curr.length)
	case d.StackDepth() == 0:
		// we have just read the end of a top-level data value
		d.buf.SetLimit(0)
	}
	if d.curr.header.Constructed || h.Tag == TagEndOfContents {
		return nil
	}
	d.val = ValueReader{d: d, n: d.curr.remaining()}
	return &d.val
}

// PeekHeader reads the next TLV header from the input without consuming it. A
// subsequent call to [Decoder.ReadHeader] or [Decoder.ReadRawValue] returns the
// same header. If the previous primitive value has been completely read,
// PeekHeader closes it, invalidating its [ValueReader] and popping it from the
// decoder stack.
//
// PeekHeader shares the same semantics as [Decoder.ReadHeader]. In particular,
// at the end of constructed data values there is always a [TagEndOfContents]
// header (even for definite-length data values).
func (d *Decoder) PeekHeader() (Header, error) {
	if d.raw.isValid() {
		if !d.raw.done() {
			return Header{}, errors.New("tlv: value not read completely")
		}
		d.raw.d = nil
	}
	return d.peekHeader()
}

// peekHeader implements [Decoder.PeekHeader] without the checks for d.raw.
func (d *Decoder) peekHeader() (Header, error) {
	if d.peeked != (Header{}) {
		return d.peeked, nil
	}
	if err := d.finishPrimitive(); err != nil {
		return Header{}, err
	}
	d.peekAt = 0
	h, err := d.readHeader()
	if err != nil {
		if _, ok := errors.AsType[*ioError](err); err == io.EOF || err == io.ErrUnexpectedEOF || ok {
			return h, err
		}
		return h, &SyntaxError{ByteOffset: d.offset, Header: d.curr.header, Err: err}
	}
	d.peeked = h
	return h, nil
}

// finishPrimitive advances d past the current primitive data value, if all of
// its bytes have been read. Otherwise, an error is returned. finishPrimitive
// does not read from the input.
func (d *Decoder) finishPrimitive() error {
	if d.val.isValid() {
		if d.val.n > 0 {
			return errors.New("tlv: value not read completely")
		}
		d.val.d = nil
		d.pop(d.curr.remaining())
	}
	return nil
}

// readHeader decodes a TLV header from d. If decoding fails or an invalid TLV
// structure is detected, an error is returned.
func (d *Decoder) readHeader() (Header, error) {
	if d.curr.header.Length != LengthIndefinite && d.curr.remaining() == 0 {
		return Header{Tag: TagEndOfContents}, nil
	}

	h, err := d.decodeHeader()
	if err != nil {
		if d.root() {
			d.buf.SetLimit(0)
		} else {
			err = noEOF(err)
		}
		return h, err
	}
	if h == (Header{}) && !d.root() && d.curr.header.Length == LengthIndefinite {
		// The end-of-contents marker is 0x0000, coinciding with the empty header.
		return h, nil
	}
	switch {
	case h == (Header{}):
		err = errUnexpectedEOC
	case h.Tag == TagEndOfContents:
		// end-of-contents is a reserved tag
		err = errInvalidEOC
	case !h.Constructed && h.Length == LengthIndefinite:
		err = errors.New("indefinite-length primitive data value")
	case h.Length != LengthIndefinite && uint(d.peekLen+h.Length) > uint(d.curr.remaining()):
		// uint conversion takes care of indefinite length
		err = errors.New("data value exceeds parent")
	case options.Test(d.opt, options.FlagTLVMinimalLength) && d.peekLen != HeaderSize(h):
		err = errors.New("length not minimally-encoded")
	case options.Test(d.opt, options.FlagTLVDefiniteLength) && h.Length == LengthIndefinite:
		err = errors.New("indefinite-length data value")
	case options.Test(d.opt, options.FlagTLVIndefiniteLength) && h.Constructed && h.Length != LengthIndefinite:
		err = errors.New("definite-length constructed data value")
	}
	return h, err
}

// decodeHeader decodes a TLV header from d. If the encoded TLV header is
// invalid, or an I/O error occurs, an error is returned. An error is also
// returned if the header is syntactically valid but cannot be represented by
// the [Header] type.
func (d *Decoder) decodeHeader() (h Header, err error) {
	if d.root() && d.buf.Buffered() == 0 {
		// Every TLV header has at least 2 bytes (identifier and length).
		d.buf.SetLimit(max(2-d.peekLen, 0))
	}
	b, err := d.readByte()
	if err != nil {
		return Header{}, err
	}
	h = Header{
		Tag:         asn1.Class(b>>6)<<14 | asn1.Tag(b&0x1f),
		Constructed: b&0x20 == 0x20,
	}

	// If the bottom five bits are set, then the tag number is actually VLQ-encoded
	if b&0x1f == 0x1f {
		var n asn1.Tag
		n, err = vlq.ReadMinimal[asn1.Tag]((*decoderByteReader)(d))
		if err != nil {
			return h, noEOF(err)
		}
		if n < 0x1f {
			return h, errors.New("tag number not minimally-encoded")
		}

		h.Tag = h.Tag.Class() | (n &^ (0b11 << 14))
		if n > asn1.MaxTag {
			return h, errors.New("tag number too large")
		}
	}

	if b, err = d.readByte(); err != nil {
		return h, noEOF(err)
	}
	switch {
	case b&0x80 == 0:
		// The length is encoded in the bottom 7 bits.
		h.Length = int(b & 0x7f)
	case b == 0x80:
		h.Length = LengthIndefinite
	case b == 0xff:
		return h, errors.New("invalid length")
	default:
		// Bottom 7 bits give the number of length bytes to follow.
		numBytes := int(b & 0x7f)
		if d.root() && d.buf.Buffered() == 0 {
			d.buf.SetLimit(max(numBytes-(d.peekLen-d.peekAt), 0))
		}
		for ; numBytes > 0; numBytes-- {
			if b, err = d.readByte(); err != nil {
				return h, noEOF(err)
			}
			if h.Length > math.MaxInt>>8 {
				// We can't shift h.length up without overflowing.
				return h, errors.New("length too large")
			}
			h.Length = h.Length<<8 | int(b)
		}
		if h == (Header{}) {
			return h, errInvalidEOC
		}
	}
	return h, nil
}

// readByte reads a single byte from the underlying reader of d. If d.peekBuf
// has unread bytes, reads are made from d.peekBuf first.
//
// Reads from the underlying reader are stored in d.peekBuf to enable the retry
// mechanism for transient errors.
func (d *Decoder) readByte() (byte, error) {
	if d.peekAt < d.peekLen {
		b := d.peekBuf[d.peekAt]
		d.peekAt++
		return b, nil
	}
	if d.curr.remaining() == d.peekLen {
		return 0, errTruncated
	}
	b, err := d.br.ReadByte()
	if err == io.EOF {
		return 0, err
	} else if err != nil {
		return 0, &ioError{"read", err}
	}
	d.peekBuf[d.peekLen] = b
	d.peekLen++
	d.peekAt++
	return b, nil
}

// Skip discards the remainder of the current data value. If it uses the
// primitive encoding, only that value is discarded. If it is constructed,
// everything until the matching end-of-contents is skipped.
//
// If an error is encountered, the skipping is stopped and the error returned.
func (d *Decoder) Skip() error {
	depth := d.StackDepth() - 1
	if d.raw.isValid() {
		depth = d.raw.depth
		d.raw.hdr = nil
	} else if d.root() {
		return errors.New("tlv: no data value to skip")
	}
	for d.StackDepth() > depth {
		if d.val.isValid() {
			// the current data value is primitive
			if _, err := d.val.Discard(d.val.Len()); err != nil {
				return noEOF(err)
			}
			if err := d.finishPrimitive(); err != nil {
				return err
			}
			continue
		}
		h, err := d.peekHeader()
		if err != nil {
			return noEOF(err)
		}
		d.consumeHeader(h)
	}
	d.raw.d = nil
	return nil
}

// DataValueOffset returns the input byte offset where the current data value
// starts. This is the first byte of the identifier octets of the current value.
func (d *Decoder) DataValueOffset() int64 {
	return d.curr.start
}

// InputOffset returns the current input byte offset. The number of bytes
// actually read from the underlying [io.Reader] may be more than this offset
// due to internal buffering effects.
//
//   - If the current TLV uses the primitive encoding, it gives the number of
//     bytes that have been read from the input, including any bytes read from
//     the corresponding [ValueReader].
//   - If the current TLV uses the constructed encoding, it gives the location
//     of the first byte of the next TLV header in the input.
//   - If a [RawReader] is being read, it gives the location of the next byte
//     that the RawReader returns.
func (d *Decoder) InputOffset() int64 {
	offset := d.offset
	if d.val.isValid() {
		// this never happens if d.curr.length is indefinite
		offset += int64(d.curr.length - d.val.n)
	}
	if d.raw.isValid() {
		// d has consumed header bytes that d.raw has not returned yet
		offset -= int64(len(d.raw.hdr))
	}
	return offset
}

// StackDepth returns the number of nested TLVs of the current location of d. It
// is incremented whenever a constructed TLV is encountered and decremented
// whenever a constructed TLV ends. The depth is zero-indexed, where zero
// represents the (virtual) top-level TLV. At the top of the stack is the
// current TLV, which may be primitive or constructed.
func (d *Decoder) StackDepth() int { return len(d.stack) }

// StackIndex returns the header of the level and the number of data values that
// have been read within the value of that level. i must be a number between 0
// and [Decoder.StackDepth], inclusive.
//
// The TLV header at level 0 represents the top level and is not present in the
// input data. The top-level TLV header is a constructed, indefinite-length
// data value with tag 0.
func (d *Decoder) StackIndex(i int) (Header, int) {
	if i == len(d.stack) {
		return d.curr.header, d.curr.count
	}
	return d.stack[i].header, d.stack[i].count
}

//endregion
