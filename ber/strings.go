// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"errors"
	"io"
	"iter"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/tlv"
)

// StringReader reads the contents of a BER-encoded ASN.1 string type. String
// types can use the primitive or the constructed encoding. In the constructed
// encoding, the contents are split into segments that can be arbitrarily
// nested. StringReader reads the contents of all segments as one byte stream.
// StringReader returns an error if the form of the string does not satisfy the
// options of the decoder, for example [RequirePrimitiveStrings].
//
// A StringReader reads exactly one data value from its [tlv.Decoder]. At the
// end of the data value, StringReader returns [io.EOF].
//
// A StringReader must be created via [NewStringReader].
type StringReader struct {
	// Tag defines the tag that all segments of the constructed encoding must
	// use (even if the string itself uses an IMPLICIT tag). NewStringReader
	// sets Tag to [UNIVERSAL 4]. If Tag is zero, the tags of the segments are
	// not checked. Tag must not be changed after reading has started.
	Tag asn1.Tag

	d     *tlv.Decoder
	h     tlv.Header       // header of the string
	depth int              // stack depth of d before the string
	val   *tlv.ValueReader // current primitive segment

	segmentSize int // required segment size, or 0
}

// NewStringReader creates a new [StringReader] that reads the next data value
// from d. NewStringReader immediately reads the next header from d. If this
// fails, an error is returned. The tag of the data value is not checked. The
// tags of the following segments are checked against [StringReader.Tag].
func NewStringReader(d *tlv.Decoder) (*StringReader, error) {
	// NewStringReader is small enough to be inlined, so that r can stay on the
	// stack of the caller.
	r := new(StringReader)
	if err := r.reset(d); err != nil {
		return nil, err
	}
	return r, nil
}

// reset initializes r and reads the header of the string from d.
func (r *StringReader) reset(d *tlv.Decoder) error {
	r.d, r.Tag = d, asn1.TagOctetString
	r.depth = r.d.StackDepth()
	h, err := r.d.PeekHeader()
	if err != nil {
		return err
	}
	if h.Tag == tlv.TagEndOfContents {
		return &SyntaxError{ByteOffset: r.d.InputOffset(), Err: errors.New("missing string value")}
	}
	r.h, r.val, err = r.d.ReadHeader()
	if err != nil {
		return err
	}
	r.segmentSize = options.SegmentSize(r.d.Options())
	switch {
	case r.h.Constructed && r.segmentSize == options.SegmentSizePrimitive:
		return &SyntaxError{Tag: r.h.Tag, ByteOffset: r.d.DataValueOffset(), Err: errors.New("constructed string")}
	case !r.h.Constructed && r.segmentSize > 0 && r.h.Length > r.segmentSize:
		return &SyntaxError{Tag: r.h.Tag, ByteOffset: r.d.DataValueOffset(), Err: errors.New("primitive string longer than the segment size")}
	}
	return nil
}

// Header returns the header of the string. For constructed strings this is the
// outermost header.
func (r *StringReader) Header() tlv.Header {
	return r.h
}

// Constructed reports whether the string uses the constructed encoding.
func (r *StringReader) Constructed() bool {
	return r.h.Constructed
}

// next makes sure that r.val has unread bytes, advancing r to the next
// non-empty primitive segment if needed. At the end of the string, next returns
// io.EOF.
func (r *StringReader) next() error {
	for r.val == nil || r.val.Len() == 0 {
		if !r.h.Constructed || r.d.StackDepth() == r.depth {
			return io.EOF
		}
		if _, err := r.nextSegment(); err != nil {
			return err
		}
	}
	return nil
}

// nextSegment reads the header of the next primitive segment of a constructed
// string and returns its reader. The segment may be empty. At the end of the
// string, nextSegment returns io.EOF.
func (r *StringReader) nextSegment() (val *tlv.ValueReader, err error) {
	var h tlv.Header
	for r.d.StackDepth() > r.depth {
		offset := r.d.InputOffset()
		_, segs := r.d.StackIndex(r.depth + 1)
		// r.val is the previous segment
		wasShort := r.val != nil && r.val.Header().Length < r.segmentSize
		h, r.val, err = r.d.ReadHeader()
		if err != nil {
			return nil, err
		}
		if h.Tag == tlv.TagEndOfContents {
			if r.segmentSize > 0 && segs < 2 {
				return nil, &SyntaxError{Tag: r.h.Tag, ByteOffset: offset, Err: errors.New("constructed string not longer than the segment size")}
			}
			continue
		}
		if r.Tag != 0 && h.Tag != r.Tag {
			return nil, &SyntaxError{Tag: r.h.Tag, ByteOffset: offset,
				Err: errors.New("segment " + h.Tag.String() + " in constructed " + r.Tag.String())}
		}
		if r.segmentSize > 0 {
			var msg string
			switch {
			case h.Constructed:
				msg = "constructed string segment"
			case wasShort:
				msg = "string segment after the final segment"
			case h.Length == 0:
				msg = "empty string segment"
			case h.Length > r.segmentSize:
				msg = "string segment too long"
			}
			if msg != "" {
				return nil, &SyntaxError{Tag: r.h.Tag, ByteOffset: offset, Err: errors.New(msg)}
			}
		}
		if r.val != nil {
			return r.val, nil
		}
	}
	r.val = nil
	return nil, io.EOF
}

// Segments returns an iterator over the primitive segments of r. A string that
// uses the primitive encoding has exactly one segment. All bytes of a segment
// must be read or discarded before the next iteration. The iteration stops
// after the first error.
//
// Segments must be called before r is read with other methods.
func (r *StringReader) Segments() iter.Seq2[*tlv.ValueReader, error] {
	return func(yield func(*tlv.ValueReader, error) bool) {
		if !r.h.Constructed {
			yield(r.val, nil)
			return
		}
		for {
			val, err := r.nextSegment()
			if err == io.EOF {
				return
			}
			if !yield(val, err) || err != nil {
				return
			}
		}
	}
}

// Read implements [io.Reader]. Read combines the segments of a string that uses
// the constructed encoding.
func (r *StringReader) Read(p []byte) (n int, err error) {
	for n < len(p) {
		if err = r.next(); err != nil {
			break
		}
		var m int
		m, err = r.val.Read(p[n:])
		n += m
		if err == io.EOF {
			// end of a segment, not of the string
			err = nil
		} else if err != nil {
			break
		}
	}
	return n, err
}

// ReadByte implements [io.ByteReader].
func (r *StringReader) ReadByte() (byte, error) {
	if err := r.next(); err != nil {
		return 0, err
	}
	return r.val.ReadByte()
}

// AppendTo appends all unread bytes of r to dst and returns the extended
// buffer. If an error occurs, AppendTo returns the bytes that have been
// appended up to the error.
func (r *StringReader) AppendTo(dst []byte) ([]byte, error) {
	for {
		if err := r.next(); err == io.EOF {
			return dst, nil
		} else if err != nil {
			return dst, err
		}
		var err error
		if dst, err = r.val.AppendTo(dst); err != nil {
			return dst, err
		}
	}
}

// ReadString returns all unread bytes of r as a string.
func (r *StringReader) ReadString() (string, error) {
	b, err := r.AppendTo(nil)
	return unsafe.String(unsafe.SliceData(b), len(b)), err //nolint:gosec // b is not used after this point, so the string can share its memory.
}
