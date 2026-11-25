// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"io"
	"math"

	"codello.dev/asn1"
)

// LengthIndefinite when used as a magic number for the length of a [Header]
// indicates that the data value is encoded using the constructed
// indefinite-length format.
const LengthIndefinite = -1

// CombinedLength returns the length of a data value encoding (not including its
// header) consisting of data value encodings of the specified lengths. If any
// of the passed lengths are [LengthIndefinite], the result is
// [LengthIndefinite] as well.
func CombinedLength(ls ...int) int {
	sum := 0
	for _, l := range ls {
		if l == LengthIndefinite {
			return LengthIndefinite
		}
		if l > math.MaxInt-sum { // overflow
			return LengthIndefinite
		}
		sum += l
	}
	return sum
}

// Header represents the BER header of an encoded data value. The Length of the
// Header indicates the number of bytes that make up the content octets of the
// encoded data value. Length can also be the special value [LengthIndefinite]
// if the encoding uses the constructed indefinite-length encoding. In that
// case, Constructed must also be set to true.
type Header struct {
	Tag         asn1.Tag
	Length      int
	Constructed bool
}

// numBytes computes the number of bytes required to BER-encode h. The encode
// method will write this exact number of bytes.
func (h Header) numBytes() int {
	l := 1 // class, constructed, tag
	if h.Tag.Number() >= 31 {
		// tag does not fit
		l += base128IntLength(h.Tag.Number())
	}
	l++ // length
	if h.Length == LengthIndefinite || h.Length < 128 {
		return l
	}
	// multi-byte length
	l++
	for hl := h.Length; hl > 255; hl >>= 8 {
		l++
	}
	return l
}

// writeTo writes the BER-encoding of h to w. It returns the number of bytes
// written as well as any error that occurs during writing.
func (h Header) writeTo(w io.ByteWriter) (n int64, err error) {
	b := uint8(h.Tag.Class() >> 8)
	if h.Constructed {
		b |= 0x20
	}
	if h.Tag.Number() < 31 {
		b |= uint8(h.Tag.Number())
		if err = w.WriteByte(b); err != nil {
			return n, err
		}
		n++
	} else {
		b |= 0x1f
		if err = w.WriteByte(b); err != nil {
			return n, err
		}
		n, err = writeBase128Int(w, h.Tag.Number())
		n++
		if err != nil {
			return n, err
		}
	}

	if h.Length == LengthIndefinite {
		err = w.WriteByte(0x80)
	} else if h.Length >= 128 {
		numBytes := 1
		l := h.Length
		for l > 255 {
			numBytes++
			l >>= 8
		}
		err = w.WriteByte(0x80 | byte(numBytes))
		for ; numBytes > 0 && err == nil; numBytes-- {
			n++
			err = w.WriteByte(byte(h.Length >> uint((numBytes-1)*8)))
		}
	} else {
		err = w.WriteByte(byte(h.Length))
	}
	if err == nil {
		n++
	}

	return n, err
}
