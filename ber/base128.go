// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"errors"
	"io"
	"math/bits"
)

// decodeBase128 reads and parses a base-128 encoded uint from r. The maximum
// supported value is limited by the size of an uint.
//
// If r produces a valid base-128 integer, only the bytes belonging to the
// encoded value will be read from r. If r returns io.EOF on the first read, the
// returned error will be io.EOF as well.
func decodeBase128(r io.ByteReader) (uint, error) {
	b, err := r.ReadByte()
	if err != nil {
		// io.EOF stays io.EOF
		return 0, err
	}
	var syntaxError error
	if b == 0x80 {
		// integers should be minimally encoded, so the leading octet
		// should never be 0x80
		syntaxError = &SyntaxError{Err: errors.New("base 128 integer is not minimally encoded")}
	}
	ret := uint(b & 0x7f)
	numBits := bits.Len8(b & 0x7f)

	for b&0x80 != 0 {
		b, err = r.ReadByte()
		if err != nil {
			break
		}
		ret <<= 7
		ret |= uint(b & 0x7f)
		if numBits == 0 {
			numBits = bits.Len8(b & 0x7f)
		} else {
			numBits += 7
		}
		if numBits > bits.UintSize {
			syntaxError = &SyntaxError{Err: errors.New("base 128 integer too large")}
		}
	}
	if err == io.EOF {
		// the data value ends within the integer
		err = &SyntaxError{Err: errors.New("truncated base 128 integer")}
	}
	if syntaxError != nil {
		err = syntaxError
	}
	return ret, err
}

// base128IntLength returns the number of bytes needed to encode n as a base 128
// integer.
func base128IntLength(n uint) int {
	if n == 0 {
		return 1
	}
	l := 0
	for i := n; i > 0; i >>= 7 {
		l++
	}
	return l
}

// writeBase128Int encodes i as a base 128 integer into w. Any error returned by
// w is returned by this function.
func writeBase128Int(w io.ByteWriter, i uint) (n int64, err error) {
	l := base128IntLength(i)

	j := l - 1
	for ; j >= 0 && err == nil; j-- {
		b := byte(i >> (j * 7))
		b &= 0x7f
		if j != 0 {
			b |= 0x80
		}
		err = w.WriteByte(b)
	}

	return int64(l - 1 - j), err
}
