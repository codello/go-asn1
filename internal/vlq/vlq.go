// Package vlq implements [Variable-length quantity] encoding as used in MIDI or
// BER. A VLQ is essentially a base-128 representation of an unsigned integer
// with the addition of the eighth bit to mark continuation of bytes. VLQ is
// identical to [LEB128] except in endianness.
//
// [Variable-length quantity]: https://en.wikipedia.org/wiki/Variable-length_quantity
// [LEB128]: https://en.wikipedia.org/wiki/LEB128
package vlq

import (
	"errors"
	"io"
	"math/bits"
	"unsafe"
)

var (
	// ErrNotMinimal indicates a VLQ that is not minimally encoded.
	ErrNotMinimal = errors.New("vlq is not minimally encoded")
	// ErrOverflow indicates a VLQ that is too large for the target type.
	ErrOverflow = errors.New("vlq too large for target type")
	// ErrTruncated indicates a byte slice that ends before the end of the VLQ.
	ErrTruncated = errors.New("vlq is truncated")
)

// Read parses an unsigned VLQ from r. The maximum allowed value is limited by
// the size of T.
//
// Read will only read bytes belonging to the encoded VLQ. If r returns [io.EOF]
// on the first read, the returned error will be [io.EOF] as well.
//
// Read ignores an arbitrary number of leading zeros (encoded as 0x80 bytes).
// Use [ReadMinimal] to parse a minimally-encoded VLQ.
func Read[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](r io.ByteReader) (T, error) {
	return read[T](r, false)
}

// ReadMinimal works like [Read] but returns [ErrNotMinimal] if the VLQ is not
// minimally encoded (i.e. if it starts with a 0x80 byte).
func ReadMinimal[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](r io.ByteReader) (T, error) {
	return read[T](r, true)
}

// read implements [Read] and [ReadMinimal]. If minimal is true, the encoded VLQ
// must be minimally encoded.
func read[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](r io.ByteReader, minimal bool) (ret T, err error) {
	b, err := r.ReadByte()
	if err != nil {
		// io.EOF stays io.EOF
		return 0, err
	}
	if b == 0x80 && minimal {
		return 0, ErrNotMinimal
	}

	ret = T(b & 0x7f)
	numBits := bits.Len8(b & 0x7f)

	for b&0x80 != 0 {
		if b, err = r.ReadByte(); err != nil {
			break
		}
		ret <<= 7
		ret |= T(b & 0x7f)

		if numBits == 0 {
			numBits = bits.Len8(b & 0x7f)
		} else {
			numBits += 7
		}
		if numBits > int(unsafe.Sizeof(ret)*8) {
			return 0, ErrOverflow
		}
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return ret, err
}

// Decode decodes the first VLQ in b and returns its value and its size in
// bytes. The maximum allowed value is limited by the size of T. If b ends
// before the end of the VLQ, Decode returns [ErrTruncated]. If err != nil, n
// and size are 0.
//
// Decode ignores an arbitrary number of leading zeros (encoded as 0x80 bytes).
// Use [DecodeMinimal] to decode a minimally-encoded VLQ.
func Decode[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](b []byte) (n T, size int, err error) {
	for i, c := range b {
		if n > ^T(0)>>7 {
			return 0, 0, ErrOverflow
		}
		n = n<<7 | T(c&0x7f)
		if c&0x80 == 0 {
			return n, i + 1, nil
		}
	}
	return 0, 0, ErrTruncated
}

// DecodeMinimal works like [Decode] but returns [ErrNotMinimal] if the VLQ is
// not minimally encoded (i.e. if it starts with a 0x80 byte).
func DecodeMinimal[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](b []byte) (n T, size int, err error) {
	if len(b) > 0 && b[0] == 0x80 {
		return 0, 0, ErrNotMinimal
	}
	return Decode[T](b)
}

// Size returns the number of bytes needed to encode n as a VLQ.
func Size[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](n T) int {
	// n|1 ensures that we don't return 0 without returning a too large number
	return (bits.Len64(uint64(n|1)) + 6) / 7
}

// Write encodes i as a VLQ into w and returns the number of bytes written to w.
// Any error returned by w is returned by this function.
func Write[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](w io.ByteWriter, i T) (n int, err error) {
	for j := Size(i) - 1; j >= 0; j-- {
		b := byte(i>>(j*7)) & 0x7f
		if j > 0 {
			b |= 0x80
		}
		if err = w.WriteByte(b); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Append appends the VLQ encoding of i to dst and returns the extended buffer.
func Append[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](dst []byte, i T) []byte {
	for j := Size(i) - 1; j > 0; j-- {
		dst = append(dst, byte(i>>(j*7))|0x80)
	}
	return append(dst, byte(i)&0x7f)
}
