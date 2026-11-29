// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"cmp"
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/internal/vlq"
	"codello.dev/asn1/tlv"
)

// makeKnownTypeCodec returns the codec for the known type t of the asn1
// package or this package, or nil if t is not a known type.
func makeKnownTypeCodec(t reflect.Type) *codec {
	switch t {
	case reflect.TypeFor[asn1.BitString]():
		return makeBitStringCodec()
	case reflect.TypeFor[big.Int]():
		return makeBigIntCodec()
	case reflect.TypeFor[asn1.Null]():
		return makeNullCodec()
	case reflect.TypeFor[asn1.ObjectIdentifier]():
		return makeOidCodec()
	case reflect.TypeFor[big.Float]():
		return makeBigFloatCodec()
	case reflect.TypeFor[asn1.UTF8String]():
		return makeStringCodec(asn1.TagUTF8String)
	case reflect.TypeFor[asn1.RelativeOID]():
		return makeRelativeOIDCodec()
	case reflect.TypeFor[asn1.Time]():
		return makeTimeCodec(asn1.TagTime)
	case reflect.TypeFor[asn1.NumericString]():
		return makeStringCodec(asn1.TagNumericString)
	case reflect.TypeFor[asn1.PrintableString]():
		return makeStringCodec(asn1.TagPrintableString)
	case reflect.TypeFor[asn1.IA5String]():
		return makeStringCodec(asn1.TagIA5String)
	case reflect.TypeFor[asn1.VisibleString]():
		return makeStringCodec(asn1.TagVisibleString)
	case reflect.TypeFor[asn1.UTCTime]():
		return makeTimeCodec(asn1.TagUTCTime)
	case reflect.TypeFor[asn1.GeneralizedTime]():
		return makeTimeCodec(asn1.TagGeneralizedTime)
	case reflect.TypeFor[time.Time]():
		return makeTimeCodec(0)
	case reflect.TypeFor[asn1.UniversalString]():
		return makeStringCodec(asn1.TagUniversalString)
	case reflect.TypeFor[asn1.BMPString]():
		return makeStringCodec(asn1.TagBMPString)
	case reflect.TypeFor[asn1.Date]():
		return makeTimeCodec(asn1.TagDate)
	case reflect.TypeFor[asn1.TimeOfDay]():
		return makeTimeCodec(asn1.TagTimeOfDay)
	case reflect.TypeFor[asn1.DateTime]():
		return makeTimeCodec(asn1.TagDateTime)
	case reflect.TypeFor[asn1.Duration](), reflect.TypeFor[time.Duration]():
		return makeDurationCodec()
	case reflect.TypeFor[Flag]():
		return makeFlagCodec()
	case reflect.TypeFor[RawValue]():
		return makeRawValueCodec()
	}
	return nil
}

// makeKindCodec returns the codec for values of type t, selected by the kind
// of t, or nil if the kind is not supported.
func makeKindCodec(t reflect.Type) *codec {
	switch t.Kind() {
	case reflect.Bool:
		return makeBoolCodec()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		// Predeclared integer types are INTEGER, other integer types ENUMERATED.
		return makeIntCodec(t, t.PkgPath() != "")
	case reflect.Float32, reflect.Float64:
		return makeFloatCodec()
	case reflect.String:
		return makeStringCodec(0)
	case reflect.Slice, reflect.Array:
		if t.Kind() == reflect.Slice && t.PkgPath() == "codello.dev/asn1" && strings.HasPrefix(t.Name(), "SetOf[") {
			return makeSetCodec(t)
		}
		if t.Elem().Kind() == reflect.Uint8 {
			return makeBytesCodec()
		}
		return makeSequenceCodec(t)
	case reflect.Struct:
		return makeStructCodec(t)
	case reflect.Func:
		// func(yield func(T) bool), like iter.Seq
		if t.NumIn() == 1 && t.NumOut() == 0 && !t.IsVariadic() {
			y := t.In(0)
			if y.Kind() == reflect.Func && y.NumIn() == 1 && y.NumOut() == 1 && !y.IsVariadic() &&
				y.Out(0).Kind() == reflect.Bool {
				return makeSeqCodec(y.In(0))
			}
		}
	}
	return nil
}

//region [UNIVERSAL 1] BOOLEAN

// makeBoolCodec returns the codec for the ASN.1 BOOLEAN type. The value false
// is encoded as 0x00. Any other single byte value corresponds to true (may be
// restricted by options).
func makeBoolCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			c := byte(0x00)
			if v.Bool() {
				c = cmp.Or(options.TrueByte(p.opts), 0xFF)
			}
			b := append(p.reserveBuffer(1), c)
			p.addPrimitive(cmp.Or(tag, asn1.TagBoolean), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			tag := h.Tag
			if h.Constructed {
				return &SyntaxError{Tag: tag, Err: errConstructed}
			}
			if r.Len() != 1 {
				return &SyntaxError{Tag: tag, Err: errors.New("invalid boolean")}
			}
			bt, err := r.ReadByte()
			if err != nil {
				return err
			}
			if tb := options.TrueByte(d.Options()); tb != 0 && bt != 0 && bt != tb {
				return &SyntaxError{Tag: tag, Err: errors.New("invalid boolean")}
			}
			v.SetBool(bt != 0)
			return nil
		},
		match: matchTag(asn1.TagBoolean),
	}
}

//endregion

//region [UNIVERSAL 2] INTEGER and [UNIVERSAL 10] ENUMERATED

// makeIntCodec returns the codec for the integer type t. If enum is true, the
// values are encoded as ENUMERATED, otherwise as INTEGER. All values are
// encoded as signed integers but encoding and decoding of unsigned Go integers
// is supported.
//
// In absence of struct tags, standard Go integer types are encoded and decoded
// as ASN.1 INTEGER and any other types with an underlying integer type is
// encoded and decoded as ENUMERATED.
//
// For large integer values see makeBigIntCodec.
func makeIntCodec(t reflect.Type, enum bool) *codec {
	intrinsic := asn1.TagInteger
	if enum {
		intrinsic = asn1.TagEnumerated
	}
	signed := t.Kind() >= reflect.Int && t.Kind() <= reflect.Int64
	size := int(t.Size())
	validate := t.Implements(validatorType)
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			if validate && !v.Interface().(validator).IsValid() {
				return &EncodeError{v, errors.New("invalid value for type " + t.String())}
			}
			var b []byte
			if signed {
				b = appendInt(p.reserveBuffer(9), v.Int())
			} else {
				b = appendUint(p.reserveBuffer(9), v.Uint())
			}
			p.addPrimitive(cmp.Or(tag, intrinsic), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			tag := h.Tag
			if h.Constructed {
				return &SyntaxError{Tag: tag, Err: errConstructed}
			}
			if r.Len() == 0 {
				return &SyntaxError{Tag: tag, Err: errors.New("empty integer")}
			}

			b, err := r.ReadByte()
			if err != nil {
				return err
			}
			neg := b&0x80 != 0
			val := uint64(b)
			if neg && !signed {
				return &StructuralError{Tag: tag, Type: t, Err: errors.New("integer is signed")}
			}
			if b == 0 && !signed && r.Len() > 0 {
				// In two's complement, a leading 0x00 byte makes the value
				// positive. It does not count toward the size of an unsigned
				// type.
				if b, err = r.ReadByte(); err != nil {
					return err
				}
				if b&0x80 == 0 {
					return &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
				}
				val = uint64(b)
			}
			read := 1
			for r.Len() > 0 && read < size {
				b, err = r.ReadByte()
				if err != nil {
					return err
				}
				read++
				val <<= 8
				val |= uint64(b)

				if read == 2 && signed && (val&0xff80 == 0 || val&0xff80 == 0xff80) {
					return &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
				}
			}
			if r.Len() > 0 {
				return &StructuralError{Tag: tag, Type: t, Err: errors.New("integer too large")}
			}

			if signed {
				i := int64(val)
				// Shift up and down in order to sign extend the result.
				i <<= 64 - read*8
				i >>= 64 - read*8
				v.SetInt(i)
			} else {
				v.SetUint(val)
			}
			if validate && !v.Interface().(validator).IsValid() {
				return &StructuralError{Tag: tag, Type: t, Err: errors.New("invalid value")}
			}
			return nil
		},
		match: matchTag(intrinsic),
	}
}

type validator interface{ IsValid() bool }

var validatorType = reflect.TypeFor[validator]()

// appendInt appends the minimal two's complement encoding of n to dst.
func appendInt(dst []byte, n int64) []byte {
	l := 1
	for x := n; x > 127 || x < -128; x >>= 8 {
		l++
	}
	for i := l - 1; i >= 0; i-- {
		dst = append(dst, byte(n>>(8*i)))
	}
	return dst
}

// appendUint appends the minimal two's complement encoding of u to dst.
func appendUint(dst []byte, u uint64) []byte {
	if u > math.MaxInt64 {
		return binary.BigEndian.AppendUint64(append(dst, 0x00), u)
	}
	return appendInt(dst, int64(u))
}

var bigOne = big.NewInt(1)

// makeBigIntCodec returns the codec for [math/big.Int] values as INTEGER.
func makeBigIntCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			n := pointerTo[big.Int](v)
			b := appendBigInt(p.reserveBuffer(n.BitLen()/8+1), n)
			p.addPrimitive(cmp.Or(tag, asn1.TagInteger), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			tag := h.Tag
			if h.Constructed {
				return &SyntaxError{Tag: tag, Err: errConstructed}
			}
			if r.Len() == 0 {
				return &SyntaxError{Tag: tag, Err: errors.New("empty integer")}
			}
			bs, err := r.AppendTo(nil)
			if err != nil {
				return err
			}
			if len(bs) > 1 && ((bs[0] == 0x00 && bs[1]&0x80 == 0x00) || (bs[0] == 0xFF && bs[1]&0x80 == 0x80)) {
				return &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
			}
			i := pointerTo[big.Int](v)
			if bs[0]&0x80 == 0x80 {
				// negative integer, calculate 2s complement
				for i := range bs {
					bs[i] = ^bs[i]
				}
				i.SetBytes(bs)
				i.Add(i, bigOne)
				i.Neg(i)
			} else {
				i.SetBytes(bs)
			}
			return nil
		},
		match: matchTag(asn1.TagInteger),
	}
}

// appendBigInt appends the minimal two's complement encoding of n to dst.
func appendBigInt(dst []byte, n *big.Int) []byte {
	switch n.Sign() {
	case 0:
		return append(dst, 0x00)
	case 1:
		if n.BitLen()%8 == 0 {
			// The padding keeps the number positive.
			dst = append(dst, 0x00)
		}
		return appendBigIntBytes(dst, n)
	}
	// The two's complement of n is the inverse of -n-1.
	m := new(big.Int).Neg(n)
	m.Sub(m, bigOne)
	if m.BitLen()%8 == 0 {
		// The padding keeps the number negative.
		dst = append(dst, 0xFF)
	}
	start := len(dst)
	dst = appendBigIntBytes(dst, m)
	for i := start; i < len(dst); i++ {
		dst[i] ^= 0xFF
	}
	return dst
}

// appendBigIntBytes appends the absolute value of n as a big-endian byte slice
// to dst.
func appendBigIntBytes(dst []byte, n *big.Int) []byte {
	l := (n.BitLen() + 7) / 8
	dst = slices.Grow(dst, l)
	n.FillBytes(dst[len(dst) : len(dst)+l])
	return dst[:len(dst)+l]
}

//endregion

//region [UNIVERSAL 3] BIT STRING

// makeBitStringCodec returns the codec for the ASN.1 BIT STRING type.
func makeBitStringCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			s := valueOf[asn1.BitString](v)
			if !s.IsValid() {
				return &EncodeError{v, errors.New("BitString is not valid")}
			}
			padding := byte((8 - s.BitLength%8) % 8)
			data := s.Bytes[:(s.BitLength+7)/8]
			tag = cmp.Or(tag, asn1.TagBitString)
			segmentSize := options.SegmentSize(p.opts)
			segmented := segmentSize > 0 && 1+len(data) > segmentSize
			if segmented {
				p.beginConstructed(tag)
				tag = asn1.TagBitString // segments are always BIT STRING, even for IMPLICIT
			} else {
				// The primitive form is a single segment.
				segmentSize = 1 + len(data)
			}
			// Run the loop at least once to also write an empty BIT STRING
			for l := 1; l > 0; l = len(data) {
				n, pad := segmentSize-1, byte(0)
				if len(data) <= n {
					n, pad = len(data), padding
				}
				seg := append(append(p.reserveBuffer(1+n), pad), data[:n]...)
				data = data[n:]
				if pad != 0 {
					// zero out any padding bits
					seg[len(seg)-1] &^= 1<<padding - 1
				}
				p.addPrimitive(tag, p.keepBuffer(seg))
			}
			if segmented {
				p.endConstructed()
			}
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			sr, err := NewStringReader(d)
			if err != nil {
				return err
			}
			sr.Tag = asn1.TagBitString
			h := sr.Header()
			tag := h.Tag
			var buf []byte
			padding := byte(0)
			for seg, err := range sr.Segments() {
				if err != nil {
					return err
				}
				if padding != 0 {
					return &SyntaxError{Tag: tag, Err: errors.New("non-zero padding in constructed BIT STRING")}
				}
				if seg.Len() == 0 {
					return &SyntaxError{Tag: tag, Err: errors.New("zero length BIT STRING")}
				}
				if padding, err = seg.ReadByte(); err != nil {
					return err
				}
				if padding > 7 || seg.Len() == 0 && padding > 0 {
					return &SyntaxError{Tag: tag, Err: errors.New("invalid padding bits in BIT STRING")}
				}
				if buf, err = seg.AppendTo(buf); err != nil {
					return err
				}
			}
			bs := asn1.BitString{
				BitLength: len(buf)*8 - int(padding),
				Bytes:     buf,
			}
			if mask := byte(1<<padding - 1); len(buf) > 0 && buf[len(buf)-1]&mask != 0 {
				if options.Test(d.Options(), options.FlagBERZeroUnusedBits) {
					return &SyntaxError{Tag: tag, Err: errors.New("non-zero unused bits in BIT STRING")}
				}
				// zero out padding bits
				buf[len(buf)-1] &^= mask
			}
			*pointerTo[asn1.BitString](v) = bs
			return nil
		},
		match: matchTag(asn1.TagBitString),
	}
}

//endregion

//region [UNIVERSAL 4] OCTET STRING

// makeBinaryCodec returns c with the functions replaced that
// [encoding.BinaryMarshaler] and [encoding.BinaryUnmarshaler] provide for t
// and *t. The binary form is the contents of an OCTET STRING. c can be nil.
func makeBinaryCodec(t reflect.Type, c *codec) *codec {
	if c == nil {
		c = new(codec)
	}
	if needAddr, ok := implements(t, binaryMarshalerType); ok {
		c.marshal = func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			b, err := receiver(v, needAddr).(encoding.BinaryMarshaler).MarshalBinary()
			if err != nil {
				return &EncodeError{v, fmt.Errorf("marshal binary: %w", err)}
			}
			planString(p, cmp.Or(tag, asn1.TagOctetString), b)
			return nil
		}
	}
	if needAddr, ok := implements(t, binaryUnmarshalerType); ok {
		c.unmarshal = func(d *tlv.Decoder, v reflect.Value) error {
			sr, err := NewStringReader(d)
			if err != nil {
				return err
			}
			buf, err := sr.AppendTo(nil)
			if err != nil {
				return err
			}
			return receiver(v, needAddr).(encoding.BinaryUnmarshaler).UnmarshalBinary(buf)
		}
		c.match = matchTag(asn1.TagOctetString)
	}
	return c
}

// makeBytesCodec returns the codec for byte slices and byte arrays as OCTET STRING.
func makeBytesCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			tag = cmp.Or(tag, asn1.TagOctetString)
			if v.Kind() == reflect.Slice || v.CanAddr() {
				planString(p, tag, v.Bytes())
				return nil
			}
			// unaddressable array
			b := p.reserveBuffer(v.Len())
			for i := range v.Len() {
				b = append(b, byte(v.Index(i).Uint()))
			}
			planString(p, tag, p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			s, err := NewStringReader(d)
			if err != nil {
				return err
			}
			tag := s.Header().Tag
			bs, err := s.AppendTo(nil)
			if err != nil {
				return err
			}
			switch {
			case v.Kind() == reflect.Slice && v.IsNil():
				v.SetBytes(bs)
			case v.Kind() == reflect.Slice:
				v.SetBytes(append(v.Bytes()[:0], bs...))
			case len(bs) > v.Len():
				return &StructuralError{Tag: tag, Type: v.Type(), Err: errors.New("too many bytes")}
			case len(bs) < v.Len():
				return &StructuralError{Tag: tag, Type: v.Type(), Err: errors.New("not enough bytes")}
			default:
				copy(v.Bytes(), bs)
			}
			return nil
		},
		match: matchTag(asn1.TagOctetString),
	}
}

// planString adds a string data value with the contents data to p. With
// [WithSegmentSize], a string longer than the segment size uses OCTET STRING
// segments. The data is not copied.
func planString(p *encodePlan, tag asn1.Tag, data []byte) {
	size := options.SegmentSize(p.opts)
	if size <= 0 || len(data) <= size {
		p.addPrimitive(tag, data)
		return
	}
	p.beginConstructed(tag)
	for len(data) > 0 {
		n := min(len(data), size)
		p.addPrimitive(asn1.TagOctetString, data[:n])
		data = data[n:]
	}
	p.endConstructed()
}

//endregion

//region [UNIVERSAL 5] NULL

// makeNullCodec returns the codec for the ASN.1 NULL type.
func makeNullCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, _ reflect.Value, tag asn1.Tag) error {
			p.addPrimitive(cmp.Or(tag, asn1.TagNull), nil)
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			if h.Constructed || r.Len() > 0 {
				return &SyntaxError{Tag: h.Tag, Err: errors.New("invalid NULL value")}
			}
			v.SetZero()
			return nil
		},
		match: matchTag(asn1.TagNull),
	}
}

//endregion

//region [UNIVERSAL 6] OBJECT IDENTIFIER

// makeOidCodec returns the codec for the ASN.1 OBJECT IDENTIFIER type.
func makeOidCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			oid := valueOf[asn1.ObjectIdentifier](v)
			if !oid.IsValid() {
				return &EncodeError{v, errors.New("invalid asn1.ObjectIdentifier")}
			}
			// The first two arcs are encoded as one number (X.690, 8.19.4).
			if oid[1] > math.MaxUint-80 {
				return &EncodeError{v, errors.New("second arc too large")}
			}
			b := vlq.Append(p.reserveBuffer(vlq.Size(oid[0]*40+oid[1])+vlqSize(oid[2:])), oid[0]*40+oid[1])
			for _, n := range oid[2:] {
				b = vlq.Append(b, n)
			}
			p.addPrimitive(cmp.Or(tag, asn1.TagOID), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			tag := h.Tag
			if h.Constructed {
				return &SyntaxError{Tag: tag, Err: errConstructed}
			}
			if r.Len() == 0 {
				return &SyntaxError{Tag: tag, Err: errors.New("zero length OBJECT IDENTIFIER")}
			}

			// The first varint is 40*value1 + value2:
			// According to this packing, value1 can take the values 0, 1 and 2 only.
			// When value1 = 0 or value1 = 1, then value2 is <= 39. When value1 = 2,
			// then there are no restrictions on value2.
			n, err := decodeSubidentifier(r)
			if err != nil {
				return err
			}

			// In the worst case, we get two values from the first byte (which is
			// encoded differently) and then every varint is a single byte long.
			s := make(asn1.ObjectIdentifier, 2, min(16, r.Len()+2))
			if n < 80 {
				s[0] = n / 40
				s[1] = n % 40
			} else {
				s[0] = 2
				s[1] = n - 80
			}
			s, err = decodeRelativeOID(r, s)
			*pointerTo[asn1.ObjectIdentifier](v) = s
			return err
		},
		match: matchTag(asn1.TagOID),
	}
}

//endregion

//region [UNIVERSAL 9] REAL

// makeFloatCodec returns the codec for float32 and float64 values as REAL.
func makeFloatCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			b := appendReal(p.reserveBuffer(10), v.Float())
			p.addPrimitive(cmp.Or(tag, asn1.TagReal), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			tag := h.Tag
			if h.Constructed {
				return &SyntaxError{Tag: tag, Err: errConstructed}
			}
			normalized := options.Test(d.Options(), options.FlagBERNormalizedReals)
			var b byte
			var ret float64
			if r.Len() == 0 {
				ret = 0
				goto done
			}
			if b, err = r.ReadByte(); err != nil {
				return err
			}
			switch {
			case b&0xC0 == 0x40: // b == 0b01xxxxxx, this indicates a special value
				switch b {
				case 0b01000000:
					ret = math.Inf(1)
				case 0b01000001:
					ret = math.Inf(-1)
				case 0b01000010:
					ret = math.NaN()
				case 0b01000011:
					// negative 0
					ret = math.Copysign(0, -1)
				default:
					return &SyntaxError{Tag: tag, Err: errors.New("invalid special value")}
				}
				goto done
			case b&0x80 == 0x80:
				ret, err = parseBinaryReal(tag, v.Type(), b, r, normalized)
			default:
				ret, err = parseDecimalReal(tag, v.Type(), b, r, normalized)
			}
			if err == io.EOF {
				// the data value ends within the encoding of the REAL value
				return &SyntaxError{Tag: tag, Err: errors.New("REAL value too short")}
			} else if err != nil {
				return err
			}
		done:
			v.SetFloat(ret)
			return nil
		},
		match: matchTag(asn1.TagReal),
	}
}

// appendReal appends the contents of the REAL encoding of f to dst.
func appendReal(dst []byte, f float64) []byte {
	switch {
	case f == 0 && !math.Signbit(f):
		// positive zero, no content bytes
		return dst
	case f == 0:
		return append(dst, 0b01000011) // negative zero
	case math.IsInf(f, 1):
		return append(dst, 0b01000000)
	case math.IsInf(f, -1):
		return append(dst, 0b01000001)
	case math.IsNaN(f):
		return append(dst, 0b01000010)
	}

	// compute mantissa and exponent such that the mantissa is odd
	bts := math.Float64bits(f)
	m := bts & (1<<52 - 1)        // mantissa
	e := int((bts >> 52) & 0x7FF) // biased exponent
	if e == 0 {
		// subnormal number, no implicit leading 1 bit
		e = 1
	} else {
		m |= 1 << 52
	}
	e -= 1023 + 52
	shift := bits.TrailingZeros64(m)
	m >>= shift
	e += shift

	// An IEEE765 double has an exponent of 11 bits so this is either 1 or 2 bytes.
	// We are in case a) or b) of Rec. ITU-T X.690, Section 8.5.7.4.
	// In particular, we do not need an extra byte for the number of exponent bytes.
	el := ((bits.Len(uint(max(e, -e-1))) + 1) + 8 - 1) / 8
	ml := (bits.Len64(m) + 8 - 1) / 8 // mantissa is never 0

	s := byte(bts >> 63) // sign (1 bit)
	// First byte is 1s0000bb where s is the sign and bb is an indicator for the
	// number of octets needed for the exponent.
	dst = append(dst, 0b10000000|(s<<6)|byte(el-1))
	for ; el > 0; el-- {
		dst = append(dst, byte(e>>(8*(el-1))))
	}
	for ; ml > 0; ml-- {
		dst = append(dst, byte(m>>(8*(ml-1))))
	}
	return dst
}

// parseBinaryReal parses a float from the REAL representation. b is the first
// byte of the representation, r contains the remaining bytes. The result is
// rounded to the nearest value of the float type t.
//
// If normalized is true, the value must be normalized (see Rec. ITU-T X.690, Section 11.3).
func parseBinaryReal(tag asn1.Tag, t reflect.Type, b byte, r *tlv.ValueReader, normalized bool) (float64, error) {
	s, e, err := parseRealExp(tag, t, b, r, normalized)
	if err != nil {
		return 0, err
	}

	var m uint64
	b, err = r.ReadByte()
	first, last := b, b
	for ; err == nil; b, err = r.ReadByte() {
		last = b
		if m>>56 == 0 {
			m = m<<8 | uint64(b)
			continue
		}
		// m is full. Further bytes only affect the rounding.
		if e >= math.MaxInt64-8 {
			return 0, &StructuralError{Tag: tag, Type: t, Err: errors.New("exponent too large")}
		}
		if b != 0 {
			// Some mantissa bits that do not fit into m are not zero, so we need to round up
			m |= 1
		}
		e += 8
	}
	if err != io.EOF {
		return 0, err
	}
	if m == 0 {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("zero mantissa")}
	}
	if normalized && (first == 0 || last&1 == 0) {
		// first == 0: The mantissa is not minimally encoded (it has leading zeros).
		// last&1 == 0: The mantissa is even.
		return 0, &SyntaxError{Tag: tag, Err: errNotNormalized}
	}

	// The value is m × 2^e. Subnormal numbers have less precision.
	prec, minExp, maxExp := int64(53), int64(-1074), int64(1024)
	if t.Bits() == 32 {
		prec, minExp, maxExp = 24, -149, 128
	}
	if e > maxExp {
		return 0, &StructuralError{Tag: tag, Type: t, Err: errors.New("value out of range")}
	}
	n := int64(bits.Len64(m))
	var f float64
	if e+n < minExp {
		// The value is less than half of the smallest subnormal number. Rounds to 0.
		goto done
	}
	prec = min(prec, e+n-minExp)
	if drop := n - prec; drop > 0 {
		// Round half to even.
		half := uint64(1) << (drop - 1)
		rest := m & (half<<1 - 1)
		m >>= drop
		e += drop
		if rest > half || rest == half && m&1 != 0 {
			m++
		}
	}
	if e+int64(bits.Len64(m)) > maxExp {
		return 0, &StructuralError{Tag: tag, Type: t, Err: errors.New("value out of range")}
	}
	f = math.Ldexp(float64(m), int(e))
done:
	if s != 0 {
		f = -f
	}
	return f, nil
}

// parseRealExp parses the sign and exponent of an ASN.1 REAL value. The raw
// exponent is adjusted to the base (B) and correction factor (F) in the
// encoding.
//
// See Section 8.5 of Rec. ITU-T X.690, in particular Section 8.5.7.
func parseRealExp(tag asn1.Tag, t reflect.Type, b byte, r *tlv.ValueReader, normalized bool) (s byte, e int64, err error) {
	s = (b & 0x40) >> 6     // bit 7 of b
	base := (b & 0x30) >> 4 // bit 6 and 5 of b
	// we keep the binary code of the base for simpler computations later on
	if base > 2 {
		return s, e, &SyntaxError{Tag: tag, Err: errors.New("invalid base")}
	}
	f := (b & 0x0C) >> 2 // bit 4 and 3 of b
	es := 1 + (b & 0x03) // bit 2 and 1 of b
	if normalized && (base != 0 || f != 0) {
		// base != 0: The base is not 2.
		// f != 0: The correction factor is not 0.
		return s, e, &SyntaxError{Tag: tag, Err: errNotNormalized}
	}
	long := es >= 4
	if long {
		if b, err = r.ReadByte(); err != nil {
			return s, e, err
		}
		if b == 0 {
			return s, e, &SyntaxError{Tag: tag, Err: errors.New("invalid exponent size")}
		}
		if normalized && b <= 3 { //nolint:revive,staticcheck // The condition documents the case that is accepted.
			// A short form could encode the exponent. Rec. ITU-T X.690, 11.3.1
			// requires the fewest octets for the exponent, but it is not clear if
			// this includes the octet with the number of exponent octets. Thus the
			// long form is accepted.
			// return s, e, &SyntaxError{Tag: tag, Err: errNotNormalized}
		}
		es = b
	}
	for i := byte(0); i < es; i++ {
		if i == 8 {
			return s, e, &StructuralError{Tag: tag, Type: t, Err: errors.New("exponent too large")}
		}
		if b, err = r.ReadByte(); err != nil {
			return s, e, err
		}
		e = e<<8 | int64(b)
		// BER requires the fewest octets only for the long form (Rec. ITU-T X.690,
		// 8.5.7.4 d), DER and CER for all forms (11.3.1).
		if i == 1 && (long || normalized) && (e&0xFF80 == 0xFF80 || e&0xFF80 == 0x0000) {
			return s, e, &SyntaxError{Tag: tag, Err: errors.New("non-minimal exponent")}
		}
	}
	// Shift up and down in order to sign extend the exponent.
	e <<= 64 - es*8
	e >>= 64 - es*8

	// float64 uses base 2.
	// Scale the exponent for other bases and apply the correction factor.
	if e > math.MaxInt64>>2 || e < math.MinInt64>>2 {
		return s, e, &StructuralError{Tag: tag, Type: t, Err: errors.New("exponent too large")}
	}
	e = e<<base + e*int64(base&0b01)
	e += int64(f)
	return s, e, err
}

// parseDecimalReal parses a float value from the decimal representation of a
// REAL value. b contains the first byte of the representation, r the remaining
// bytes. The result is rounded to the nearest value of the float type t.
func parseDecimalReal(tag asn1.Tag, t reflect.Type, b byte, r *tlv.ValueReader, normalized bool) (float64, error) {
	bs, err := r.AppendTo(nil)
	if err != nil {
		return 0, err
	}
	nr := b & 0x3F
	if nr == 0 || nr > 3 {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid decimal number representation")}
	}
	if normalized && !isNormalizedDecimalReal(string(bs), nr) {
		return 0, &SyntaxError{Tag: tag, Err: errNotNormalized}
	}
	s := string(bs)
	s = strings.TrimLeft(s, " ")
	s = strings.Replace(s, ",", ".", 1)
	// strconv.ParseFloat accepts number that we don't so we do syntax validation
	ok := validateDecimalReal(s, nr)
	if !ok {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid decimal number")}
	}

	f, err := strconv.ParseFloat(s, t.Bits())
	if err != nil {
		// s is valid, so the value is out of range.
		return 0, &StructuralError{Tag: tag, Type: t, Err: errors.New("value out of range")}
	}
	return f, nil
}

// validateDecimalReal validates the syntax of s according to the number representation specified.
// The number representation can be NR1, NR2, or NR3, according to [ISO 6093].
//
// [ISO 6093]: https://www.iso.org/standard/12285.html
func validateDecimalReal(s string, nr byte) bool {
	if s == "" {
		return false
	}
	// Zero has its own encodings (Rec. ITU-T X.690, 8.5.2 and 8.5.3), so the
	// sum of the digits must not be zero.
	var check uint
	if s[0] == '+' || s[0] == '-' {
		s = s[1:]
	}
	i := 0
	for ; i < len(s); i++ {
		if s[i] < '0' || '9' < s[i] {
			break
		}
		check += uint(s[i] & 0x0F)
	}
	if i == 0 {
		return false
	}
	s = s[i:]
	// NR1 parses only (signed) integers
	if nr == 1 || s == "" {
		return s == "" && check != 0
	}
	if s[0] != '.' && s[0] != ',' {
		goto nr3
	}
	for i = 1; i < len(s); i++ {
		if s[i] < '0' || '9' < s[i] {
			break
		}
		check += uint(s[i] & 0x0F)
	}
	s = s[i:]
nr3:
	// NR2 does not have an exponent
	if nr == 2 || len(s) < 2 {
		return s == "" && check != 0
	}
	if s[0] != 'e' && s[0] != 'E' {
		return false
	}
	s = s[1:]
	expCheck := uint(s[0]&0x02) >> 1 // 1 if s[0] == '+', 0 if s[0] == '-' or '0'
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || '9' < s[i] {
			return false
		}
		expCheck += uint(s[i] & 0x0F)
	}
	// zero exponent must have plus sign
	return check != 0 && expCheck != 0
}

// isNormalizedDecimalReal reports whether s, has the form of Rec. ITU-T X.690,
// 11.3.2: no SPACE, a MINUS SIGN only for negative values, no 0 as the first or
// the last digit of the mantissa, FULL STOP and "E" after the mantissa, and an
// exponent "+0" or without a first 0 and PLUS SIGN.
func isNormalizedDecimalReal(s string, nr byte) bool {
	if nr != 3 {
		return false
	}
	mant, exp, ok := strings.Cut(strings.TrimPrefix(s, "-"), ".E")
	if !ok || mant == "" || mant[0] == '0' || mant[len(mant)-1] == '0' || exp == "" {
		return false
	}
	for i := range len(mant) {
		if !isDigit(mant[i]) {
			return false
		}
	}
	if exp == "+0" {
		return true
	}
	exp = strings.TrimPrefix(exp, "-")
	if exp == "" || exp[0] == '0' {
		return false
	}
	for i := range len(exp) {
		if !isDigit(exp[i]) {
			return false
		}
	}
	return true
}

// makeBigFloatCodec returns the codec for [math/big.Float] values as REAL.
func makeBigFloatCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			x := pointerTo[big.Float](v)
			// first octet, exponent length, up to 8 exponent octets, mantissa
			b := appendBigReal(p.reserveBuffer(1+1+8+int(x.MinPrec())/8+1), x)
			p.addPrimitive(cmp.Or(tag, asn1.TagReal), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			tag := h.Tag
			if h.Constructed {
				return &SyntaxError{Tag: tag, Err: errConstructed}
			}
			var b byte
			normalized := options.Test(d.Options(), options.FlagBERNormalizedReals)
			var ret *big.Float
			if r.Len() == 0 {
				*pointerTo[big.Float](v) = big.Float{}
				return nil
			}
			if b, err = r.ReadByte(); err != nil {
				return err
			}
			switch {
			case b&0xC0 == 0x40: // b == 0b01xxxxxx, this indicates a special value
				switch b {
				case 0b01000000:
					ret = big.NewFloat(math.Inf(1))
				case 0b01000001:
					ret = big.NewFloat(math.Inf(-1))
				case 0b01000010:
					return &StructuralError{Tag: tag, Type: v.Type(), Err: errors.New("big.Float cannot represent NaN")}
				case 0b01000011:
					// negative 0
					ret = big.NewFloat(math.Copysign(0, -1))
				default:
					return &SyntaxError{Tag: tag, Err: errors.New("invalid special value")}
				}
			case b&0x80 == 0x80:
				ret, err = parseBinaryBigReal(tag, v.Type(), b, r, normalized)
			default:
				ret, err = parseDecimalBigReal(tag, v.Type(), b, r, normalized)
			}
			if err == io.EOF {
				// the data value ends within the encoding of the REAL value
				return &SyntaxError{Tag: tag, Err: errors.New("REAL value too short")}
			} else if err != nil {
				return err
			}
			pointerTo[big.Float](v).Copy(ret)
			return nil
		},
		match: matchTag(asn1.TagReal),
	}
}

// appendBigReal appends the contents of the REAL encoding of x to dst.
func appendBigReal(dst []byte, x *big.Float) []byte {
	switch {
	case x.Sign() == 0 && !x.Signbit():
		// positive zero, no content bytes
		return dst
	case x.Sign() == 0:
		return append(dst, 0b01000011) // negative zero
	case x.IsInf() && !x.Signbit():
		return append(dst, 0b01000000)
	case x.IsInf():
		return append(dst, 0b01000001)
	}
	// big.Float cannot be NaN

	// compute integer mantissa and corresponding exponent
	var sign byte
	if x.Signbit() {
		sign = 1
	}
	// using MinPrec ensures that the integer mantissa is odd
	prec := int(x.MinPrec())
	mant := new(big.Float)
	exp := x.MantExp(mant)
	iMant, _ := mant.SetMantExp(mant, prec).Int(nil)
	exp -= prec

	// calculate the number of bytes for the exponent
	el := ((bits.Len(uint(max(exp, -exp-1))) + 1) + 8 - 1) / 8

	// First byte is 1s0000bb where s is the sign and bb is an indicator for the
	// number of octets needed for the exponent.
	b := 0b10000000 | (sign << 6)
	if el <= 3 {
		b |= byte(el - 1)
	} else {
		b |= 0b11
	}
	dst = append(dst, b)
	if el > 3 {
		dst = append(dst, byte(el))
	}
	for ; el > 0; el-- {
		dst = append(dst, byte(exp>>(8*(el-1))))
	}
	return appendBigIntBytes(dst, iMant)
}

// parseBinaryBigReal parses a REAL in binary representation into a big.Float.
func parseBinaryBigReal(tag asn1.Tag, t reflect.Type, b byte, r *tlv.ValueReader, normalized bool) (*big.Float, error) {
	s, e, err := parseRealExp(tag, t, b, r, normalized)
	if err != nil {
		return nil, err
	}
	mbs, err := r.AppendTo(nil)
	if err != nil {
		return nil, err
	}
	m := new(big.Int).SetBytes(mbs)
	if m.Sign() == 0 {
		return nil, &SyntaxError{Tag: tag, Err: errors.New("zero mantissa")}
	}
	if normalized && (mbs[0] == 0 || mbs[len(mbs)-1]&1 == 0) {
		// mbs[0] == 0: The mantissa is not minimally encoded (it has leading zeros).
		// mbs[len(mbs)-1]&1 == 0: The mantissa is even.
		return nil, &SyntaxError{Tag: tag, Err: errNotNormalized}
	}
	if n := int64(m.BitLen()); e < big.MinExp-n || e > big.MaxExp-n {
		return nil, &StructuralError{Tag: tag, Type: t, Err: errors.New("exponent too large")}
	}
	ret := new(big.Float).SetMantExp(new(big.Float).SetInt(m), int(e))
	if s != 0 {
		ret.Neg(ret)
	}
	return ret, nil
}

// parseDecimalBigReal parses a REAL in decimal representation into a big.Float.
func parseDecimalBigReal(tag asn1.Tag, t reflect.Type, b byte, r *tlv.ValueReader, normalized bool) (*big.Float, error) {
	bs, err := r.AppendTo(nil)
	if err != nil {
		return nil, err
	}
	nr := b & 0x3F
	if nr == 0 || nr > 3 {
		return nil, &SyntaxError{Tag: tag, Err: errors.New("invalid decimal number representation")}
	}
	if normalized && !isNormalizedDecimalReal(string(bs), nr) {
		return nil, &SyntaxError{Tag: tag, Err: errNotNormalized}
	}
	s := string(bs)
	s = strings.TrimLeft(s, " ")
	s = strings.Replace(s, ",", ".", 1)
	// strconv.ParseFloat accepts number that we don't so we do syntax validation
	ok := validateDecimalReal(s, nr)
	if !ok {
		return nil, &SyntaxError{Tag: tag, Err: errors.New("invalid decimal number")}
	}

	f, _, err := new(big.Float).SetPrec(128).Parse(s, 10)
	if err != nil {
		// s is valid, so the value is out of range.
		return nil, &StructuralError{Tag: tag, Type: t, Err: errors.New("value out of range")}
	}
	return f, nil
}

//endregion

//region [UNIVERSAL 12] UTF8String, [UNIVERSAL 18] NumericString, [UNIVERSAL 19] PrintableString, [UNIVERSAL 22] IA5String, [UNIVERSAL 26] VisibleString, [UNIVERSAL 28] UniversalString, [UNIVERSAL 30] BMPString

// makeStringCodec returns the codec for Go strings as ASN.1 character string
// types. st is the UNIVERSAL tag of the character string type. If st is zero,
// the tag of the data value selects the type. Without a tag of a character
// string type, the string is encoded as UTF8String.
func makeStringCodec(st asn1.Tag) *codec {
	if st != 0 && stringType(st) != st {
		panic("ber: " + st.String() + " is not a character string type")
	}
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			typ := stringType(cmp.Or(st, tag))
			s := v.String()
			if !validString(typ, s) {
				return &EncodeError{v, errors.New(v.Type().String() + " contains invalid characters")}
			}
			tag = cmp.Or(tag, typ)
			switch typ {
			case asn1.TagUniversalString:
				b := p.reserveBuffer(4 * utf8.RuneCountInString(s))
				for _, r := range s {
					b = append(b, byte(r>>24), byte(r>>16), byte(r>>8), byte(r))
				}
				planString(p, tag, p.keepBuffer(b))
				return nil
			case asn1.TagBMPString:
				b := p.reserveBuffer(2 * utf8.RuneCountInString(s))
				for _, r := range s {
					b = append(b, byte(r>>8), byte(r))
				}
				planString(p, tag, p.keepBuffer(b))
				return nil
			}
			planString(p, tag, unsafe.Slice(unsafe.StringData(s), len(s))) //nolint:gosec // The encoder only reads the bytes, so they can share the memory of s.
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			s, err := decodeString(d, st)
			if err != nil {
				return err
			}
			v.SetString(s)
			return nil
		},
		match: matchTag(cmp.Or(st, asn1.TagUTF8String)),
	}
}

// stringType returns tag if it is the tag of a character string type.
// Otherwise, it returns the tag of UTF8String.
func stringType(tag asn1.Tag) asn1.Tag {
	switch tag {
	case asn1.TagNumericString,
		asn1.TagPrintableString,
		asn1.TagIA5String,
		asn1.TagVisibleString,
		asn1.TagUniversalString,
		asn1.TagBMPString:
		return tag
	}
	return asn1.TagUTF8String
}

// validString reports whether s is valid for the character string type typ.
func validString(typ asn1.Tag, s string) bool {
	switch typ {
	case asn1.TagNumericString:
		return asn1.NumericString(s).IsValid()
	case asn1.TagPrintableString:
		return asn1.PrintableString(s).IsValid()
	case asn1.TagIA5String:
		return asn1.IA5String(s).IsValid()
	case asn1.TagVisibleString:
		return asn1.VisibleString(s).IsValid()
	case asn1.TagUniversalString:
		return asn1.UniversalString(s).IsValid()
	case asn1.TagBMPString:
		return asn1.BMPString(s).IsValid()
	}
	return asn1.UTF8String(s).IsValid()
}

// decodeString decodes the next data value of d as a character string. st
// selects the character string type, as for [makeStringCodec].
func decodeString(d *tlv.Decoder, st asn1.Tag) (string, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return "", err
	}
	h := sr.Header()
	typ := stringType(cmp.Or(st, h.Tag))
	switch typ {
	case asn1.TagUniversalString:
		// The encoding is UTF-32.
		buf, err := sr.AppendTo(nil)
		if err != nil {
			return "", err
		}
		if len(buf)%4 != 0 {
			return "", &SyntaxError{Tag: h.Tag, Err: errors.New("length of UniversalString is no multiple of 4")}
		}
		var sb strings.Builder
		sb.Grow(len(buf) / 4)
		for i := 0; i < len(buf); i += 4 {
			x := rune(binary.BigEndian.Uint32(buf[i:]))
			if !utf8.ValidRune(x) {
				return "", &SyntaxError{Tag: h.Tag, Err: errors.New("UniversalString contains invalid characters")}
			}
			sb.WriteRune(x)
		}
		return sb.String(), nil
	case asn1.TagBMPString:
		// The encoding is UTF-16.
		buf, err := sr.AppendTo(nil)
		if err != nil {
			return "", err
		}
		if len(buf)%2 != 0 {
			return "", &SyntaxError{Tag: h.Tag, Err: errors.New("odd-length BMP string")}
		}
		var sb strings.Builder
		sb.Grow(len(buf) / 2)
		for i := 0; i < len(buf); i += 2 {
			x := rune(binary.BigEndian.Uint16(buf[i:]))
			// A string cannot contain surrogates, so IsValid cannot find them.
			if utf16.IsSurrogate(x) {
				return "", &SyntaxError{Tag: h.Tag, Err: errors.New("BMPString contains invalid characters")}
			}
			sb.WriteRune(x)
		}
		if s := sb.String(); asn1.BMPString(s).IsValid() {
			return s, nil
		}
		return "", &SyntaxError{Tag: h.Tag, Err: errors.New("BMPString contains invalid characters")}
	}
	s, err := sr.ReadString()
	if err != nil {
		return "", err
	}
	if !validString(typ, s) {
		return "", &SyntaxError{Tag: h.Tag, Err: errors.New(typ.String() + " contains invalid characters")}
	}
	return s, nil
}

//endregion

//region [UNIVERSAL 13] RELATIVE-OID

// makeRelativeOIDCodec returns the codec for the ASN.1 RELATIVE-OID type.
func makeRelativeOIDCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			oid := valueOf[asn1.RelativeOID](v)
			if !oid.IsValid() {
				return &EncodeError{v, errors.New("invalid asn1.RelativeOID")}
			}
			b := p.reserveBuffer(vlqSize(oid))
			for _, n := range oid {
				b = vlq.Append(b, n)
			}
			p.addPrimitive(cmp.Or(tag, asn1.TagRelativeOID), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			if h.Constructed {
				return &SyntaxError{Tag: h.Tag, Err: errConstructed}
			}
			if r.Len() == 0 {
				return &SyntaxError{Tag: h.Tag, Err: errors.New("zero length RELATIVE-OID")}
			}
			oid := pointerTo[asn1.RelativeOID](v)
			*oid, err = decodeRelativeOID(r, (*oid)[:0])
			return err
		},
		match: matchTag(asn1.TagRelativeOID),
	}
}

// vlqSize returns the number of bytes of the base-128 encoding of ns.
func vlqSize(ns []uint) int {
	l := 0
	for _, n := range ns {
		l += vlq.Size(n)
	}
	return l
}

// decodeRelativeOID appends the OID components of r to dst and returns the
// extended slice.
func decodeRelativeOID[S ~[]uint](r *tlv.ValueReader, dst S) (S, error) {
	for {
		n, err := decodeSubidentifier(r)
		if err == io.EOF {
			return dst, nil
		} else if err != nil {
			return dst, err
		}
		dst = append(dst, n)
	}
}

// decodeSubidentifier decodes the next sub-identifier of an OID or
// RELATIVE-OID from r. At the end of r, decodeSubidentifier returns io.EOF.
func decodeSubidentifier(r *tlv.ValueReader) (uint, error) {
	n, err := vlq.ReadMinimal[uint](r)
	switch {
	case err == io.ErrUnexpectedEOF && r.Len() == 0:
		// the data value ends within the sub-identifier
		err = &SyntaxError{Err: errors.New("truncated sub-identifier")}
	case err == vlq.ErrNotMinimal || err == vlq.ErrOverflow:
		err = &SyntaxError{Err: err}
	}
	return n, err
}

//endregion

//region [UNIVERSAL 14] TIME

// makeTimeCodec returns the codec for Go types with the underlying type
// [time.Time] as ASN.1 time types. tt is the UNIVERSAL tag of the time type. If
// tt is zero, the tag of the data value selects the type. Without a tag of a
// time type, the value is encoded as TIME.
//
// Currently only a subset of representable dates can be decoded. Sub-nanosecond
// precision is silently discarded.
func makeTimeCodec(tt asn1.Tag) *codec {
	if tt != 0 && timeType(tt) != tt {
		panic("ber: " + tt.String() + " is not a time type")
	}
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			typ := timeType(cmp.Or(tt, tag))
			t := valueOf[time.Time](v)
			if (typ == asn1.TagUTCTime || typ == asn1.TagGeneralizedTime) && options.Test(p.opts, options.FlagBERCanonicalTimes) {
				if loc := t.Location(); loc == time.Local || loc == asn1.LocalTime {
					return &EncodeError{v, errors.New("local time without time zone")}
				}
				t = t.UTC()
			}
			var s string
			var err error
			switch typ {
			case asn1.TagUTCTime:
				if !asn1.UTCTime(t).IsValid() {
					err = errors.New("cannot represent time as UTCTime")
				}
				s = asn1.UTCTime(t).String()
			case asn1.TagGeneralizedTime:
				if !asn1.GeneralizedTime(t).IsValid() {
					err = errors.New("cannot represent time as GeneralizedTime")
				}
				s = asn1.GeneralizedTime(t).String()
			case asn1.TagDate:
				if !asn1.Date(t).IsValid() {
					err = errors.New("invalid Date")
				}
				s = t.Format("20060102")
			case asn1.TagTimeOfDay:
				if !asn1.TimeOfDay(t).IsValid() {
					err = errors.New("invalid TimeOfDay")
				}
				s = t.Format("150405")
			case asn1.TagDateTime:
				if !asn1.DateTime(t).IsValid() {
					err = errors.New("invalid DateTime")
				}
				s = t.Format("20060102150405")
			default:
				if !asn1.Time(t).IsValid() {
					err = errors.New("cannot represent time as TIME")
				}
				s = asn1.Time(t).String()
			}
			if err != nil {
				return &EncodeError{v, err}
			}
			b := append(p.reserveBuffer(len(s)), s...)
			p.addPrimitive(cmp.Or(tag, typ), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			sr, err := NewStringReader(d)
			if err != nil {
				return err
			}
			h := sr.Header()
			typ := cmp.Or(tt, timeType(h.Tag))
			// UTCTime and GeneralizedTime are VisibleStrings, which can be
			// constructed.
			if h.Constructed && typ != asn1.TagUTCTime && typ != asn1.TagGeneralizedTime {
				return &SyntaxError{Tag: h.Tag, Err: errConstructed}
			}
			s, err := sr.ReadString()
			if err != nil {
				return err
			}
			var t time.Time
			var ok bool
			var name string
			switch typ {
			case asn1.TagUTCTime:
				t, ok = parseUTCTime(s)
				name = "UTCTime"
			case asn1.TagGeneralizedTime:
				t, ok = parseGeneralizedTime(s)
				name = "GeneralizedTime"
			case asn1.TagDate:
				t, ok = parseDate(s)
				name = "DATE"
			case asn1.TagTimeOfDay:
				t, ok = parseTimeOfDay(s)
				name = "TIME-OF-DAY"
			case asn1.TagDateTime:
				t, ok = parseDateTime(s)
				name = "DATE-TIME"
			default:
				t, ok = parseTime(s)
				name = "TIME"
			}
			if !ok {
				return &SyntaxError{Tag: h.Tag, Err: errors.New("invalid " + name)}
			}
			if options.Test(d.Options(), options.FlagBERCanonicalTimes) && !isCanonicalTime(typ, s) {
				return &SyntaxError{Tag: h.Tag, Err: errors.New(name + " is not in canonical form")}
			}
			*pointerTo[time.Time](v) = t
			return nil
		},
		match: matchTag(cmp.Or(tt, asn1.TagTime)),
	}
}

// isCanonicalTime reports whether s, a valid value of the time type typ, has
// the canonical form of Rec. ITU-T X.690, 11.7 to 11.9.
func isCanonicalTime(typ asn1.Tag, s string) bool {
	switch typ {
	case asn1.TagUTCTime:
		// UTC with seconds
		return len(s) == 13 && s[12] == 'Z'
	case asn1.TagGeneralizedTime:
		// UTC with seconds, and a fraction of seconds without trailing zeros
		if len(s) < 15 || s[len(s)-1] != 'Z' {
			return false
		}
		for i := range 14 {
			if !isDigit(s[i]) {
				return false
			}
		}
		f := s[14 : len(s)-1]
		return f == "" || len(f) >= 2 && f[0] == '.' && f[len(f)-1] != '0'
	case asn1.TagTime:
		// no minutes in a time difference of whole hours
		if n := len(s); n >= 6 && (s[n-6] == '+' || s[n-6] == '-') && s[n-3:] == ":00" {
			return false
		}
		// a full stop as the decimal sign
		return !strings.ContainsRune(s, ',')
	case asn1.TagDuration:
		// a full stop as the decimal sign
		if strings.ContainsRune(s, ',') {
			return false
		}
		// Rec. ITU-T X.690, 11.9.1 d): no zero components, except the least
		// significant component. s is a valid DURATION, so only the last
		// component can have a fraction, and there are no leading zeros.
		s = strings.TrimPrefix(s, "T")
		for first := true; ; first = false {
			i := strings.IndexAny(s, "HMS")
			if i < len(s)-1 {
				if s[:i] == "0" {
					return false
				}
				s = s[i+1:]
				continue
			}
			if !first && strings.Trim(s[:i], "0.") == "" { //nolint:revive,staticcheck // The condition documents the case that is accepted.
				// The least significant component is zero. It is not clear if
				// 11.9.1 d) keeps it ("except the least significant time
				// component that is present") or if it requires the shorter
				// form. Thus both forms are accepted.
			}
			return true
		}
	case asn1.TagDate, asn1.TagTimeOfDay, asn1.TagDateTime:
		// The parsers of these types accept only the canonical form.
		return true
	}
	panic("ber: " + typ.String() + " is not a time type")
}

// timeType returns tag if it is the tag of a time type. Otherwise, it returns
// the tag of TIME.
func timeType(tag asn1.Tag) asn1.Tag {
	switch tag {
	case asn1.TagUTCTime,
		asn1.TagGeneralizedTime,
		asn1.TagDate,
		asn1.TagTimeOfDay,
		asn1.TagDateTime:
		return tag
	}
	return asn1.TagTime
}

// parseTime parses the value notation of a TIME value that is a date (Date=YMD,
// Date=YD, or Date=YWD), optionally with a time of day.
func parseTime(s string) (time.Time, bool) {
	datePart, timePart, hasTime := strings.Cut(s, "T")
	year, month, day, ok := parseTimeDate(datePart)
	if !ok {
		return time.Time{}, false
	}
	var tod time.Duration
	loc := asn1.LocalTime
	if hasTime {
		var rest string
		if tod, rest, ok = parseHMS(timePart, ":"); !ok {
			return time.Time{}, false
		}
		if loc, ok = parseTimeZone(rest, ":"); !ok {
			return time.Time{}, false
		}
	}
	return makeTime(year, month, day, tod, loc)
}

// parseTimeDate parses a date of a TIME value in the extended format. It
// returns the calendar date.
func parseTimeDate(s string) (year int, month time.Month, day int, ok bool) {
	// The year has four digits (Year=Basic, Year=Proleptic), a minus sign and
	// four digits (Year=Negative), or a sign and five or more digits without
	// leading zeros (Year=L5, Year=L6, …).
	sign := 0
	if s != "" && (s[0] == '+' || s[0] == '-') {
		sign = 44 - int(s[0])
		s = s[1:]
	}
	n := 0
	for n < len(s) && isDigit(s[n]) {
		n++
	}
	// More than 9 digits can overflow an int.
	if !(n == 4 && sign <= 0 || n > 4 && n <= 9 && sign != 0 && s[0] != '0') {
		return 0, 0, 0, false
	}
	year, _ = atoi(s[:n])
	if sign < 0 {
		if year == 0 {
			return 0, 0, 0, false
		}
		year = -year
	}
	s = s[n:]
	switch {
	case len(s) == 6 && s[0] == '-' && s[3] == '-' && s[1] != 'W': // -MM-DD
		m, ok1 := atoi(s[1:3])
		d, ok2 := atoi(s[4:])
		return year, time.Month(m), d, ok1 && ok2
	case len(s) == 4 && s[0] == '-': // -DDD
		n, ok := atoi(s[1:])
		t := time.Date(year, 1, n, 0, 0, 0, 0, time.UTC)
		return year, t.Month(), t.Day(), ok && n > 0 && t.Year() == year
	case len(s) == 6 && s[:2] == "-W" && s[4] == '-': // -Www-D
		w, ok1 := atoi(s[2:4])
		d, ok2 := atoi(s[5:])
		if !ok1 || !ok2 || w < 1 || d < 1 || d > 7 {
			return 0, 0, 0, false
		}
		// Week 1 is the week with January 4. Weeks start on Monday.
		jan4 := time.Date(year, 1, 4, 0, 0, 0, 0, time.UTC)
		t := jan4.AddDate(0, 0, (w-1)*7+d-1-(int(jan4.Weekday())+6)%7)
		y, wk := t.ISOWeek()
		return t.Year(), t.Month(), t.Day(), y == year && wk == w
	}
	return 0, 0, 0, false
}

// parseHMS parses a time of day: hours, optional minutes, optional seconds,
// and an optional decimal fraction of the last component. These are the
// settings Time=H, HM, HMS, HFn, HMFn, and HMSFn of Rec. ITU-T X.680, Table 6.
// sep is the separator between the components. It returns the time since the
// start of the day (24:00:00 at the end of the day) and the rest of s.
func parseHMS(s, sep string) (d time.Duration, rest string, ok bool) {
	if len(s) < 2 {
		return 0, s, false
	}
	var hour, minute, second int
	var frac time.Duration
	if hour, ok = atoi(s[:2]); !ok {
		return 0, s, false
	}
	s = s[2:]
	unit := time.Hour
	// A digit that is not followed by a second digit is left in rest, which
	// the callers reject.
	if r, found := strings.CutPrefix(s, sep); found && len(r) >= 2 && isDigit(r[0]) {
		if minute, ok = atoi(r[:2]); !ok {
			return 0, s, false
		}
		s = r[2:]
		unit = time.Minute
		if r, found := strings.CutPrefix(s, sep); found && len(r) >= 2 && isDigit(r[0]) {
			if second, ok = atoi(r[:2]); !ok {
				return 0, s, false
			}
			s = r[2:]
			unit = time.Second
		}
	}
	if s != "" && (s[0] == '.' || s[0] == ',') {
		i := 1
		for ; i < len(s) && isDigit(s[i]); i++ {
			// Digits below one nanosecond are discarded.
			unit /= 10
			frac += time.Duration(s[i]-'0') * unit
		}
		if i == 1 {
			return 0, s, false
		}
		s = s[i:]
	}
	if hour == 24 {
		ok = minute == 0 && second == 0 && frac == 0
	} else {
		ok = hour < 24 && minute < 60 && second < 60
	}
	d = time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute + time.Duration(second)*time.Second + frac
	return d, s, ok
}

// parseTimeZone parses the time zone of a time value: "Z" for UTC, or a sign
// and the difference to UTC in hours and optional minutes. sep is the separator
// between hours and minutes. An empty s is local time.
func parseTimeZone(s, sep string) (*time.Location, bool) {
	switch {
	case s == "":
		return asn1.LocalTime, true
	case s == "Z":
		return time.UTC, true
	case s[0] != '+' && s[0] != '-':
		return nil, false
	}
	sign := 44 - int(s[0])
	var hh, mm string
	switch z := s[1:]; {
	case len(z) == 2:
		hh, mm = z, "00"
	case len(z) == 4+len(sep) && z[2:2+len(sep)] == sep:
		hh, mm = z[:2], z[2+len(sep):]
	default:
		return nil, false
	}
	hour, ok1 := atoi(hh)
	minute, ok2 := atoi(mm)
	if !ok1 || !ok2 || hour > 23 || minute > 59 {
		return nil, false
	}
	return time.FixedZone("", sign*(hour*3600+minute*60)), true
}

// makeTime returns the time for the calendar date and the time of day in loc.
// It reports whether the date is valid. 24:00:00 is 00:00:00 of the next day.
func makeTime(year int, month time.Month, day int, d time.Duration, loc *time.Location) (time.Time, bool) {
	date := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	if date.Year() != year || date.Month() != month || date.Day() != day {
		return time.Time{}, false
	}
	// time.Date adds the excess seconds to the wall clock time.
	return time.Date(year, month, day, 0, 0, int(d/time.Second), int(d%time.Second), loc), true
}

// atoi parses s, which must contain only decimal digits. s must be short
// enough for the value to fit into an int.
func atoi(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for i := range len(s) {
		if !isDigit(s[i]) {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

//endregion

//region [UNIVERSAL 16] SEQUENCE

// The SEQUENCE type is also implemented by Sequence.

// makeSequenceCodec returns the codec for the slice or array type t as
// SEQUENCE OF.
func makeSequenceCodec(t reflect.Type) *codec {
	elem := sync.OnceValue(func() *codec { return codecFor(t.Elem()) })
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			p.beginConstructed(cmp.Or(tag, asn1.TagSequence))
			defer p.endConstructed()
			c := elem()
			for j := range v.Len() {
				if err := c.planValue(p, v.Index(j), internal.FieldParameters{}); err != nil {
					return err
				}
			}
			return nil
		},
		// Decoding overwrites any previous contents of the slice or array.
		// Decoding into an array requires exactly as many data values as the
		// array has elements.
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, _, err := d.ReadHeader()
			if err != nil {
				return err
			}
			if !h.Constructed {
				return &SyntaxError{Err: errPrimitive}
			}
			return elem().decodeElements(d, v, internal.FieldParameters{})
		},
		match: func(_ reflect.Value, tag asn1.Tag) bool {
			return tag == asn1.TagSequence || tag == asn1.TagSet
		},
	}
}

// makeStructCodec returns the codec for the struct type t. The fields are the
// elements of a SEQUENCE.
func makeStructCodec(t reflect.Type) *codec {
	fields, err := internal.StructFields(t)
	if err != nil {
		msg := t.String() + ": " + err.Error()
		return &codec{
			marshal: func(*encodePlan, reflect.Value, asn1.Tag) error {
				return &UnsupportedTypeError{Type: t, msg: "cannot encode " + msg}
			},
			unmarshal: func(_ *tlv.Decoder, v reflect.Value) error {
				return &InvalidDecodeError{Value: v, msg: "cannot decode into " + msg}
			},
		}
	}
	// The field codecs are resolved on first use, so that recursive types do
	// not recurse in codecFor.
	codecs := sync.OnceValue(func() []*codec {
		cs := make([]*codec, len(fields))
		for i, f := range fields {
			if f.Type != internal.ExtensibleType && !f.Params.Group {
				cs[i] = codecFor(f.Type)
			}
		}
		return cs
	})
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			p.beginConstructed(cmp.Or(tag, asn1.TagSequence))
			defer p.endConstructed()
			cs := codecs()
			for i := 0; i < len(fields); i++ {
				f := fields[i]
				if f.Type == internal.ExtensibleType {
					continue
				}
				fv, err := v.FieldByIndexErr(f.Index)
				if err != nil {
					return &EncodeError{v, errors.New("nil embedded or inline struct pointer")}
				}
				if f.Params.Group {
					if fv.IsNil() {
						i += f.GroupLen
					}
					continue
				}
				if err = cs[i].planValue(p, fv, f.Params); err != nil {
					return err
				}
			}
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, _, err := d.ReadHeader()
			if err != nil {
				return err
			}
			if !h.Constructed {
				return &SyntaxError{Err: errPrimitive}
			}
			// extension is true for the fields after the first extension
			// marker and before the second one.
			extension := false
			cs := codecs()
			for i := 0; i < len(fields); i++ {
				f := fields[i]
				if f.Type == internal.ExtensibleType {
					if extension {
						if err = skipExtensions(d, v, fields[i+1:], cs[i+1:]); err != nil {
							return err
						}
					}
					extension = !extension
					continue
				}
				if f.Params.Group {
					if err = decodeExtensionAdditionGroup(d, v, f, fields[i+1:i+1+f.GroupLen], cs[i+1:i+1+f.GroupLen]); err != nil {
						return err
					}
					i += f.GroupLen
					continue
				}
				fv, err := ensureFieldByIndex(v, f.Index)
				if err != nil {
					return err
				}
				// Extension attributes are always optional
				optional := f.Params.Optional || extension
				next, err := d.PeekHeader()
				if err != nil {
					return err
				}
				if next.Tag == tlv.TagEndOfContents {
					if !optional {
						return &StructuralError{Type: t, Err: errors.New("not enough values")}
					}
					continue
				}
				offset := d.InputOffset()
				err = cs[i].decodeValue(d, fv, f.Params)
				if optional && errors.Is(err, errTagMismatch) && d.InputOffset() == offset {
					continue
				} else if err != nil {
					return err
				}
			}
			if extension {
				if err = skipExtensions(d, v, nil, nil); err != nil {
					return err
				}
			}
			next, err := d.PeekHeader()
			if err != nil {
				return err
			}
			if next.Tag != tlv.TagEndOfContents {
				return &StructuralError{Type: t, Err: errors.New("too many values")}
			}
			_, _, err = d.ReadHeader() // end-of-contents
			return err
		},
		match: matchTag(asn1.TagSequence),
	}
}

// decodeExtensionAdditionGroup decodes the extension addition group g of the
// struct v. fields are the fields of the group and cs are their codecs. If a
// field of the group is present, all fields that are not optional must be
// present (Rec. ITU-T X.680, 25.13). If no field is present, the group is left
// unmodified.
func decodeExtensionAdditionGroup(d *tlv.Decoder, v reflect.Value, g internal.Field, fields []internal.Field, cs []*codec) error {
	gp, err := ensureFieldByIndex(v, g.Index)
	if err != nil {
		return err
	}
	// A new group is set only if a field is present.
	gv := gp
	if gp.IsNil() {
		gv = reflect.New(g.Type.Elem())
	}
	present, missing := false, false
	for i, f := range fields {
		fv, err := ensureFieldByIndex(gv.Elem(), f.Index[len(g.Index):])
		if err != nil {
			return err
		}
		h, err := d.PeekHeader()
		if err != nil {
			return err
		}
		if h.Tag == tlv.TagEndOfContents {
			missing = missing || !f.Params.Optional
			continue
		}
		offset := d.InputOffset()
		err = cs[i].decodeValue(d, fv, f.Params)
		if errors.Is(err, errTagMismatch) && d.InputOffset() == offset {
			missing = missing || !f.Params.Optional
			continue
		} else if err != nil {
			return err
		}
		present = true
	}
	switch {
	case !present:
		return nil
	case missing:
		return &StructuralError{Type: g.Type, Err: errors.New("incomplete extension addition group")}
	case gp.IsNil():
		gp.Set(gv)
	}
	return nil
}

// skipExtensions skips the unknown extension additions at the extension
// insertion point of the struct v. fields are the fields of v after the
// insertion point and cs are their codecs. An unknown extension addition does
// not match a field up to the first field that is not optional (Rec. ITU-T
// X.680, 25.7).
func skipExtensions(d *tlv.Decoder, v reflect.Value, fields []internal.Field, cs []*codec) error {
	for {
		h, err := d.PeekHeader()
		if err != nil || h.Tag == tlv.TagEndOfContents {
			return err
		}
		for i, f := range fields {
			fv, err := ensureFieldByIndex(v, f.Index)
			if err != nil {
				return err
			}
			if cs[i].matches(fv, f.Params, h.Tag) {
				return nil
			}
			if !f.Params.Optional {
				break
			}
		}
		// h didn't match anything. Skip it.
		if _, _, err = d.ReadHeader(); err != nil {
			return err
		}
		if err = d.Skip(); err != nil {
			return err
		}
	}
}

// makeSeqCodec returns the codec for iterator functions that yield values of
// type elem, as SEQUENCE OF with indefinite length. A nil function is an empty
// SEQUENCE OF.
func makeSeqCodec(elem reflect.Type) *codec {
	c := sync.OnceValue(func() *codec { return codecFor(elem) })
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			h := tlv.Header{Tag: cmp.Or(tag, asn1.TagSequence), Constructed: true, Length: tlv.LengthIndefinite}
			p.values = append(p.values, planEntry{h: h, dv: seqDataValue{v, c()}})
			return nil
		},
	}
}

// seqDataValue is the [DataValue] for an iterator function. It encodes each
// element with the codec c when the function yields it.
type seqDataValue struct {
	v reflect.Value
	c *codec
}

func (sv seqDataValue) WriteBER(e *tlv.Encoder, h tlv.Header) error {
	if _, err := e.WriteHeader(h); err != nil {
		return err
	}
	if !sv.v.IsNil() {
		for x := range sv.v.Seq() {
			if err := sv.c.encodeTo(e, x, internal.FieldParameters{}); err != nil {
				return err
			}
		}
	}
	_, err := e.WriteHeader(tlv.EndOfContents)
	return err
}

//endregion

//region [UNIVERSAL 17] SET

// makeSetCodec returns the codec for the [asn1.SetOf] type t.
func makeSetCodec(t reflect.Type) *codec {
	elem := sync.OnceValue(func() *codec { return codecFor(t.Elem()) })
	c := makeSequenceCodec(t)
	c.marshal = func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
		p.beginConstructed(cmp.Or(tag, asn1.TagSet))
		defer p.endConstructed()
		if !options.Test(p.opts, options.FlagBERSortedSetOf) {
			for j := range v.Len() {
				if err := elem().planValue(p, v.Index(j), internal.FieldParameters{}); err != nil {
					return err
				}
			}
			return nil
		}
		// Sort the elements by their encodings.
		encs := make([][]byte, 0, v.Len())
		for j := range v.Len() {
			b, err := elem().encodeToBytes(v.Index(j), internal.FieldParameters{}, p.opts, p.depth)
			if err != nil {
				return err
			}
			encs = append(encs, b)
		}
		slices.SortFunc(encs, bytes.Compare)
		for _, b := range encs {
			var h tlv.Header
			h.Tag, h.Constructed, h.Length, _ = tlvinternal.ValidateRawValue(b, asn1.Options{})
			p.values = append(p.values, planEntry{h: h, data: b, raw: true})
		}
		return nil
	}
	c.match = matchTag(asn1.TagSet)
	return c
}

//endregion

//region [UNIVERSAL 23] UTCTime

// parseUTCTime parses the value notation of a UTCTime value.
func parseUTCTime(s string) (time.Time, bool) {
	if len(s) < 11 {
		return time.Time{}, false
	}
	year, ok1 := atoi(s[:2])
	month, ok2 := atoi(s[2:4])
	day, ok3 := atoi(s[4:6])
	hour, ok4 := atoi(s[6:8])
	minute, ok5 := atoi(s[8:10])
	s = s[10:]
	second, ok6 := 0, true
	if len(s) >= 2 && isDigit(s[0]) {
		second, ok6 = atoi(s[:2])
		s = s[2:]
	}
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, false
	}
	// The time zone has minutes.
	if s != "Z" && len(s) != 5 {
		return time.Time{}, false
	}
	loc, ok := parseTimeZone(s, "")
	if !ok {
		return time.Time{}, false
	}
	// UTCTime only encodes times prior to 2050. See https://tools.ietf.org/html/rfc5280#section-4.1.2.5.1
	if year < 50 {
		year += 2000
	} else {
		year += 1900
	}
	return makeTime(year, time.Month(month), day, time.Duration(hour)*time.Hour+time.Duration(minute)*time.Minute+time.Duration(second)*time.Second, loc)
}

//endregion

//region [UNIVERSAL 24] GeneralizedTime

// parseGeneralizedTime parses the value notation of a GeneralizedTime value.
func parseGeneralizedTime(s string) (time.Time, bool) {
	if len(s) < 10 {
		return time.Time{}, false
	}
	year, ok1 := atoi(s[:4])
	month, ok2 := atoi(s[4:6])
	day, ok3 := atoi(s[6:8])
	t, rest, ok4 := parseHMS(s[8:], "")
	// Midnight at the end of a day is not allowed.
	if !ok1 || !ok2 || !ok3 || !ok4 || year == 0 || t == 24*time.Hour {
		return time.Time{}, false
	}
	loc, ok := parseTimeZone(rest, "")
	if !ok {
		return time.Time{}, false
	}
	return makeTime(year, time.Month(month), day, t, loc)
}

//endregion

//region [UNIVERSAL 31] DATE

// parseDate parses the contents octets of a DATE value: YYYYMMDD.
func parseDate(s string) (time.Time, bool) {
	if len(s) != 8 {
		return time.Time{}, false
	}
	year, ok1 := atoi(s[:4])
	month, ok2 := atoi(s[4:6])
	day, ok3 := atoi(s[6:])
	if !ok1 || !ok2 || !ok3 || year < 1582 {
		return time.Time{}, false
	}
	return makeTime(year, time.Month(month), day, 0, asn1.LocalTime)
}

//endregion

//region [UNIVERSAL 32] TIME-OF-DAY

// parseTimeOfDay parses the contents octets of a TIME-OF-DAY value: hhmmss.
// Midnight at the end of a day is not supported.
func parseTimeOfDay(s string) (time.Time, bool) {
	// The value has no fraction.
	if len(s) != 6 || strings.ContainsAny(s, ".,") {
		return time.Time{}, false
	}
	t, rest, ok := parseHMS(s, "")
	if !ok || rest != "" || t == 24*time.Hour {
		return time.Time{}, false
	}
	return makeTime(1, 1, 1, t, asn1.LocalTime)
}

//endregion

//region [UNIVERSAL 33] DATE-TIME

// parseDateTime parses the contents octets of a DATE-TIME value:
// YYYYMMDDhhmmss.
func parseDateTime(s string) (time.Time, bool) {
	// The value has no fraction.
	if len(s) != 14 || strings.ContainsAny(s, ".,") {
		return time.Time{}, false
	}
	date, ok := parseDate(s[:8])
	if !ok {
		return time.Time{}, false
	}
	t, rest, ok := parseHMS(s[8:], "")
	if !ok || rest != "" {
		return time.Time{}, false
	}
	return makeTime(date.Year(), date.Month(), date.Day(), t, asn1.LocalTime)
}

//endregion

//region [UNIVERSAL 34] DURATION

// makeDurationCodec returns the codec for the ASN.1 DURATION type.
func makeDurationCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			d := asn1.Duration(v.Int())
			if !d.IsValid() {
				return &EncodeError{v, errors.New("negative Duration")}
			}
			// The contents octets do not contain the "P".
			str := d.String()[1:]
			b := append(p.reserveBuffer(len(str)), str...)
			p.addPrimitive(cmp.Or(tag, asn1.TagDuration), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			sr, err := NewStringReader(d)
			if err != nil {
				return err
			}
			h := sr.Header()
			if h.Constructed {
				return &SyntaxError{Tag: h.Tag, Err: errConstructed}
			}
			s, err := sr.ReadString()
			if err != nil {
				return err
			}
			val, ok := parseDuration(s)
			if !ok {
				return &SyntaxError{Tag: h.Tag, Err: errors.New("invalid DURATION")}
			}
			if options.Test(d.Options(), options.FlagBERCanonicalTimes) && !isCanonicalTime(asn1.TagDuration, s) {
				return &SyntaxError{Tag: h.Tag, Err: errors.New("DURATION is not in canonical form")}
			}
			v.SetInt(int64(val))
			return nil
		},
		match: matchTag(asn1.TagDuration),
	}
}

// parseDuration parses the contents octets of a DURATION value (the value
// notation without "P"). Only hours, minutes, and seconds are supported.
func parseDuration(s string) (time.Duration, bool) {
	s, ok := strings.CutPrefix(s, "T")
	if !ok || s == "" {
		return 0, false
	}
	var d time.Duration
	units := "HMS"
	for s != "" {
		n := 0
		for n < len(s) && isDigit(s[n]) {
			n++
		}
		// The integral part has no leading zeros.
		if n == 0 || n > 1 && s[0] == '0' {
			return 0, false
		}
		integral := s[:n]
		s = s[n:]
		var frac string
		if s != "" && (s[0] == '.' || s[0] == ',') {
			n = 1
			for n < len(s) && isDigit(s[n]) {
				n++
			}
			frac = s[1:n]
			s = s[n:]
			if frac == "" {
				return 0, false
			}
		}
		if s == "" {
			return 0, false
		}
		i := strings.IndexByte(units, s[0])
		if i < 0 {
			return 0, false
		}
		unit := [...]time.Duration{time.Hour, time.Minute, time.Second}[i+3-len(units)]
		units = units[i+1:]
		s = s[1:]
		// Only the last component can have a fraction.
		if frac != "" && s != "" {
			return 0, false
		}
		v, err := strconv.ParseInt(integral, 10, 64)
		if err != nil || v > int64(math.MaxInt64-d)/int64(unit) {
			return 0, false
		}
		d += time.Duration(v) * unit
		for _, c := range []byte(frac) {
			// Digits below one nanosecond are discarded.
			unit /= 10
			if d > math.MaxInt64-time.Duration(c-'0')*unit {
				return 0, false
			}
			d += time.Duration(c-'0') * unit
		}
	}
	return d, true
}

//endregion

//region type Flag

// makeFlagCodec returns the codec for the [Flag] type. Encoding a [Flag]
// reports an error, because a Flag cannot be encoded.
func makeFlagCodec() *codec {
	return &codec{
		marshal: func(_ *encodePlan, v reflect.Value, _ asn1.Tag) error {
			return &EncodeError{v, errors.New("type Flag cannot be encoded")}
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			if _, _, err := d.ReadHeader(); err != nil {
				return err
			}
			v.SetBool(true)
			return d.Skip()
		},
	}
}

//endregion

//region type RawValue

// makeRawValueCodec returns the codec for the [RawValue] type.
func makeRawValueCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			rv := valueOf[RawValue](v)
			var h tlv.Header
			var err error
			h.Tag, h.Constructed, h.Length, err = tlvinternal.ValidateRawValue(rv, p.opts)
			if err != nil {
				return &EncodeError{v, err}
			}
			if tag != 0 && tag != h.Tag {
				return &EncodeError{v, fmt.Errorf("tag %s differs from IMPLICIT tag %s", h.Tag, tag)}
			}
			p.values = append(p.values, planEntry{h: h, data: rv, raw: true})
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			_, r, err := d.ReadRawValue()
			if err != nil {
				return err
			}
			rv := pointerTo[RawValue](v)
			b, err := r.AppendTo((*rv)[:0])
			if err != nil {
				return err
			}
			*rv = b
			return nil
		},
	}
}

//endregion
