// Copyright 2025 Kim Wittenburg. All rights reserved.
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
	"time"
	"unicode/utf8"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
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
		if t.Elem().Kind() == reflect.Uint8 {
			return makeBytesCodec()
		}
		return makeSequenceCodec()
	case reflect.Map:
		if t.Elem() == emptyStructType {
			return makeSetCodec()
		}
	case reflect.Struct:
		return makeStructCodec(t)
	case reflect.Func:
		// func(yield func(T) bool), like iter.Seq
		if t.NumIn() == 1 && t.NumOut() == 0 && !t.IsVariadic() {
			y := t.In(0)
			if y.Kind() == reflect.Func && y.NumIn() == 1 && y.NumOut() == 1 && !y.IsVariadic() &&
				y.Out(0).Kind() == reflect.Bool {
				return makeSeqCodec()
			}
		}
	}
	return nil
}

// emptyStructType is used to identify the [asn1.Set] type.
var emptyStructType = reflect.TypeFor[struct{}]()

//region [UNIVERSAL 1] BOOLEAN

// makeBoolCodec returns the codec for the ASN.1 BOOLEAN type. The value false
// is encoded as 0x00. Any other single byte value corresponds to true.
func makeBoolCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			c := byte(0x00)
			if v.Bool() {
				c = 0xFF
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
			size := size
			read := 1
			for r.Len() > 0 && read < size {
				b, err = r.ReadByte()
				if err != nil {
					return err
				}
				read++
				val <<= 8
				val |= uint64(b)

				if read == 2 && (val&0xff80 == 0 || val&0xff80 == 0xff80) {
					return &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
				} else if read == 2 && (val&0xff80 == 0x0080) && !signed {
					// Pretend our integer is larger than it is because
					// we do not need to store the leading 0x00 byte.
					size++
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
			bs := make([]byte, r.Len())
			if _, err := io.ReadFull(r, bs); err != nil {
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
			b := append(p.reserveBuffer(1+(s.BitLength+7)/8), padding)
			if s.BitLength > 0 {
				b = append(b, s.Bytes[:(s.BitLength+7)/8]...)
				// zero out any padding bits
				b[len(b)-1] &^= 1<<padding - 1
			}
			p.addPrimitive(cmp.Or(tag, asn1.TagBitString), p.keepBuffer(b))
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
			if h.Length != tlv.LengthIndefinite {
				buf = make([]byte, 0, h.Length)
			}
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
				n := len(buf)
				buf = slices.Grow(buf, seg.Len())[:n+seg.Len()]
				if _, err = io.ReadFull(seg, buf[n:]); err != nil {
					return err
				}
			}
			bs := asn1.BitString{
				BitLength: len(buf)*8 - int(padding),
				Bytes:     buf,
			}
			if len(buf) > 0 {
				// zero out padding bits
				bs.Bytes[len(bs.Bytes)-1] &= ^byte(1<<uint(padding) - 1)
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
			p.addPrimitive(cmp.Or(tag, asn1.TagOctetString), b)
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
				p.addPrimitive(tag, v.Bytes())
				return nil
			}
			// unaddressable array
			b := p.reserveBuffer(v.Len())
			for i := range v.Len() {
				b = append(b, byte(v.Index(i).Uint()))
			}
			p.addPrimitive(tag, p.keepBuffer(b))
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
				// pre-allocated slice
				copy(v.Bytes(), bs)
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
			if len(oid) < 2 || oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) {
				return &EncodeError{v, errors.New("invalid asn1.ObjectIdentifier")}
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
			s := make(asn1.ObjectIdentifier, r.Len()+2)
			if n < 80 {
				s[0] = n / 40
				s[1] = n % 40
			} else {
				s[0] = 2
				s[1] = n - 80
			}
			var i int
			i, err = decodeRelativeOID(r, s[2:])
			*pointerTo[asn1.ObjectIdentifier](v) = s[:2+i]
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
			var b byte
			var ret float64
			if r.Len() == 0 {
				ret = 0
				goto done
			}
			if b, err = r.ReadByte(); err != nil {
				return err
			}
			if b&0xC0 == 0x40 { // b == 0b01xxxxxx, this indicates a special value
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
			} else if b&0x80 == 0x80 {
				ret, err = parseBinaryReal(tag, b, r)
				if err == nil && v.OverflowFloat(ret) {
					return &SyntaxError{Tag: tag, Err: errors.New("float32 overflow")}
				}
			} else {
				ret, err = parseDecimalReal(tag, b, r)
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
	m := (1 << 52) | (bts & ^uint64(0xFFF<<52)) // mantissa
	e := -52 + int((bts>>52)&0x7FF) - 1023      // exponent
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
// byte of the representation, r contains the remaining bytes.
func parseBinaryReal(tag asn1.Tag, b byte, r *tlv.ValueReader) (ret float64, err error) {
	s, e, err := parseRealExp(tag, b, r)
	if err != nil {
		return 0, err
	}

	var m uint64
	b, err = r.ReadByte()
	for ; err == nil; b, err = r.ReadByte() {
		if m&(0xFF<<56) != 0 {
			if m&0xFF == 0 && e < math.MaxInt64-8 {
				m >>= 8
				e += 8
			} else {
				return 0, &SyntaxError{Tag: tag, Err: errors.New("mantissa too large")}
			}
		}
		m = m<<8 | uint64(b)
	}
	if err != io.EOF {
		return 0, err
	}
	if m == 0 {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("zero mantissa")}
	}
	zeros := bits.LeadingZeros64(m)
	if zeros >= 11 {
		m <<= zeros - 11
	} else if bits.TrailingZeros64(m) >= 11-zeros {
		// can shift without loss in precision
		m >>= 11 - zeros
	} else {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("not enough precision")}
	}
	e += int64(11 - zeros)
	// At this point m is normalized to 52 bits plus a leading 1 in the 53rd least significant bit.
	// e contains the value that m * 2**e still calculates the value of the float.
	// We will now transform this into the IEEE754 bit pattern.

	e += 52
	if e < -1022 || e > 1023 {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("not enough precision")}
	}
	e += 1023
	return math.Float64frombits((uint64(s) << 63) | uint64(e)<<52 | m&^(1<<52)), nil
}

// parseRealExp parses the sign and exponent of an ASN.1 REAL value. The raw
// exponent is adjusted to the base (B) and correction factor (F) in the
// encoding.
//
// See Section 8.5 of Rec. ITU-T X.690, in particular Section 8.5.7.
func parseRealExp(tag asn1.Tag, b byte, r *tlv.ValueReader) (s byte, e int64, err error) {
	s = (b & 0x40) >> 6     // bit 7 of b
	base := (b & 0x30) >> 4 // bit 6 and 5 of b
	// we keep the binary code of the base for simpler computations later on
	if base > 2 {
		return s, e, &SyntaxError{Tag: tag, Err: errors.New("invalid base")}
	}
	f := (b & 0x0C) >> 2 // bit 4 and 3 of b
	es := 1 + (b & 0x03) // bit 2 and 1 of b
	if es >= 4 {
		if b, err = r.ReadByte(); err != nil {
			return s, e, err
		}
		if b == 0 {
			return s, e, &SyntaxError{Tag: tag, Err: errors.New("invalid exponent size")}
		}
		es = b
	}
	for i := byte(0); i < es; i++ {
		if i == 8 {
			return s, e, &SyntaxError{Tag: tag, Err: errors.New("exponent too large")}
		}
		if b, err = r.ReadByte(); err != nil {
			return s, e, err
		}
		e = e<<8 | int64(b)
		if i == 1 && (e&0xFF80 == 0xFF80 || e&0xFF80 == 0x0000) {
			return s, e, &SyntaxError{Tag: tag, Err: errors.New("non-minimal exponent")}
		}
	}
	// Shift up and down in order to sign extend the exponent.
	e <<= 64 - es*8
	e >>= 64 - es*8

	// float64 uses base 2.
	// Scale the exponent for other bases and apply the correction factor.
	e = e<<base + e*int64(base&0b01)
	e += int64(f)
	return s, e, err
}

// parseDecimalReal parses a float64 value from the decimal representation of a
// REAL value. b contains the first byte of the representation, r the remaining
// bytes.
func parseDecimalReal(tag asn1.Tag, b byte, r *tlv.ValueReader) (float64, error) {
	bs := make([]byte, r.Len())
	_, err := io.ReadFull(r, bs)
	if err != nil {
		return 0, err
	}
	nr := b & 0x3F
	if nr == 0 || nr > 3 {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid decimal number representation")}
	}
	s := unsafe.String(unsafe.SliceData(bs), len(bs))
	s = strings.TrimLeft(s, " ")
	s = strings.Replace(s, ",", ".", 1)
	// strconv.ParseFloat accepts number that we don't so we do syntax validation
	ok := validateDecimalReal(s, nr)
	if !ok {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid decimal number")}
	}

	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, &SyntaxError{Tag: tag, Err: err}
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
	check := uint(^s[0]&0x04) >> 2 // 1 if s[0] == '+' or '0', 0 if s[0] == '-'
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
	for i = 0; i < len(s); i++ {
		if s[i] < '0' || '9' < s[i] {
			return false
		}
		expCheck += uint(s[i] & 0x0F)
	}
	if i == 0 {
		return false
	}
	// zero exponent must have plus sign
	return check != 0 && expCheck != 0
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
			var ret *big.Float
			if r.Len() == 0 {
				*pointerTo[big.Float](v) = big.Float{}
				return nil
			}
			if b, err = r.ReadByte(); err != nil {
				return err
			}
			if b&0xC0 == 0x40 { // b == 0b01xxxxxx, this indicates a special value
				switch b {
				case 0b01000000:
					ret = big.NewFloat(math.Inf(1))
				case 0b01000001:
					ret = big.NewFloat(math.Inf(-1))
				case 0b01000010:
					ret = big.NewFloat(math.NaN())
				case 0b01000011:
					// negative 0
					ret = big.NewFloat(math.Copysign(0, -1))
				default:
					return &SyntaxError{Tag: tag, Err: errors.New("invalid special value")}
				}
			} else if b&0x80 == 0x80 {
				ret, err = parseBinaryBigReal(tag, b, r)
			} else {
				ret, err = parseDecimalBigReal(tag, b, r)
			}
			if err == io.EOF {
				// the data value ends within the encoding of the REAL value
				return &SyntaxError{Tag: tag, Err: errors.New("REAL value too short")}
			} else if err != nil {
				return err
			}
			*pointerTo[big.Float](v) = *ret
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
func parseBinaryBigReal(tag asn1.Tag, b byte, r *tlv.ValueReader) (*big.Float, error) {
	s, e, err := parseRealExp(tag, b, r)
	if err != nil {
		return nil, err
	}
	if int64(int(e)) != e {
		return nil, &SyntaxError{Tag: tag, Err: errors.New("exponent too large")}
	}

	mbs := make([]byte, r.Len())
	if _, err = io.ReadFull(r, mbs); err != nil {
		return nil, err
	}
	m := new(big.Int).SetBytes(mbs)
	if m.Sign() == 0 {
		return nil, &SyntaxError{Tag: tag, Err: errors.New("zero mantissa")}
	}
	ret := new(big.Float).SetMantExp(new(big.Float).SetInt(m), int(e))
	if s != 0 {
		ret.Neg(ret)
	}
	return ret, nil
}

// parseDecimalBigReal parses a REAL in decimal representation into a big.Float.
func parseDecimalBigReal(tag asn1.Tag, b byte, r *tlv.ValueReader) (*big.Float, error) {
	bs := make([]byte, r.Len())
	_, err := io.ReadFull(r, bs)
	if err != nil {
		return nil, err
	}
	nr := b & 0x3F
	if nr == 0 || nr > 3 {
		return nil, &SyntaxError{Tag: tag, Err: errors.New("invalid decimal number representation")}
	}
	s := unsafe.String(unsafe.SliceData(bs), len(bs))
	s = strings.TrimLeft(s, " ")
	s = strings.Replace(s, ",", ".", 1)
	// strconv.ParseFloat accepts number that we don't so we do syntax validation
	ok := validateDecimalReal(s, nr)
	if !ok {
		return nil, &SyntaxError{Tag: tag, Err: errors.New("invalid decimal number")}
	}

	f, _, err := new(big.Float).SetPrec(128).Parse(s, 10)
	if err != nil {
		return nil, &SyntaxError{Tag: tag, Err: err}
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
				p.addPrimitive(tag, p.keepBuffer(b))
				return nil
			case asn1.TagBMPString:
				b := p.reserveBuffer(2 * utf8.RuneCountInString(s))
				for _, r := range s {
					b = append(b, byte(r>>8), byte(r))
				}
				p.addPrimitive(tag, p.keepBuffer(b))
				return nil
			}
			p.addPrimitive(tag, unsafe.Slice(unsafe.StringData(s), len(s)))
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
			sb.WriteRune(rune(binary.BigEndian.Uint16(buf[i:])))
		}
		return sb.String(), nil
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
			oid := pointerTo[asn1.RelativeOID](v)
			s := *oid
			if s == nil || len(s) < r.Len() {
				s = make(asn1.RelativeOID, r.Len())
			}
			var i int
			i, err = decodeRelativeOID(r, s)
			*oid = s[:i]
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

// decodeRelativeOID decodes OID components from r into buf. The buf must be
// large enough to hold all OID components or this method panics. The number of
// decoded OID components and any error encountered are returned.
func decodeRelativeOID(r *tlv.ValueReader, buf []uint) (i int, err error) {
	var v uint
	for {
		v, err = decodeSubidentifier(r)
		if err != nil {
			break
		}
		buf[i] = v
		i++
	}
	if err == io.EOF {
		err = nil
	}
	return i, err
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
				s = asn1.Date(t).String()
			case asn1.TagTimeOfDay:
				if !asn1.TimeOfDay(t).IsValid() {
					err = errors.New("invalid TimeOfDay")
				}
				s = asn1.TimeOfDay(t).String()
			case asn1.TagDateTime:
				if !asn1.DateTime(t).IsValid() {
					err = errors.New("invalid DateTime")
				}
				s = asn1.DateTime(t).String()
			default:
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
			typ := tt
			if typ == 0 {
				h, err := d.PeekHeader()
				if err != nil {
					return err
				}
				typ = timeType(h.Tag)
			}
			var t time.Time
			var err error
			switch typ {
			case asn1.TagUTCTime:
				t, err = decodeUTCTime(d)
			case asn1.TagGeneralizedTime:
				t, err = decodeGeneralizedTime(d)
			case asn1.TagDate:
				t, err = decodeDate(d)
			case asn1.TagTimeOfDay:
				t, err = decodeTimeOfDay(d)
			case asn1.TagDateTime:
				t, err = decodeDateTime(d)
			default:
				t, err = decodeTime(d)
			}
			if err != nil {
				return err
			}
			*pointerTo[time.Time](v) = t
			return nil
		},
		match: matchTag(cmp.Or(tt, asn1.TagTime)),
	}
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

// decodeTime decodes the next data value of d as TIME.
func decodeTime(d *tlv.Decoder) (time.Time, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return time.Time{}, err
	}
	tag := h.Tag
	if h.Constructed {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return time.Time{}, err
	}
	var year, day int
	var month time.Month
	s := unsafe.String(unsafe.SliceData(bs), len(bs))
	datePart, timePart, hasTime := strings.Cut(s, "T")
	extended := false
	switch len(datePart) {
	case 7:
		year = atoiN[int](datePart, 4)
		day = atoiN[int](datePart[4:], 3)
	case 8:
		year = atoiN[int](datePart, 4)
		if datePart[4] == '-' {
			day = atoiN[int](datePart[5:], 3)
			extended = true
		} else {
			month = atoiN[time.Month](datePart[4:], 2)
			day = atoiN[int](datePart[6:], 2)
		}
	case 10:
		extended = true
		year = atoiN[int](datePart, 4)
		month = atoiN[time.Month](datePart[5:], 2)
		day = atoiN[int](datePart[8:], 2)
		if datePart[4] != '-' || datePart[7] != '-' {
			return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid TIME")}
		}
	default:
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid TIME")}
	}
	var dur time.Duration
	loc := time.Local
	if hasTime {
		var ext, ok bool
		dur, loc, ext, ok = parseISOTime(timePart)
		if !ok || extended != ext {
			return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid TIME")}
		}
	}
	ret := time.Date(year, month, day, 0, 0, 0, 0, loc)
	if ret.Year() != year || ret.Month() != month || ret.Day() != day {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid TIME")}
	}
	ret = ret.Add(dur)

	return ret, nil
}

func parseISOTime(s string) (time.Duration, *time.Location, bool, bool) {
	ext := len(s) > 2 && s[2] == ':'
	loc := time.Local
	var hour, minute, second, nanos time.Duration

	hour = atoiN[time.Duration](s, 2)
	s = s[2:]
	if len(s) < 2 || (ext && len(s) < 3) {
		goto tz
	}
	if ext {
		if s[0] != ':' {
			return 0, nil, false, false
		}
		s = s[1:]
	}
	minute = atoiN[time.Duration](s, 2)
	s = s[2:]
	if len(s) < 2 || (ext && len(s) < 3) {
		goto tz
	}
	if ext {
		if s[0] != ':' {
			return 0, nil, false, false
		}
		s = s[1:]
	}
	second = atoiN[time.Duration](s, 2)
	s = s[2:]

	if len(s) > 0 && (s[0] == ',' || s[0] == '.') {
		i := 1
		unit := time.Second
		for ; i < len(s); i++ {
			if s[i] < '0' || '9' < s[i] {
				break
			}
			unit /= 10
			nanos += time.Duration(s[i]-'0') * unit
		}
		if i == 1 {
			return 0, nil, false, false
		}
		s = s[i:]
	}

tz:
	if hour < 0 || minute < 0 || second < 0 {
		return 0, nil, false, false
	}
	if len(s) > 0 {
		switch s[0] {
		case 'Z':
			if len(s) != 1 {
				return 0, nil, false, false
			}
			loc = time.UTC
		case '+', '-':
			mul := 44 - int(s[0])
			if (ext && len(s) != 6) || (!ext && len(s) != 5) {
				return 0, nil, false, false
			}
			locHour := atoiN[int](s[1:], 2)
			var locMinute int
			if ext {
				if s[3] != ':' {
					return 0, nil, false, false
				}
				locMinute = atoiN[int](s[4:], 2)
			} else {
				locMinute = atoiN[int](s[3:], 2)
			}
			loc = time.FixedZone("", mul*(locHour*3600+locMinute*60))
		default:
			return 0, nil, false, false
		}
	}
	return hour*time.Hour + minute*time.Minute + second*time.Second + nanos, loc, ext, true
}

//endregion

//region [UNIVERSAL 16] SEQUENCE
// The SEQUENCE type is also implemented by Sequence.

// makeSequenceCodec returns the codec for slices and arrays as SEQUENCE OF.
func makeSequenceCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			p.beginConstructed(cmp.Or(tag, asn1.TagSequence))
			defer p.endConstructed()
			for j := range v.Len() {
				if err := p.addValue(v.Index(j), internal.FieldParameters{}); err != nil {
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
			return decodeElements(d, v, internal.FieldParameters{})
		},
		match: func(_ reflect.Value, tag asn1.Tag) bool {
			return tag == asn1.TagSequence || tag == asn1.TagSet
		},
	}
}

// makeStructCodec returns the codec for the struct type t. The fields are the
// elements of a SEQUENCE.
func makeStructCodec(t reflect.Type) *codec {
	fields := internal.StructFields(t)
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			p.beginConstructed(cmp.Or(tag, asn1.TagSequence))
			defer p.endConstructed()
			for _, f := range fields {
				if f.Type == internal.ExtensibleType {
					continue
				}
				if err := p.addValue(v.FieldByIndex(f.Index), f.Params); err != nil {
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
			extensible := false
			for _, f := range fields {
				if f.Type == internal.ExtensibleType {
					extensible = true
					continue
				}
				next, err := d.PeekHeader()
				if err != nil {
					return err
				}
				if next.Tag == tlv.TagEndOfContents {
					if !f.Params.Optional {
						return &StructuralError{Type: t, Err: errors.New("not enough values")}
					}
					continue
				}
				offset := d.InputOffset()
				err = decodeValue(d, v.FieldByIndex(f.Index), f.Params)
				if f.Params.Optional && errors.Is(err, errTagMismatch) && d.InputOffset() == offset {
					continue
				} else if err != nil {
					return err
				}
			}

			for {
				next, err := d.PeekHeader()
				if err != nil {
					return err
				}
				if next.Tag == tlv.TagEndOfContents {
					break
				}
				if !extensible {
					return &StructuralError{Type: t, Err: errors.New("too many values")}
				}
				// skip the unknown extension
				if _, _, err = d.ReadHeader(); err != nil {
					return err
				}
				if err = d.Skip(); err != nil {
					return err
				}
			}
			_, _, err = d.ReadHeader() // end-of-contents
			return err
		},
		match: matchTag(asn1.TagSequence),
	}
}

// makeSeqCodec returns the codec for iterator functions as SEQUENCE OF with
// indefinite length. A nil function is an empty SEQUENCE OF.
func makeSeqCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			h := tlv.Header{Tag: cmp.Or(tag, asn1.TagSequence), Constructed: true, Length: tlv.LengthIndefinite}
			p.values = append(p.values, planEntry{h: h, dv: seqDataValue{v}})
			return nil
		},
	}
}

// seqDataValue is the [DataValue] for an iterator function. It encodes each
// element when the function yields it.
type seqDataValue struct{ v reflect.Value }

func (sv seqDataValue) WriteBER(e *tlv.Encoder, h tlv.Header) error {
	if _, err := e.WriteHeader(h); err != nil {
		return err
	}
	if !sv.v.IsNil() {
		for x := range sv.v.Seq() {
			if err := encodeValue(e, x, internal.FieldParameters{}); err != nil {
				return err
			}
		}
	}
	_, err := e.WriteHeader(tlv.EndOfContents)
	return err
}

//endregion

//region [UNIVERSAL 17] SET

// makeSetCodec returns the codec for the ASN.1 SET type.
func makeSetCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			p.beginConstructed(cmp.Or(tag, asn1.TagSet))
			defer p.endConstructed()
			for iter := v.MapRange(); iter.Next(); {
				if err := p.addValue(iter.Key(), internal.FieldParameters{}); err != nil {
					return err
				}
			}
			return nil
		},
		// Decoding replaces the contents of the map.
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, _, err := d.ReadHeader()
			if err != nil {
				return err
			}
			if !h.Constructed {
				return &SyntaxError{Err: errPrimitive}
			}
			keyType := v.Type().Key()
			empty := reflect.ValueOf(struct{}{})
			if v.IsNil() {
				v.Set(reflect.MakeMap(v.Type()))
			} else {
				v.Clear()
			}
			for {
				next, err := d.PeekHeader()
				if err != nil {
					return err
				}
				if next.Tag == tlv.TagEndOfContents {
					break
				}
				k := reflect.New(keyType).Elem()
				if err = decodeValue(d, k, internal.FieldParameters{}); err != nil {
					return err
				}
				v.SetMapIndex(k, empty)
			}
			_, _, err = d.ReadHeader() // end-of-contents
			return err
		},
		match: matchTag(asn1.TagSet),
	}
}

//endregion

//region [UNIVERSAL 23] UTCTime

// decodeUTCTime decodes the next data value of d as UTCTime.
func decodeUTCTime(d *tlv.Decoder) (time.Time, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return time.Time{}, err
	}
	tag := sr.Header().Tag
	s, err := sr.ReadString()
	if err != nil {
		return time.Time{}, err
	}
	if len(s) < 11 || len(s) > 17 {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid UTCTime")}
	}
	year := atoiN[int](s, 2)
	month := atoiN[time.Month](s[2:], 2)
	day := atoiN[int](s[4:], 2)
	hour := atoiN[int](s[6:], 2)
	minute := atoiN[int](s[8:], 2)
	s = s[10:]
	second := atoiN[int](s, 2)
	if second >= 0 {
		s = s[2:]
	} else {
		second = 0
	}
	loc := parseLocation(s)
	if loc == nil {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid UTCTime")}
	}

	// UTCTime only encodes times prior to 2050. See https://tools.ietf.org/html/rfc5280#section-4.1.2.5.1
	if year < 0 {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid UTCTime")}
	} else if year <= 49 {
		year += 2000
	} else {
		year += 1900
	}
	ret := time.Date(year, month, day, hour, minute, second, 0, loc)
	if ret.Year() != year || ret.Month() != month || ret.Day() != day || ret.Hour() != hour || ret.Minute() != minute || ret.Second() != second {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid UTCTime")}
	}
	return ret, nil
}

func parseLocation(s string) *time.Location {
	if len(s) == 1 && s[0] == 'Z' {
		return time.UTC
	}
	if len(s) != 5 {
		return nil
	}
	if s[0] != '+' && s[0] != '-' {
		return nil
	}
	mul := 44 - int(s[0])
	locHour := atoiN[int](s[1:], 2)
	locMinute := atoiN[int](s[3:], 2)
	if locHour < 0 || locMinute < 0 {
		return nil
	}
	return time.FixedZone("", mul*locHour*3600+locMinute*60)
}

func atoiN[T ~int | ~int64](s string, n int) (i T) {
	if len(s) < n {
		return -1
	}
	for j := range n {
		if s[j] < '0' || '9' < s[j] {
			return -1
		}
		i = i*10 + T(s[j]-'0')
	}
	return i
}

//endregion

//region [UNIVERSAL 24] GeneralizedTime

// decodeGeneralizedTime decodes the next data value of d as GeneralizedTime.
// Sub-nanosecond precision is silently discarded.
func decodeGeneralizedTime(d *tlv.Decoder) (time.Time, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return time.Time{}, err
	}
	tag := sr.Header().Tag
	s, err := sr.ReadString()
	if err != nil {
		return time.Time{}, err
	}
	if len(s) < 10 {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
	}
	year := atoiN[int](s, 4)
	month := atoiN[time.Month](s[4:], 2)
	day := atoiN[int](s[6:], 2)
	hour := atoiN[time.Duration](s[8:], 2)
	if hour < 0 || 23 < hour {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
	}
	s = s[10:]
	dur := hour * time.Hour
	unit := time.Hour // unit for fractional time
	if len(s) >= 2 && '0' <= s[0] && s[0] <= '9' {
		minute := atoiN[time.Duration](s, 2)
		if 0 <= minute && minute <= 59 {
			dur += minute * time.Minute
			unit = time.Minute
			s = s[2:]
		} else {
			return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
		}
	}
	if len(s) >= 2 && '0' <= s[0] && s[0] <= '9' {
		second := atoiN[time.Duration](s, 2)
		if 0 <= second && second <= 59 {
			unit = time.Second
			dur += second * time.Second
			s = s[2:]
		} else {
			return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
		}
	}
	if len(s) > 0 && (s[0] == '.' || s[0] == ',') {
		i := 1
		for ; i < len(s); i++ {
			if s[i] < '0' || '9' < s[i] {
				break
			}
			unit /= 10
			dur += time.Duration(s[i]-'0') * unit
		}
		if i == 1 {
			return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
		}
		s = s[i:]
	}
	var loc *time.Location
	if len(s) == 0 {
		loc = time.Local
	} else {
		loc = parseLocation(s)
		if loc == nil {
			return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
		}
	}
	ret := time.Date(year, month, day, 0, 0, 0, 0, loc)
	ret = ret.Add(dur)
	if ret.Year() != year || ret.Month() != month || ret.Day() != day {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
	}
	return ret, nil
}

//endregion

//region [UNIVERSAL 31] DATE

// decodeDate decodes the next data value of d as DATE.
func decodeDate(d *tlv.Decoder) (time.Time, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return time.Time{}, err
	}
	tag := h.Tag
	if h.Constructed {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return time.Time{}, err
	}
	s := unsafe.String(unsafe.SliceData(bs), len(bs))
	var year, day int
	var month time.Month
	ok := true
	switch len(s) {
	case 8:
		year = atoiN[int](s, 4)
		month = atoiN[time.Month](s[4:], 2)
		day = atoiN[int](s[6:], 2)
	case 10:
		year = atoiN[int](s, 4)
		month = atoiN[time.Month](s[5:], 2)
		day = atoiN[int](s[8:], 2)
		ok = s[4] == '-' && s[7] == '-'
	}
	ret := time.Date(year, month, day, 0, 0, 0, 0, time.Local)
	if !ok || ret.Year() != year || ret.Month() != month || ret.Day() != day {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid DATE")}
	}
	return ret, nil
}

//endregion

//region [UNIVERSAL 32] TIME-OF-DAY

// decodeTimeOfDay decodes the next data value of d as TIME-OF-DAY.
func decodeTimeOfDay(d *tlv.Decoder) (time.Time, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return time.Time{}, err
	}
	tag := h.Tag
	if h.Constructed {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return time.Time{}, err
	}
	s := unsafe.String(unsafe.SliceData(bs), len(bs))
	var hour, minute, second int
	ok := true
	switch len(s) {
	case 6:
		hour = atoiN[int](s, 2)
		minute = atoiN[int](s[2:], 2)
		second = atoiN[int](s[4:], 2)
	case 8:
		hour = atoiN[int](s, 2)
		minute = atoiN[int](s[3:], 2)
		second = atoiN[int](s[6:], 2)
		ok = s[2] == ':' && s[5] == ':'
	default:
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid TIME-OF-DAY")}
	}
	ret := time.Date(1, 1, 1, hour, minute, second, 0, time.Local)
	if !ok || ret.Hour() != hour || ret.Minute() != minute || ret.Second() != second {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid TIME-OF-DAY")}
	}
	return ret, nil
}

//endregion

//region [UNIVERSAL 33] DATE-TIME

// decodeDateTime decodes the next data value of d as DATE-TIME.
func decodeDateTime(d *tlv.Decoder) (time.Time, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return time.Time{}, err
	}
	tag := h.Tag
	if h.Constructed {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return time.Time{}, err
	}
	s := unsafe.String(unsafe.SliceData(bs), len(bs))
	var year, day, hour, minute, second int
	var month time.Month

	var ok bool
	switch len(s) {
	case 15:
		year = atoiN[int](s, 4)
		month = atoiN[time.Month](s[4:], 2)
		day = atoiN[int](s[6:], 2)
		hour = atoiN[int](s[9:], 2)
		minute = atoiN[int](s[11:], 2)
		second = atoiN[int](s[13:], 2)
		ok = s[8] == 'T'
	case 19:
		year = atoiN[int](s, 4)
		month = atoiN[time.Month](s[5:], 2)
		day = atoiN[int](s[8:], 2)
		hour = atoiN[int](s[11:], 2)
		minute = atoiN[int](s[14:], 2)
		second = atoiN[int](s[17:], 2)
		ok = s[4] == '-' && s[7] == '-' && s[10] == 'T' && s[13] == ':' && s[16] == ':'
	default:
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid DATE-TIME")}
	}

	ret := time.Date(year, month, day, hour, minute, second, 0, time.Local)
	if !ok || ret.Year() != year || ret.Month() != month || ret.Day() != day || ret.Hour() != hour || ret.Minute() != minute || ret.Second() != second {
		return time.Time{}, &SyntaxError{Tag: tag, Err: errors.New("invalid DATE-TIME")}
	}
	return ret, nil
}

//endregion

//region [UNIVERSAL 34] DURATION

// makeDurationCodec returns the codec for the ASN.1 DURATION type.
func makeDurationCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			d := asn1.Duration(v.Int()).String()
			b := append(p.reserveBuffer(len(d)), d...)
			p.addPrimitive(cmp.Or(tag, asn1.TagDuration), p.keepBuffer(b))
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			val, err := decodeDuration(d)
			if err != nil {
				return err
			}
			v.SetInt(int64(val))
			return nil
		},
		match: matchTag(asn1.TagDuration),
	}
}

// decodeDuration decodes the next data value of d as DURATION.
func decodeDuration(d *tlv.Decoder) (time.Duration, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return 0, err
	}
	tag := h.Tag
	if h.Constructed {
		return 0, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return 0, err
	}
	s := unsafe.String(unsafe.SliceData(bs), len(bs))
	var val time.Duration
	if len(s) == 0 {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
	}
	sign := time.Duration(1)
	if s[0] == '+' || s[0] == '-' {
		sign = 44 - time.Duration(s[0])
		s = s[1:]
	}
	if !strings.HasPrefix(s, "PT") {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
	}
	s = s[2:]
	unit := 2 * time.Hour
	var frac string
	for len(s) > 0 {
		if frac != "" {
			// we have content after a fractional unit
			return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
		}
		var n time.Duration
		sign := time.Duration(1)
		if s[0] == '+' || s[0] == '-' {
			sign = 44 - time.Duration(s[0])
			s = s[1:]
		}
		var i int
		for i = 0; i < len(s); i++ {
			if s[i] < '0' || '9' < s[i] {
				break
			}
			n = 10*n + time.Duration(s[i]-'0')
		}
		if len(s) > i && (s[i] == '.' || s[i] == ',') {
			i++
			j := i
			for ; i < len(s); i++ {
				if s[i] < '0' || '9' < s[i] {
					break
				}
			}
			if j == i {
				return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
			}
			frac = s[j:i]
		}
		if i == 0 || i == len(s) {
			return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
		}
		newUnit := 10 * time.Hour
		switch s[i] {
		case 'H':
			newUnit = time.Hour
		case 'M':
			newUnit = time.Minute
		case 'S':
			newUnit = time.Second
		}
		if newUnit >= unit {
			return 0, &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
		}
		unit = newUnit
		val += sign * n * unit
		for _, d := range frac {
			unit /= 10
			val += sign * time.Duration(d-'0') * unit
		}
		s = s[i+1:]
	}
	val *= sign
	return val, nil
}

//endregion

// region type Flag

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

// endregion

// region type RawValue

// makeRawValueCodec returns the codec for the [RawValue] type.
func makeRawValueCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			rv := valueOf[RawValue](v)
			tag = cmp.Or(tag, rv.Tag)
			if tag == 0 {
				return &EncodeError{v, errors.New("missing class or tag")}
			}
			if !rv.Constructed {
				p.addPrimitive(tag, rv.Bytes)
				return nil
			}
			h := tlv.Header{Tag: tag, Constructed: true, Length: len(rv.Bytes)}
			p.values = append(p.values, planEntry{h: h, dv: rawContents(rv.Bytes)})
			return nil
		},
		unmarshal: func(d *tlv.Decoder, v reflect.Value) error {
			h, r, err := d.ReadHeader()
			if err != nil {
				return err
			}
			rv := RawValue{
				Tag:         h.Tag,
				Constructed: h.Constructed,
			}
			if !h.Constructed {
				rv.Bytes = make([]byte, r.Len())
				if _, err := io.ReadFull(r, rv.Bytes); err != nil {
					return err
				}
				*pointerTo[RawValue](v) = rv
				return nil
			}
			// The contents of a constructed data value are the encodings of its children.
			var buf bytes.Buffer
			if h.Length != tlv.LengthIndefinite {
				buf.Grow(h.Length)
			}
			for {
				next, err := d.PeekHeader()
				if err != nil {
					return err
				}
				if next.Tag == tlv.TagEndOfContents {
					break
				}
				_, raw, err := d.ReadRawValue()
				if err != nil {
					return err
				}
				if _, err = buf.ReadFrom(raw); err != nil {
					return err
				}
			}
			if _, _, err := d.ReadHeader(); err != nil { // end-of-contents
				return err
			}
			rv.Bytes = buf.Bytes()
			*pointerTo[RawValue](v) = rv
			return nil
		},
		// A RawValue with a tag only matches data values with this tag.
		match: func(v reflect.Value, tag asn1.Tag) bool {
			rv := pointerTo[RawValue](v)
			return rv.Tag == 0 || tag == rv.Tag
		},
	}
}

// rawContents is a [DataValue] for a constructed [RawValue] with these contents.
// The contents must be a valid sequence of data values.
type rawContents []byte

func (c rawContents) WriteBER(e *tlv.Encoder, h tlv.Header) error {
	if _, err := e.WriteHeader(h); err != nil {
		return err
	}
	d := tlv.NewDecoder(bytes.NewReader(c))
	for {
		h, r, err := d.ReadHeader()
		if err == io.EOF {
			break
		} else if err == io.ErrUnexpectedEOF {
			return &EncodeError{Err: errors.New("truncated contents of constructed RawValue")}
		} else if err != nil {
			return err
		}
		w, err := e.WriteHeader(h)
		if err != nil {
			return err
		}
		if r != nil {
			if _, err = io.Copy(w, r); err == io.ErrUnexpectedEOF {
				return &EncodeError{Err: errors.New("truncated contents of constructed RawValue")}
			} else if err != nil {
				return err
			}
		}
	}
	_, err := e.WriteHeader(tlv.EndOfContents)
	return err
}

// endregion
