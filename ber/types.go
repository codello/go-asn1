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

// decoder is the base type for most implementations of BER decoding for
// standard ASN.1 types. It contains a settable value reference and the current
// value of type T. ref may also be a value of type interface{}.
type decoder[T any] struct {
	ref reflect.Value
	val T
}

// decoderFor returns a decoder for the value in v. If vif is provided, it is
// assumed to be the result of calling v.Interface().
//
// The decoder is selected mainly based on the type of vif. If vif is nil or an
// unknown type the decoder is selected based on the provided tag or the
// underlying type of v.
func decoderFor(v reflect.Value, vif any, tag asn1.Tag) Unmarshaler {
	switch vv := vif.(type) {
	case asn1.BitString:
		return bitStringDecoder{v, vv}
	case int, int8, int16, int32, int64:
		return intDecoder{decoder: decoder[any]{v, v.Int()}}
	case uint, uint8, uint16, uint32, uint64:
		return intDecoder{decoder: decoder[any]{v, v.Uint()}}
	case big.Int:
		return bigIntDecoder{v, vv}
	case asn1.Null:
		return nullDecoder{v, vv}
	case asn1.ObjectIdentifier:
		return oidDecoder{v, vv}
	case float32:
		return floatDecoder{v, float64(vv)}
	case float64:
		return floatDecoder{v, vv}
	case big.Float:
		return bigFloatDecoder{v, vv}
	case asn1.UTF8String:
		return stringDecoder[asn1.UTF8String]{
			tag:     asn1.TagUTF8String,
			decoder: decoder[asn1.UTF8String]{v, vv},
		}
	case asn1.RelativeOID:
		return relativeOIDDecoder{v, vv}
	case asn1.Time:
		return timeDecoder{v, vv}
	case asn1.NumericString:
		return stringDecoder[asn1.NumericString]{
			tag:     asn1.TagNumericString,
			decoder: decoder[asn1.NumericString]{v, vv},
		}
	case asn1.PrintableString:
		return stringDecoder[asn1.PrintableString]{
			tag:     asn1.TagPrintableString,
			decoder: decoder[asn1.PrintableString]{v, vv},
		}
	case asn1.IA5String:
		return stringDecoder[asn1.IA5String]{
			tag:     asn1.TagIA5String,
			decoder: decoder[asn1.IA5String]{v, vv},
		}
	case asn1.VisibleString:
		return stringDecoder[asn1.VisibleString]{
			tag:     asn1.TagVisibleString,
			decoder: decoder[asn1.VisibleString]{v, vv},
		}
	case asn1.UTCTime:
		return utcTimeDecoder{v, vv}
	case asn1.GeneralizedTime:
		return generalizedTimeDecoder{v, vv}
	case time.Time:
		switch tag {
		case asn1.TagTime:
			return timeDecoder{v, asn1.Time(vv)}
		case asn1.TagUTCTime:
			return utcTimeDecoder{v, asn1.UTCTime(vv)}
		case asn1.TagGeneralizedTime:
			return generalizedTimeDecoder{v, asn1.GeneralizedTime(vv)}
		case asn1.TagDate:
			return dateDecoder{v, asn1.Date(vv)}
		case asn1.TagTimeOfDay:
			return timeOfDayDecoder{v, asn1.TimeOfDay(vv)}
		case asn1.TagDateTime:
			return dateTimeDecoder{v, asn1.DateTime(vv)}
		}
		return timeDecoder{v, asn1.Time(vv)}
	case asn1.UniversalString:
		return universalStringDecoder{v, vv}
	case asn1.BMPString:
		return bmpStringDecoder{v, vv}
	case asn1.Date:
		return dateDecoder{v, vv}
	case asn1.TimeOfDay:
		return timeOfDayDecoder{v, vv}
	case asn1.DateTime:
		return dateTimeDecoder{v, vv}
	case asn1.Duration:
		return durationDecoder{v, vv}
	case time.Duration:
		return durationDecoder{v, asn1.Duration(vv)}
	case Flag:
		return flagDecoder{v, vv}
	case RawValue:
		return rawValueDecoder{v, vv}
	}

	// s holds v.String() if v is a string
	var s string

	switch v.Kind() {
	case reflect.Bool:
		return boolDecoder{v, v.Bool()}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return intDecoder{true, decoder[any]{v, v.Int()}}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return intDecoder{true, decoder[any]{v, v.Uint()}}
	case reflect.Float32, reflect.Float64:
		return floatDecoder{v, v.Float()}
	case reflect.String:
		switch tag {
		case asn1.TagUTF8String,
			asn1.TagNumericString,
			asn1.TagPrintableString,
			asn1.TagIA5String,
			asn1.TagVisibleString,
			asn1.TagUniversalString,
			asn1.TagBMPString:
		default:
			tag = asn1.TagUTF8String
		}
		s = v.String()
		fallthrough
	case reflect.Interface:
		// This case is only reached when decoding
		switch tag {
		case asn1.TagBoolean:
			return boolDecoder{ref: v}
		case asn1.TagInteger:
			return intDecoder{false, decoder[any]{ref: v}}
		case asn1.TagBitString:
			return bitStringDecoder{ref: v}
		case asn1.TagOctetString:
			return bytesDecoder{ref: v}
		case asn1.TagNull:
			return nullDecoder{ref: v}
		case asn1.TagOID:
			return oidDecoder{ref: v}
		case asn1.TagReal:
			return floatDecoder{ref: v}
		case asn1.TagEnumerated:
			return intDecoder{true, decoder[any]{ref: v}}
		case asn1.TagUTF8String:
			return stringDecoder[asn1.UTF8String]{
				tag:     asn1.TagUTF8String,
				decoder: decoder[asn1.UTF8String]{v, asn1.UTF8String(s)},
			}
		case asn1.TagRelativeOID:
			return relativeOIDDecoder{ref: v}
		case asn1.TagTime:
			return timeDecoder{ref: v}
		case asn1.TagNumericString:
			return stringDecoder[asn1.NumericString]{
				tag:     asn1.TagNumericString,
				decoder: decoder[asn1.NumericString]{v, asn1.NumericString(s)},
			}
		case asn1.TagPrintableString:
			return stringDecoder[asn1.PrintableString]{
				tag:     asn1.TagPrintableString,
				decoder: decoder[asn1.PrintableString]{v, asn1.PrintableString(s)},
			}
		case asn1.TagIA5String:
			return stringDecoder[asn1.IA5String]{
				tag:     asn1.TagIA5String,
				decoder: decoder[asn1.IA5String]{v, asn1.IA5String(s)},
			}
		case asn1.TagVisibleString:
			return stringDecoder[asn1.VisibleString]{
				tag:     asn1.TagVisibleString,
				decoder: decoder[asn1.VisibleString]{v, asn1.VisibleString(s)},
			}
		case asn1.TagUTCTime:
			return utcTimeDecoder{ref: v}
		case asn1.TagGeneralizedTime:
			return generalizedTimeDecoder{ref: v}
		case asn1.TagUniversalString:
			return universalStringDecoder{v, asn1.UniversalString(s)}
		case asn1.TagBMPString:
			return bmpStringDecoder{v, asn1.BMPString(s)}
		case asn1.TagDate:
			return dateDecoder{ref: v}
		case asn1.TagTimeOfDay:
			return timeOfDayDecoder{ref: v}
		case asn1.TagDateTime:
			return dateTimeDecoder{ref: v}
		case asn1.TagDuration:
			return durationDecoder{ref: v}
		default:
			return rawValueDecoder{ref: v}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return bytesDecoder{v, vif}
		}
	case reflect.Map:
		if v.Type().Elem() == emptyStructType {
			return setDecoder{v, vif}
		}
	default:
	}
	return nil
}

// builtinCodec returns the codec for values of type t, or nil if t is not
// supported. The selection follows the same rules as decoderFor.
func builtinCodec(t reflect.Type) *codec {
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
	}
	return nil
}

// emptyStructType is used to identify the [asn1.Set] type.
var emptyStructType = reflect.TypeFor[struct{}]()

//region [UNIVERSAL 1] BOOLEAN

// boolDecoder implements decoding of the ASN.1 BOOLEAN type. The
// value false is encoded as 0x00. Any other single byte value corresponds to
// true.
type boolDecoder decoder[bool]

// makeBoolCodec returns the codec for the ASN.1 BOOLEAN type.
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
	}
}

func (c boolDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagBoolean
}

func (c boolDecoder) UnmarshalBER(d *tlv.Decoder) error {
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
	if c.ref.Kind() == reflect.Bool {
		c.ref.SetBool(bt != 0)
	} else {
		c.ref.Set(reflect.ValueOf(bt != 0))
	}
	return nil
}

//endregion

//region [UNIVERSAL 2] INTEGER and [UNIVERSAL 10] ENUMERATED

// intDecoder implements decoding of the ASN.1 INTEGER and ENUMERATED
// types. All values are encoded as signed integers but encoding and decoding of
// unsigned Go integers is supported.
//
// In absence of struct tags, standard Go integer types are encoded and decoded
// as ASN.1 INTEGER and any other types with an underlying integer type is
// encoded and decoded as ENUMERATED.
//
// For large integer values see the bigIntDecoder type.
type intDecoder struct {
	enum bool
	decoder[any]
}

// makeIntCodec returns the codec for the integer type t. If enum is true, the
// values are encoded as ENUMERATED, otherwise as INTEGER.
func makeIntCodec(t reflect.Type, enum bool) *codec {
	intrinsic := asn1.TagInteger
	if enum {
		intrinsic = asn1.TagEnumerated
	}
	signed := t.Kind() >= reflect.Int && t.Kind() <= reflect.Int64
	validate := enum && t.Implements(validatorType)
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

func (c intDecoder) MatchBER(tag asn1.Tag) bool {
	if c.enum {
		return tag == asn1.TagEnumerated
	}
	return tag == asn1.TagInteger
}

func (c intDecoder) UnmarshalBER(d *tlv.Decoder) error {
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
	size := int(c.ref.Type().Size())
	var signed bool
	switch c.ref.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		signed = true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		signed = false
	case reflect.Interface:
		size = bits.UintSize
		signed = true
	default:
		panic("unreachable")
	}

	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	neg := b&0x80 != 0
	val := uint64(b)
	if neg && !signed {
		return &StructuralError{Tag: tag, Type: c.ref.Type(), Err: errors.New("integer is signed")}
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

		if read == 2 && (val&0xff80 == 0 || val&0xff80 == 0xff80) {
			return &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
		} else if read == 2 && (val&0xff80 == 0x0080) && !signed {
			// Pretend our integer is larger than it is because
			// we do not need to store the leading 0x00 byte.
			size++
		}
	}
	if r.Len() > 0 {
		return &StructuralError{Tag: tag, Type: c.ref.Type(), Err: errors.New("integer too large")}
	}

	if signed {
		i := int64(val)
		// Shift up and down in order to sign extend the result.
		i <<= 64 - read*8
		i >>= 64 - read*8
		if c.ref.Kind() == reflect.Interface && c.enum {
			c.ref.Set(reflect.ValueOf(asn1.Enumerated(i)))
		} else if c.ref.Kind() == reflect.Interface {
			c.ref.Set(reflect.ValueOf(int(i)))
		} else {
			c.ref.SetInt(i)
		}
	} else {
		c.ref.SetUint(val)
	}
	if vv, ok := c.ref.Interface().(interface{ IsValid() bool }); ok && !vv.IsValid() {
		return &StructuralError{Tag: tag, Type: c.ref.Type(), Err: errors.New("invalid value")}
	}
	return nil
}

var bigOne = big.NewInt(1)

// bigIntDecoder implements decoding the ASN.1 INTEGER type into the
// [*math/big.Int] type. The size of the INTEGER type is not limited.
type bigIntDecoder decoder[big.Int]

// makeBigIntCodec returns the codec for [math/big.Int] values as INTEGER.
func makeBigIntCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			n := pointerTo[big.Int](v)
			b := appendBigInt(p.reserveBuffer(n.BitLen()/8+1), n)
			p.addPrimitive(cmp.Or(tag, asn1.TagInteger), p.keepBuffer(b))
			return nil
		},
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

func (c bigIntDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagInteger
}

func (c bigIntDecoder) UnmarshalBER(d *tlv.Decoder) error {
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
	// set to zero
	if len(bs) > 1 && ((bs[0] == 0x00 && bs[1]&0x80 == 0x00) || (bs[0] == 0xFF && bs[1]&0x80 == 0x80)) {
		return &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
	}
	i := new(big.Int)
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
	c.ref.Set(reflect.ValueOf(*i))
	return nil
}

//endregion

//region [UNIVERSAL 3] BIT STRING

// bitStringCoded implements encoding and decoding of the ASN.1 BIT STRING type.
// Padding bits are encoded and decoded as zero bits. The size of the bit string
// is only limited by the size of a Go slice.
type bitStringDecoder decoder[asn1.BitString]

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
	}
}

func (bitStringDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagBitString
}

func (c bitStringDecoder) UnmarshalBER(d *tlv.Decoder) error {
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
	c.ref.Set(reflect.ValueOf(bs))
	return nil
}

//endregion

//region [UNIVERSAL 4] OCTET STRING

// makeBinaryMarshalerCodec returns the codec for values that implement
// [encoding.BinaryMarshaler] as OCTET STRING.
func makeBinaryMarshalerCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			b, err := v.Interface().(encoding.BinaryMarshaler).MarshalBinary()
			if err != nil {
				return &EncodeError{v, fmt.Errorf("marshal binary: %w", err)}
			}
			p.addPrimitive(cmp.Or(tag, asn1.TagOctetString), b)
			return nil
		},
	}
}

// binaryUnmarshalerDecoder implements decoding of an ASN.1 OCTET STRING into
// arbitrary Go values that implement [encoding.BinaryUnmarshaler]. The entire
// data value encoding is buffered into memory before the unmarshaler is invoked.
type binaryUnmarshalerDecoder decoder[encoding.BinaryUnmarshaler]

func (binaryUnmarshalerDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagOctetString
}

func (c binaryUnmarshalerDecoder) UnmarshalBER(d *tlv.Decoder) error {
	sr, err := NewStringReader(d)
	if err != nil {
		return err
	}
	buf, err := sr.AppendTo(nil)
	if err != nil {
		return err
	}
	return c.val.UnmarshalBinary(buf)
}

// bytesDecoder implements decoding of the ASN.1 OCTET STRING type.
// Decoding can be done into byte slices and byte arrays.
// Pre-allocated byte slices are resliced and then reused.
type bytesDecoder decoder[any]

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
	}
}

func (bytesDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagOctetString
}

func (c bytesDecoder) UnmarshalBER(d *tlv.Decoder) error {
	s, err := NewStringReader(d)
	if err != nil {
		return err
	}
	tag := s.Header().Tag
	bs, err := s.AppendTo(nil)
	if err != nil {
		return err
	}

	if c.ref.Kind() == reflect.Slice && c.ref.IsNil() {
		c.ref.SetBytes(bs)
	} else if c.ref.Kind() == reflect.Slice {
		// pre-allocated slice
		copy(c.ref.Interface().([]byte), bs)
	} else if c.ref.Kind() == reflect.Array {
		if len(bs) > c.ref.Len() {
			return &StructuralError{Tag: tag, Type: c.ref.Type(), Err: errors.New("too many bytes")}
		} else if len(bs) < c.ref.Len() {
			return &StructuralError{Tag: tag, Type: c.ref.Type(), Err: errors.New("not enough bytes")}
		}
		copy(c.ref.Slice(0, c.ref.Len()).Interface().([]byte), bs)
	} else {
		// interface{} type
		c.ref.Set(reflect.ValueOf(bs))
	}
	return err
}

//endregion

//region [UNIVERSAL 5] NULL

// nullDecoder implements decoding of the ASN.1 NULL type.
// During decoding the target value is set to its zero value.
type nullDecoder decoder[asn1.Null]

// makeNullCodec returns the codec for the ASN.1 NULL type.
func makeNullCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, _ reflect.Value, tag asn1.Tag) error {
			p.addPrimitive(cmp.Or(tag, asn1.TagNull), nil)
			return nil
		},
	}
}

func (c nullDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagNull
}

func (c nullDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	tag := h.Tag
	if h.Constructed || r.Len() > 0 {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid NULL value")}
	}
	c.ref.Set(reflect.Zero(c.ref.Type()))
	return nil
}

//endregion

//region [UNIVERSAL 6] OBJECT IDENTIFIER

// oidDecoder implements decoding of the ASN.1 OBJECT IDENTIFIER
// type. The first two components of the OID are encoded into a single byte.
// Subsequent components use a variable-length base128 encoding.
type oidDecoder decoder[asn1.ObjectIdentifier]

// makeOidCodec returns the codec for the ASN.1 OBJECT IDENTIFIER type.
func makeOidCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			oid := valueOf[asn1.ObjectIdentifier](v)
			if len(oid) < 2 || oid[0] > 2 || (oid[0] < 2 && oid[1] > 40) {
				return &EncodeError{v, errors.New("invalid asn1.ObjectIdentifier")}
			}
			b := vlq.Append(p.reserveBuffer(vlq.Size(oid[0]*40+oid[1])+vlqSize(oid[2:])), oid[0]*40+oid[1])
			for _, n := range oid[2:] {
				b = vlq.Append(b, n)
			}
			p.addPrimitive(cmp.Or(tag, asn1.TagOID), p.keepBuffer(b))
			return nil
		},
	}
}

func (oidDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagOID
}

func (c oidDecoder) UnmarshalBER(d *tlv.Decoder) error {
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
	v, err := decodeBase128(r)
	if err != nil {
		return err
	}

	// In the worst case, we get two values from the first byte (which is
	// encoded differently) and then every varint is a single byte long.
	s := make(asn1.ObjectIdentifier, r.Len()+2)
	if v < 80 {
		s[0] = v / 40
		s[1] = v % 40
	} else {
		s[0] = 2
		s[1] = v - 80
	}
	var i int
	i, err = decodeRelativeOID(r, s[2:])
	c.ref.Set(reflect.ValueOf(s[:2+i]))
	return err
}

//endregion

//region [UNIVERSAL 9] REAL

// floatDecoder implements decoding of the ASN.1 REAL type into float32 and
// float64.
type floatDecoder decoder[float64]

// makeFloatCodec returns the codec for float32 and float64 values as REAL.
func makeFloatCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			b := appendReal(p.reserveBuffer(10), v.Float())
			p.addPrimitive(cmp.Or(tag, asn1.TagReal), p.keepBuffer(b))
			return nil
		},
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

func (c floatDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagReal
}

func (c floatDecoder) UnmarshalBER(d *tlv.Decoder) (err error) {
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
		ret, err = c.parseBinary(tag, b, r)
	} else {
		ret, err = c.parseDecimal(tag, b, r)
	}
	if err == io.EOF {
		// the data value ends within the encoding of the REAL value
		return &SyntaxError{Tag: tag, Err: errors.New("REAL value too short")}
	} else if err != nil {
		return err
	}
done:
	if c.ref.Kind() == reflect.Interface {
		c.ref.Set(reflect.ValueOf(ret))
	} else {
		c.ref.SetFloat(ret)
	}
	return nil
}

// parseBinary parses a float from the REAL representation. b is the first byte
// of the representation, r contains the remaining bytes.
func (c floatDecoder) parseBinary(tag asn1.Tag, b byte, r *tlv.ValueReader) (ret float64, err error) {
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
	val := math.Float64frombits((uint64(s) << 63) | uint64(e)<<52 | m&^(1<<52))
	if c.ref.OverflowFloat(val) {
		return 0, &SyntaxError{Tag: tag, Err: errors.New("float32 overflow")}
	}
	return val, nil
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
		es = 3 + b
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

// parseDecimal parses a float64 value from the decimal representation of a REAL
// value. b contains the first byte of the representation, r the remaining
// bytes.
func (c floatDecoder) parseDecimal(tag asn1.Tag, b byte, r *tlv.ValueReader) (float64, error) {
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

// bigFloatDecoder implements decoding the ASN.1 REAL type into big.Float
// values.
type bigFloatDecoder decoder[big.Float]

// makeBigFloatCodec returns the codec for [math/big.Float] values as REAL.
func makeBigFloatCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			x := pointerTo[big.Float](v)
			// first octet, exponent length, up to 8 exponent octets, mantissa
			b, err := appendBigReal(p.reserveBuffer(1+1+8+int(x.MinPrec())/8+1), x)
			if err != nil {
				return &EncodeError{v, err}
			}
			p.addPrimitive(cmp.Or(tag, asn1.TagReal), p.keepBuffer(b))
			return nil
		},
	}
}

// appendBigReal appends the contents of the REAL encoding of x to dst.
func appendBigReal(dst []byte, x *big.Float) ([]byte, error) {
	switch {
	case x.Sign() == 0 && !x.Signbit():
		// positive zero, no content bytes
		return dst, nil
	case x.Sign() == 0:
		return append(dst, 0b01000011), nil // negative zero
	case x.IsInf() && !x.Signbit():
		return append(dst, 0b01000000), nil
	case x.IsInf():
		return append(dst, 0b01000001), nil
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
	if el-3 > 255 {
		// el-3 must fit into a byte
		return dst, errors.New("float too big")
	}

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
		dst = append(dst, byte(el-3))
	}
	for ; el > 0; el-- {
		dst = append(dst, byte(exp>>(8*(el-1))))
	}
	return appendBigIntBytes(dst, iMant), nil
}

func (c bigFloatDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagReal
}

func (c bigFloatDecoder) UnmarshalBER(d *tlv.Decoder) (err error) {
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
		c.ref.Set(reflect.ValueOf(big.Float{}))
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
		ret, err = c.parseBinary(tag, b, r)
	} else {
		ret, err = c.parseDecimal(tag, b, r)
	}
	if err == io.EOF {
		// the data value ends within the encoding of the REAL value
		return &SyntaxError{Tag: tag, Err: errors.New("REAL value too short")}
	} else if err != nil {
		return err
	}
	c.ref.Set(reflect.ValueOf(*ret))
	return nil
}

// parseBinary parses a REAL in binary representation into a big.Float.
func (c bigFloatDecoder) parseBinary(tag asn1.Tag, b byte, r *tlv.ValueReader) (*big.Float, error) {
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

// parseDecimal parses a REAL in decimal representation into a big.Float.
func (c bigFloatDecoder) parseDecimal(tag asn1.Tag, b byte, r *tlv.ValueReader) (*big.Float, error) {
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

//region [UNIVERSAL 12] UTF8String, [UNIVERSAL 18] NumericString, [UNIVERSAL 19] PrintableString, [UNIVERSAL 22] IA5String, [UNIVERSAL 26] VisibleString

// stringDecoder implements decoding of various ASN.1 string types.
// String types can be decoded using either the primitive or constructed
// encoding.
//
// Strings are validated during encoding and decoding. Validation is performed
// only on the entire resulting string. In particular validation is not applied
// to individual components of constructed strings.
type stringDecoder[T interface {
	~string
	IsValid() bool
}] struct {
	tag asn1.Tag
	decoder[T]
}

// makeStringCodec returns the codec for Go strings as ASN.1 character string
// types. st is the UNIVERSAL tag of the character string type. If st is zero,
// the tag of the data value selects the type. Without a tag of a character
// string type, the string is encoded as UTF8String.
func makeStringCodec(st asn1.Tag) *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			typ := st
			if typ == 0 {
				typ = asn1.TagUTF8String
				switch tag {
				case asn1.TagNumericString,
					asn1.TagPrintableString,
					asn1.TagIA5String,
					asn1.TagVisibleString,
					asn1.TagUniversalString,
					asn1.TagBMPString:
					typ = tag
				}
			}
			s := v.String()
			var valid bool
			switch typ {
			case asn1.TagNumericString:
				valid = asn1.NumericString(s).IsValid()
			case asn1.TagPrintableString:
				valid = asn1.PrintableString(s).IsValid()
			case asn1.TagIA5String:
				valid = asn1.IA5String(s).IsValid()
			case asn1.TagVisibleString:
				valid = asn1.VisibleString(s).IsValid()
			case asn1.TagUniversalString:
				valid = asn1.UniversalString(s).IsValid()
			case asn1.TagBMPString:
				valid = asn1.BMPString(s).IsValid()
			default:
				valid = asn1.UTF8String(s).IsValid()
			}
			if !valid {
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
	}
}

func (c stringDecoder[T]) MatchBER(tag asn1.Tag) bool {
	return tag == c.tag
}

func (c stringDecoder[T]) UnmarshalBER(d *tlv.Decoder) error {
	sr, err := NewStringReader(d)
	if err != nil {
		return err
	}
	h := sr.Header()
	str, err := sr.ReadString()
	if err != nil {
		return err
	}
	if !T(str).IsValid() {
		return &SyntaxError{Tag: h.Tag, Err: errors.New(c.tag.String() + " contains invalid characters")}
	}
	if c.ref.Kind() == reflect.String {
		c.ref.SetString(str)
	} else {
		c.ref.Set(reflect.ValueOf(str))
	}
	return nil
}

//endregion

//region [UNIVERSAL 13] RELATIVE-OID

// relativeOIDDecoder implements decoding of the ASN.1 RELATIVE-OID
// type. Every component is encoded as a variable-length base128 integer. See
// also the oidDecoder type.
type relativeOIDDecoder decoder[asn1.RelativeOID]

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

func (relativeOIDDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagRelativeOID
}

func (c relativeOIDDecoder) UnmarshalBER(d *tlv.Decoder) (err error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	tag := h.Tag
	if h.Constructed {
		return &SyntaxError{Tag: tag, Err: errConstructed}
	}
	var s []uint
	if c.val != nil && len(c.val) >= r.Len() {
		s = c.val
	} else {
		s = make(asn1.RelativeOID, r.Len())
	}
	var i int
	i, err = decodeRelativeOID(r, s)
	c.ref.Set(reflect.ValueOf(s[:i]))
	return err
}

// decodeRelativeOID decodes OID components from r into buf. The buf must be
// large enough to hold all OID components or this method panics. The number of
// decoded OID components and any error encountered are returned.
func decodeRelativeOID(r io.ByteReader, buf []uint) (i int, err error) {
	var v uint
	for {
		v, err = decodeBase128(r)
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

//endregion

//region [UNIVERSAL 14] TIME

// timeDecoder implements decoding of the ASN.1 TIME type. Values are
// encoded as their ASN.1 string representations. Sub-nanosecond precision is
// silently discarded.
//
// Currently only a subset of representable dates can be decoded.
type timeDecoder decoder[asn1.Time]

// makeTimeCodec returns the codec for Go types with the underlying type
// [time.Time] as ASN.1 time types. tt is the UNIVERSAL tag of the time type. If
// tt is zero, the tag of the data value selects the type. Without a tag of a
// time type, the value is encoded as TIME.
func makeTimeCodec(tt asn1.Tag) *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			typ := tt
			if typ == 0 {
				typ = asn1.TagTime
				switch tag {
				case asn1.TagUTCTime,
					asn1.TagGeneralizedTime,
					asn1.TagDate,
					asn1.TagTimeOfDay,
					asn1.TagDateTime:
					typ = tag
				}
			}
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
	}
}

func (c timeDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagTime
}

func (c timeDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	tag := h.Tag
	if h.Constructed {
		return &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return err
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
			return &SyntaxError{Tag: tag, Err: errors.New("invalid TIME")}
		}
	default:
		return &SyntaxError{Tag: tag, Err: errors.New("invalid TIME")}
	}
	var dur time.Duration
	loc := time.Local
	if hasTime {
		var ext, ok bool
		dur, loc, ext, ok = parseISOTime(timePart)
		if !ok || extended != ext {
			return &SyntaxError{Tag: tag, Err: errors.New("invalid TIME")}
		}
	}
	ret := time.Date(year, month, day, 0, 0, 0, 0, loc)
	if ret.Year() != year || ret.Month() != month || ret.Day() != day {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid TIME")}
	}
	ret = ret.Add(dur)

	c.ref.Set(reflect.ValueOf(ret).Convert(c.ref.Type()))
	return nil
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
// The SEQUENCE type is implemented by structDecoder, sliceDecoder, and Sequence.
//endregion

//region [UNIVERSAL 17] SET

// setDecoder implements decoding of the ASN.1 SET type. Sets are
// represented in Go as maps with a value type of struct{}. During decoding the
// entire map is replaced with the decoded value. Pre-allocated maps are
// cleared.
type setDecoder decoder[any]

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
	}
}

func (setDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagSet
}

func (c setDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, _, err := d.ReadHeader()
	if err != nil {
		return err
	}
	if !h.Constructed {
		return &SyntaxError{Err: errPrimitive}
	}
	keyType := c.ref.Type().Key()
	empty := reflect.ValueOf(struct{}{})
	if c.ref.IsNil() {
		c.ref.Set(reflect.MakeMap(c.ref.Type()))
	} else {
		c.ref.Clear()
	}
	for {
		next, err := d.PeekHeader()
		if err != nil {
			return err
		}
		if next.Tag == tlv.TagEndOfContents {
			break
		}
		v := reflect.New(keyType).Elem()
		if err = decodeValue(d, v, internal.FieldParameters{}); err != nil {
			return err
		}
		c.ref.SetMapIndex(v, empty)
	}
	_, _, err = d.ReadHeader() // end-of-contents
	return err
}

//endregion

//region [UNIVERSAL 23] UTCTime

// utcTimeDecoder implements decoding of the ASN.1 UTCTime type.
// Values are encoded as their ASN.1 string representation.
type utcTimeDecoder decoder[asn1.UTCTime]

func (utcTimeDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagUTCTime
}

func (c utcTimeDecoder) UnmarshalBER(d *tlv.Decoder) (err error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return err
	}
	tag := sr.Header().Tag
	s, err := sr.ReadString()
	if err != nil {
		return err
	}
	if len(s) < 11 || len(s) > 17 {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid UTCTime")}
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
		return &SyntaxError{Tag: tag, Err: errors.New("invalid UTCTime")}
	}

	// UTCTime only encodes times prior to 2050. See https://tools.ietf.org/html/rfc5280#section-4.1.2.5.1
	if year < 0 {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid UTCTime")}
	} else if year <= 49 {
		year += 2000
	} else {
		year += 1900
	}
	ret := time.Date(year, month, day, hour, minute, second, 0, loc)
	if ret.Year() != year || ret.Month() != month || ret.Day() != day || ret.Hour() != hour || ret.Minute() != minute || ret.Second() != second {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid UTCTime")}
	}
	c.ref.Set(reflect.ValueOf(ret).Convert(c.ref.Type()))
	return nil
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
	for j := 0; j < n; j++ {
		if s[j] < '0' || '9' < s[j] {
			return -1
		}
		i = i*10 + T(s[j]-'0')
	}
	return i
}

//endregion

//region [UNIVERSAL 24] GeneralizedTime

// generalizedTimeDecoder implements decoding of the ASN.1
// GeneralizedTime type. Values are encoded as their ASN.1 string
// representations. Sub-nanosecond precision is silently discarded.
type generalizedTimeDecoder decoder[asn1.GeneralizedTime]

func (c generalizedTimeDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagGeneralizedTime
}

func (c generalizedTimeDecoder) UnmarshalBER(d *tlv.Decoder) error {
	sr, err := NewStringReader(d)
	if err != nil {
		return err
	}
	tag := sr.Header().Tag
	s, err := sr.ReadString()
	if err != nil {
		return err
	}
	if len(s) < 10 {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
	}
	year := atoiN[int](s, 4)
	month := atoiN[time.Month](s[4:], 2)
	day := atoiN[int](s[6:], 2)
	hour := atoiN[time.Duration](s[8:], 2)
	if hour < 0 || 23 < hour {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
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
			return &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
		}
	}
	if len(s) >= 2 && '0' <= s[0] && s[0] <= '9' {
		second := atoiN[time.Duration](s, 2)
		if 0 <= second && second <= 59 {
			unit = time.Second
			dur += second * time.Second
			s = s[2:]
		} else {
			return &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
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
			return &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
		}
		s = s[i:]
	}
	var loc *time.Location
	if len(s) == 0 {
		loc = time.Local
	} else {
		loc = parseLocation(s)
		if loc == nil {
			return &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
		}
	}
	ret := time.Date(year, month, day, 0, 0, 0, 0, loc)
	ret = ret.Add(dur)
	if ret.Year() != year || ret.Month() != month || ret.Day() != day {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid GeneralizedTime")}
	}
	c.ref.Set(reflect.ValueOf(ret).Convert(c.ref.Type()))
	return nil
}

//endregion

//region [UNIVERSAL 28] UniversalString

// universalStringDecoder implements decoding of the ASN.1
// UniversalString type. The encoding is UTF-32.
type universalStringDecoder decoder[asn1.UniversalString]

func (universalStringDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagUniversalString
}

func (c universalStringDecoder) UnmarshalBER(d *tlv.Decoder) error {
	sr, err := NewStringReader(d)
	if err != nil {
		return err
	}
	h := sr.Header()
	buf, err := sr.AppendTo(nil)
	if err != nil {
		return err
	}
	if len(buf)%4 != 0 {
		return &SyntaxError{Tag: h.Tag, Err: errors.New("length of UniversalString is no multiple of 4")}
	}
	var sb strings.Builder
	sb.Grow(len(buf) / 4)
	for i := 0; i < len(buf); i += 4 {
		x := rune(binary.BigEndian.Uint32(buf[i:]))
		if !utf8.ValidRune(x) {
			return &SyntaxError{Tag: h.Tag, Err: errors.New("UniversalString contains invalid characters")}
		}
		sb.WriteRune(x)
	}
	if c.ref.Kind() == reflect.String {
		c.ref.SetString(sb.String())
	} else {
		c.ref.Set(reflect.ValueOf(sb.String()))
	}
	return nil
}

//endregion

//region [UNIVERSAL 30] BMPString

// bmpStringDecoder implements decoding of the ASN.1 BMPString type.
// Values are encoded as UTF-16. Valid values are only values from the Basic
// Multilingual Plane, so very character consists of exactly two bytes.
type bmpStringDecoder decoder[asn1.BMPString]

func (bmpStringDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagBMPString
}

func (c bmpStringDecoder) UnmarshalBER(d *tlv.Decoder) error {
	sr, err := NewStringReader(d)
	if err != nil {
		return err
	}
	h := sr.Header()
	buf, err := sr.AppendTo(nil)
	if err != nil {
		return err
	}
	if len(buf)%2 != 0 {
		return &SyntaxError{Tag: h.Tag, Err: errors.New("odd-length BMP string")}
	}
	var sb strings.Builder
	sb.Grow(len(buf) / 2)
	for i := 0; i < len(buf); i += 2 {
		sb.WriteRune(rune(binary.BigEndian.Uint16(buf[i:])))
	}
	if c.ref.Kind() == reflect.String {
		c.ref.SetString(sb.String())
	} else {
		c.ref.Set(reflect.ValueOf(sb.String()))
	}
	return nil
}

//endregion

//region [UNIVERSAL 31] DATE

// dateDecoder implements decoding of the ASN.1 DATE type. Values are
// encoded as their string representations.
type dateDecoder decoder[asn1.Date]

func (c dateDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagDate
}

func (c dateDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	tag := h.Tag
	if h.Constructed {
		return &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return err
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
		return &SyntaxError{Tag: tag, Err: errors.New("invalid DATE")}
	}
	c.ref.Set(reflect.ValueOf(ret).Convert(c.ref.Type()))
	return nil
}

//endregion

//region [UNIVERSAL 32] TIME-OF-DAY

// timeOfDayDecoder implements decoding of the ASN.1 TIME-OF-DAY
// type. Values are encoded as their string representation.
type timeOfDayDecoder decoder[asn1.TimeOfDay]

func (c timeOfDayDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagTimeOfDay
}

func (c timeOfDayDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	tag := h.Tag
	if h.Constructed {
		return &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return err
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
		return &SyntaxError{Tag: tag, Err: errors.New("invalid TIME-OF-DAY")}
	}
	ret := time.Date(1, 1, 1, hour, minute, second, 0, time.Local)
	if !ok || ret.Hour() != hour || ret.Minute() != minute || ret.Second() != second {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid TIME-OF-DAY")}
	}
	c.ref.Set(reflect.ValueOf(ret).Convert(c.ref.Type()))
	return nil
}

//endregion

//region [UNIVERSAL 33] DATE-TIME

// dateTimeDecoder implements decoding of ASN.1 DATE-TIME values.
// Values are encoded as their string representations.
type dateTimeDecoder decoder[asn1.DateTime]

func (c dateTimeDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagDateTime
}

func (c dateTimeDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	tag := h.Tag
	if h.Constructed {
		return &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return err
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
		return &SyntaxError{Tag: tag, Err: errors.New("invalid DATE-TIME")}
	}

	ret := time.Date(year, month, day, hour, minute, second, 0, time.Local)
	if !ok || ret.Year() != year || ret.Month() != month || ret.Day() != day || ret.Hour() != hour || ret.Minute() != minute || ret.Second() != second {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid DATE-TIME")}
	}
	c.ref.Set(reflect.ValueOf(ret).Convert(c.ref.Type()))
	return nil
}

//endregion

//region [UNIVERSAL 34] DURATION

// durationDecoder implements decoding of the ASN.1 DURATION type.
// Values are encoded as their string representation.
type durationDecoder decoder[asn1.Duration]

// makeDurationCodec returns the codec for the ASN.1 DURATION type.
func makeDurationCodec() *codec {
	return &codec{
		marshal: func(p *encodePlan, v reflect.Value, tag asn1.Tag) error {
			d := asn1.Duration(v.Int()).String()
			b := append(p.reserveBuffer(len(d)), d...)
			p.addPrimitive(cmp.Or(tag, asn1.TagDuration), p.keepBuffer(b))
			return nil
		},
	}
}

func (c durationDecoder) MatchBER(tag asn1.Tag) bool {
	return tag == asn1.TagDuration
}

func (c durationDecoder) UnmarshalBER(d *tlv.Decoder) error {
	h, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	tag := h.Tag
	if h.Constructed {
		return &SyntaxError{Tag: tag, Err: errConstructed}
	}
	bs := make([]byte, r.Len())
	_, err = io.ReadFull(r, bs)
	if err != nil {
		return err
	}
	s := unsafe.String(unsafe.SliceData(bs), len(bs))
	var val time.Duration
	if len(s) == 0 {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
	}
	sign := time.Duration(1)
	if s[0] == '+' || s[0] == '-' {
		sign = 44 - time.Duration(s[0])
		s = s[1:]
	}
	if !strings.HasPrefix(s, "PT") {
		return &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
	}
	s = s[2:]
	unit := 2 * time.Hour
	var frac string
	for len(s) > 0 {
		if frac != "" {
			// we have content after a fractional unit
			return &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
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
				return &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
			}
			frac = s[j:i]
		}
		if i == 0 || i == len(s) {
			return &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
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
			return &SyntaxError{Tag: tag, Err: errors.New("invalid DURATION")}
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
	c.ref.Set(reflect.ValueOf(val).Convert(c.ref.Type()))
	return nil
}

//endregion

// region type Flag

// flagDecoder implements decoding the [Flag] type. Encoding the [Flag] type is
// not supported.
type flagDecoder decoder[Flag]

func (c flagDecoder) UnmarshalBER(d *tlv.Decoder) error {
	if _, _, err := d.ReadHeader(); err != nil {
		return err
	}
	c.ref.SetBool(true)
	return d.Skip()
}

// makeFlagCodec returns a codec that reports an error, because a [Flag]
// cannot be encoded.
func makeFlagCodec() *codec {
	return &codec{
		marshal: func(_ *encodePlan, v reflect.Value, _ asn1.Tag) error {
			return &EncodeError{v, errors.New("type Flag cannot be encoded")}
		},
	}
}

// endregion

// region type RawValue

// rawValueDecoder implements decoding of the [RawValue] type.
// Matching of [RawValue] values can be restricted by setting the value before
// decoding.
//
// During decoding the contents of constructed encodings are validated
// syntactically.
type rawValueDecoder decoder[RawValue]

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
			p.values = append(p.values, dataValue{h: h, w: rawContents(rv.Bytes)})
			return nil
		},
	}
}

// rawContents is a [Writer] for a constructed [RawValue] with these contents.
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

func (c rawValueDecoder) MatchBER(tag asn1.Tag) bool {
	return c.val.Tag == 0 || tag == c.val.Tag
}

func (c rawValueDecoder) UnmarshalBER(d *tlv.Decoder) error {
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
		c.ref.Set(reflect.ValueOf(rv))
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
	c.ref.Set(reflect.ValueOf(rv))
	return nil
}

// endregion
