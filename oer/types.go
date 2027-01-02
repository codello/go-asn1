package oer

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"time"
	"unicode/utf8"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/x690"
)

// encodeScalar encodes a scalar value dv under binding b into e.buf.
func (e *encodeState) encodeScalar(b binding.Binding[*oerCodec], dv reflect.Value) error {
	if b.Schema.Builtin == asn1.BuiltinOctetString && b.AppendBytes != nil {
		return e.encodeOctetStringAppender(b, dv)
	}
	val, err := b.Get(dv)
	if err != nil {
		return &EncodeError{dv, err}
	}
	if err := b.ValidateValue(val); err != nil {
		return &EncodeError{dv, err}
	}
	switch b.Schema.Builtin {
	case asn1.BuiltinBoolean:
		e.encodeBool(val.Bool())
	case asn1.BuiltinInteger:
		e.encodeInt(b, val)
	case asn1.BuiltinEnumerated:
		err = e.encodeEnumerated(val)
	case asn1.BuiltinBitString:
		e.encodeBitString(b, val)
	case asn1.BuiltinNull:
		// NULL encodes to zero octets (Rec. ITU-T X.696, section 15).
	case asn1.BuiltinOctetString:
		e.encodeOctetString(b, val)
	case asn1.BuiltinOID:
		err = e.encodeOID(val.OID())
	case asn1.BuiltinReal:
		err = e.encodeReal(b, val)
	case asn1.BuiltinRelativeOID:
		err = e.encodeRelativeOID(val.RelativeOID())
	case asn1.BuiltinUTF8String,
		asn1.BuiltinNumericString,
		asn1.BuiltinPrintableString,
		asn1.BuiltinTeletexString,
		asn1.BuiltinVideotexString,
		asn1.BuiltinIA5String,
		asn1.BuiltinGraphicString,
		asn1.BuiltinVisibleString,
		asn1.BuiltinGeneralString,
		asn1.BuiltinUniversalString,
		asn1.BuiltinBMPString:
		e.encodeCharString(b, val.Str())
	case asn1.BuiltinTime, asn1.BuiltinUTCTime, asn1.BuiltinGeneralizedTime:
		err = e.encodeTime(b.Schema.Builtin, val.Time())
	case asn1.BuiltinDate, asn1.BuiltinTimeOfDay, asn1.BuiltinDateTime:
		e.encodeDateTime(b.Schema.Builtin, val.Time())
	case asn1.BuiltinDuration:
		e.encodeDuration(val.Duration())
	default:
		return &asn1.UnsupportedTypeError{Type: b.Type}
	}
	if err != nil {
		return &EncodeError{dv, err}
	}
	return nil
}

// decodeScalar decodes a scalar OER value from d into dv under binding b.
func (d *decodeState) decodeScalar(b binding.Binding[*oerCodec], dv reflect.Value) error {
	off := d.r.Offset()
	var val binding.Value
	var wireBase int
	var err error
	switch b.Schema.Builtin {
	case asn1.BuiltinBoolean:
		val, err = d.decodeBool()
	case asn1.BuiltinInteger:
		val, err = d.decodeInt(b)
	case asn1.BuiltinEnumerated:
		val, err = d.decodeEnumerated(b)
	case asn1.BuiltinBitString:
		val, err = d.decodeBitString(b)
	case asn1.BuiltinNull:
		val = binding.NullValue()
	case asn1.BuiltinOctetString:
		val, err = d.decodeOctetString(b, dv)
	case asn1.BuiltinOID:
		val, err = d.decodeOID(b.Type)
	case asn1.BuiltinReal:
		val, wireBase, err = d.decodeReal(b)
	case asn1.BuiltinRelativeOID:
		val, err = d.decodeRelativeOID(b.Type)
	case asn1.BuiltinUTF8String,
		asn1.BuiltinNumericString,
		asn1.BuiltinPrintableString,
		asn1.BuiltinTeletexString,
		asn1.BuiltinVideotexString,
		asn1.BuiltinIA5String,
		asn1.BuiltinGraphicString,
		asn1.BuiltinVisibleString,
		asn1.BuiltinGeneralString,
		asn1.BuiltinUniversalString,
		asn1.BuiltinBMPString:
		val, err = d.decodeCharString(b)
	case asn1.BuiltinTime, asn1.BuiltinUTCTime, asn1.BuiltinGeneralizedTime:
		val, err = d.decodeTime(b)
	case asn1.BuiltinDate, asn1.BuiltinTimeOfDay, asn1.BuiltinDateTime:
		val, err = d.decodeDateTime(b)
	case asn1.BuiltinDuration:
		val, err = d.decodeDuration(b.Type)
	default:
		return &asn1.InvalidDecodeError{Value: dv}
	}
	if err != nil {
		return err
	}
	if b.Schema.Builtin == asn1.BuiltinReal {
		err = b.ValidateRealValue(val, wireBase)
	} else {
		err = b.ValidateValue(val)
	}
	if err != nil {
		return &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
	}
	if err := b.Set(dv, val); err != nil {
		return &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
	}
	return nil
}

// contentsError returns the error for contents octets that package x690 cannot
// decode into the Go type typ. off is the offset of the data value.
func contentsError(off int64, typ reflect.Type, err error) error {
	if _, ok := errors.AsType[x690.RangeError](err); ok {
		return &StructuralError{Type: typ, ByteOffset: off, Err: err}
	}
	return &SyntaxError{ByteOffset: off, Err: err}
}

//region [UNIVERSAL 1] BOOLEAN

// encodeBool encodes a BOOLEAN value into e.buf (Rec. ITU-T X.696, sections 9
// and 31.3).
func (e *encodeState) encodeBool(v bool) {
	if !v {
		e.writeByte(0x00)
		return
	}
	e.writeByte(cmp.Or(options.TrueByte(e.opts), 0xFF))
}

// decodeBool decodes a BOOLEAN value from d (Rec. ITU-T X.696, sections 9 and
// 31.3).
func (d *decodeState) decodeBool() (binding.Value, error) {
	off := d.r.Offset()
	bt, err := d.r.ReadByte()
	if err != nil {
		return binding.Value{}, err
	}
	if tb := options.TrueByte(d.opts); tb != 0 && bt != 0 && bt != tb {
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("invalid boolean")}
	}
	return binding.BoolValue(bt != 0), nil
}

//endregion

//region [UNIVERSAL 2] INTEGER

// intFormat returns the number of octets of the fixed-size encoding of b, or 0
// if b uses the variable-size encoding. signed reports whether values are
// encoded as signed numbers (Rec. ITU-T X.696, sections 10.2 to 10.4).
func intFormat(b binding.Binding[*oerCodec]) (size int, signed bool) {
	lower, upper := b.ValueBounds()
	signed = lower == nil || lower.Sign() < 0
	switch {
	case lower == nil || upper == nil:
		return 0, signed
	case signed && lower.IsInt64() && upper.IsInt64():
		// lower is negative. ^lower needs the same number of bits.
		size = bits.Len64(uint64(max(^lower.Int64(), upper.Int64())))/8 + 1
	case !signed && upper.IsUint64():
		size = max(1, (bits.Len64(upper.Uint64())+7)/8)
	default:
		return 0, signed
	}
	// Round up to 1, 2, 4, or 8 octets.
	return 1 << bits.Len(uint(size-1)), signed
}

// intLen returns the minimal number of octets of val as a variable-size signed
// or unsigned number.
func intLen(val binding.Value, signed bool) int {
	var n int
	switch val.Kind() {
	case binding.KindInt64:
		i := val.Int64()
		n = bits.Len64(uint64(i ^ i>>63))
	case binding.KindUint64:
		n = bits.Len64(val.Uint64())
	default:
		bi := val.BigInt()
		n = bi.BitLen()
		if bi.Sign() < 0 && bi.TrailingZeroBits() == uint(n-1) {
			n-- // -2^k needs one bit less than 2^k
		}
	}
	if signed {
		return n/8 + 1
	}
	return max(1, (n+7)/8)
}

// encodeInt encodes an INTEGER value into e.buf (Rec. ITU-T X.696, sections 10
// and 31.4).
func (e *encodeState) encodeInt(b binding.Binding[*oerCodec], val binding.Value) {
	if b.Constraints() == nil {
		e.writeVarInt(val, true)
		return
	}
	size, signed := intFormat(b)
	if size == 0 {
		e.writeVarInt(val, signed)
		return
	}
	e.writeInt(val, size)
}

// writeVarInt writes val as a minimal variable-size number with its length
// determinant.
func (e *encodeState) writeVarInt(val binding.Value, signed bool) {
	n := intLen(val, signed)
	e.writeLengthDeterminant(n)
	e.writeInt(val, n)
}

// writeInt writes val in n octets. Negative values use two's complement. val
// must fit in n octets.
func (e *encodeState) writeInt(val binding.Value, n int) {
	var u uint64
	switch val.Kind() {
	case binding.KindInt64:
		u = uint64(val.Int64())
	case binding.KindUint64:
		u = val.Uint64()
	default:
		start := len(e.buf)
		e.buf = append(e.buf, make([]byte, n)...)
		bs := e.buf[start:]
		bi := val.BigInt()
		bi.FillBytes(bs)
		if bi.Sign() < 0 {
			// Negate in two's complement: invert all bits and add 1.
			carry := byte(1)
			for i := n - 1; i >= 0; i-- {
				bs[i] = ^bs[i] + carry
				if bs[i] != 0 {
					carry = 0
				}
			}
		}
		return
	}
	for shift := (n - 1) * 8; shift >= 0; shift -= 8 {
		e.writeByte(byte(u >> shift))
	}
}

// decodeInt decodes an INTEGER value from d (Rec. ITU-T X.696, sections 10 and
// 31.4).
func (d *decodeState) decodeInt(b binding.Binding[*oerCodec]) (binding.Value, error) {
	if b.Constraints() == nil {
		return d.readVarInt(true, b.Kind, b.Type)
	}
	size, signed := intFormat(b)
	if size == 0 {
		return d.readVarInt(signed, b.Kind, b.Type)
	}
	var u uint64
	for range size {
		c, err := d.r.ReadByte()
		if err != nil {
			return binding.Value{}, err
		}
		u = u<<8 | uint64(c)
	}
	if signed {
		// Extend the sign bit to 64 bits.
		shift := 64 - 8*size
		return binding.Int64Value(int64(u<<shift) >> shift), nil
	}
	return binding.Uint64Value(u), nil
}

// readVarInt reads a variable-size number with its length determinant (Rec.
// ITU-T X.696, sections 10 and 31.4).
func (d *decodeState) readVarInt(signed bool, kind binding.Kind, typ reflect.Type) (binding.Value, error) {
	off := d.r.Offset()
	n, err := d.readLengthDeterminant()
	if err != nil {
		return binding.Value{}, err
	}
	return d.readInt(n, off, signed, kind, typ)
}

// readInt reads an n-octet variable-size number. off is the offset for errors.
func (d *decodeState) readInt(n int, off int64, signed bool, kind binding.Kind, typ reflect.Type) (binding.Value, error) {
	if n == 0 {
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("empty integer")}
	}
	if n == 1 {
		// single-octet fast path
		b0, err := d.r.ReadByte()
		if err != nil {
			return binding.Value{}, err
		}
		if signed {
			return binding.Int64Value(int64(int8(b0))), nil
		}
		return binding.Uint64Value(uint64(b0)), nil
	}
	bs, err := d.r.Next(n)
	if err != nil {
		return binding.Value{}, err
	}
	var pad byte
	if signed && bs[0]&0x80 != 0 {
		pad = 0xFF
	}
	for len(bs) > 1 && bs[0] == pad && (!signed || (bs[1]^pad)&0x80 == 0) {
		if options.Test(d.opts, options.FlagMinimalIntegers) {
			return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("integer is not minimally encoded")}
		}
		bs = bs[1:]
	}
	if len(bs) <= 8 || len(bs) == 9 && bs[0] == 0 {
		u := uint64(int64(int8(pad)))
		for _, c := range bs {
			u = u<<8 | uint64(c)
		}
		if signed && len(bs) <= 8 {
			return binding.Int64Value(int64(u)), nil
		}
		return binding.Uint64Value(u), nil
	}
	if kind != binding.KindBigInt {
		return binding.Value{}, &StructuralError{Type: typ, ByteOffset: off, Err: errors.New("integer too large")}
	}
	if pad == 0 {
		return binding.BigIntValue(new(big.Int).SetBytes(bs)), nil
	}
	// Two's complement: subtract 2^(8*len(bs)).
	bi := new(big.Int).SetBytes(bs)
	mod := new(big.Int).Lsh(big.NewInt(1), uint(8*len(bs)))
	return binding.BigIntValue(bi.Sub(bi, mod)), nil
}

//endregion

//region [UNIVERSAL 3] BIT STRING

// encodeBitString encodes a BIT STRING value into e.buf (Rec. ITU-T X.696,
// sections 13 and 31.6).
func (e *encodeState) encodeBitString(b binding.Binding[*oerCodec], val binding.Value) {
	var buf [8]byte
	s := val.BitStringBuf(&buf)
	bitLen := s.BitLength
	if len(b.Schema.NamedNumbers) > 0 {
		if options.Test(e.opts, options.FlagCanonicalBitStrings) {
			bitLen = s.Trim().BitLength
		}
		minSize, maxSize, _ := b.SizeBounds()
		bitLen = min(max(bitLen, minSize), maxSize)
	}
	n := (bitLen + 7) / 8
	if _, fixed := b.FixedSize(); !fixed {
		e.writeLengthDeterminant(1 + n)
		e.writeByte(byte(n*8 - bitLen))
	}
	srcBits := min(bitLen, s.BitLength)
	data := s.Bytes[:(srcBits+7)/8]
	e.writeBytes(data)
	if unused := len(data)*8 - srcBits; unused > 0 {
		e.buf[len(e.buf)-1] &^= 1<<unused - 1
	}
	e.buf = append(e.buf, make([]byte, n-len(data))...)
}

// decodeBitString decodes a BIT STRING value from d (Rec. ITU-T X.696, sections
// 13 and 31.6).
func (d *decodeState) decodeBitString(b binding.Binding[*oerCodec]) (binding.Value, error) {
	off := d.r.Offset()
	namedBits := len(b.Schema.NamedNumbers) > 0

	bitLen, fixed := b.FixedSize()
	n := (bitLen + 7) / 8
	unused := n*8 - bitLen
	if !fixed { //nolint:nestif // The checks follow the order of the fields.
		var err error
		if n, err = d.readLengthDeterminant(); err != nil {
			return binding.Value{}, err
		}
		if n == 0 {
			return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("empty BIT STRING")}
		}
		n--
		bt, err := d.r.ReadByte()
		if err != nil {
			return binding.Value{}, err
		}
		unused = int(bt)
		if unused > 7 || n == 0 && unused > 0 {
			return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("invalid unused bits in BIT STRING")}
		}
		if n > math.MaxInt/8 {
			return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("BIT STRING too large")}
		}
		bitLen = n*8 - unused
		if !namedBits {
			if err := b.ValidateSize(bitLen); err != nil {
				return binding.Value{}, &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
			}
		}
	}

	bs, err := d.r.Next(n)
	if err != nil {
		return binding.Value{}, err
	}
	var last byte
	if n > 0 {
		last = bs[n-1]
	}
	var val binding.Value
	if b.Type.Kind() != reflect.Struct && bitLen <= 64 {
		var buf [8]byte
		copy(buf[:], bs)
		val = binding.BitStringUintValue(bits.Reverse64(binary.BigEndian.Uint64(buf[:])), bitLen)
	} else {
		val = binding.BitStringValue(asn1.BitString{Bytes: append([]byte(nil), bs...), BitLength: bitLen})
	}

	if last&(1<<unused-1) != 0 {
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("non-zero unused bits in BIT STRING")}
	}
	if !fixed && namedBits && options.Test(d.opts, options.FlagCanonicalBitStrings) {
		minSize, _, _ := b.SizeBounds()
		if bitLen < minSize || bitLen > minSize && last&(1<<unused) == 0 {
			return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("BIT STRING is not in canonical form")}
		}
	}
	return val, nil
}

//endregion

//region [UNIVERSAL 4] OCTET STRING

// encodeOctetStringAppender encodes an OCTET STRING implementing
// [encoding.BinaryAppender] directly into e.buf without intermediate copies.
func (e *encodeState) encodeOctetStringAppender(b binding.Binding[*oerCodec], dv reflect.Value) error {
	appendAndValidate := func(e *encodeState) error {
		start := len(e.buf)
		bs, err := b.AppendBytes(dv, e.buf)
		if err != nil {
			return &EncodeError{dv, err}
		}
		e.buf = bs
		if err := b.ValidateSize(len(e.buf) - start); err != nil {
			return &EncodeError{dv, err}
		}
		return nil
	}
	if _, fixed := b.FixedSize(); fixed {
		return appendAndValidate(e)
	}
	return e.withLengthDeterminant(appendAndValidate)
}

// encodeOctetString encodes an OCTET STRING value into e.buf (Rec. ITU-T X.696,
// section 14).
func (e *encodeState) encodeOctetString(b binding.Binding[*oerCodec], val binding.Value) {
	_, fixed := b.FixedSize()
	if val.Kind() == binding.KindString {
		s := val.Str()
		if !fixed {
			e.writeLengthDeterminant(len(s))
		}
		e.writeString(s)
		return
	}
	bs := val.Bytes()
	if !fixed {
		e.writeLengthDeterminant(len(bs))
	}
	e.writeBytes(bs)
}

// decodeOctetString decodes an OCTET STRING value from d (Rec. ITU-T X.696,
// section 14). Returned bytes are isolated from the input buffer and pooled
// state whenever b.Set may retain them.
func (d *decodeState) decodeOctetString(b binding.Binding[*oerCodec], dv reflect.Value) (binding.Value, error) {
	off := d.r.Offset()
	n, fixed := b.FixedSize()
	if !fixed {
		var err error
		n, err = d.readLengthDeterminant()
		if err != nil {
			return binding.Value{}, err
		}
		if err := b.ValidateSize(n); err != nil {
			return binding.Value{}, &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
		}
	}

	bs, err := d.r.Next(n)
	if err != nil {
		return binding.Value{}, err
	}
	// b.Set retains the bytes if dv is a nil slice.
	if dv.Kind() == reflect.Slice && dv.IsNil() {
		bs = bytes.Clone(bs)
	}
	return binding.BytesValue(bs), nil
}

//endregion

//region [UNIVERSAL 6] OBJECT IDENTIFIER

// encodeOID encodes an OBJECT IDENTIFIER value into e.buf (Rec. ITU-T X.696,
// section 21).
func (e *encodeState) encodeOID(oid asn1.ObjectIdentifier) error {
	return e.withLengthDeterminant(func(e *encodeState) (err error) {
		e.buf, err = x690.AppendOID(e.buf, oid)
		return err
	})
}

// decodeOID decodes an OBJECT IDENTIFIER value from d (Rec. ITU-T X.696,
// section 21).
func (d *decodeState) decodeOID(typ reflect.Type) (binding.Value, error) {
	off := d.r.Offset()
	bs, err := d.readContents()
	if err != nil {
		return binding.Value{}, err
	}
	oid, err := x690.DecodeOID(bs)
	if err != nil {
		return binding.Value{}, contentsError(off, typ, err)
	}
	return binding.OIDValue(oid), nil
}

//endregion

//region [UNIVERSAL 9] REAL

// realFormat returns the number of octets of the IEEE 754 encoding of b, or 0
// if b uses the contents octets of DER (Rec. ITU-T X.696, section 12).
func realFormat(b binding.Binding[*oerCodec]) int {
	minMant, maxMant := b.MantissaBounds()
	minExp, maxExp := b.ExponentBounds()
	if b.RealBase() != 2 || minMant == nil || maxMant == nil ||
		minExp == nil || maxExp == nil || !minExp.IsInt64() || !maxExp.IsInt64() {
		return 0
	}
	mantBits := max(minMant.BitLen(), maxMant.BitLen())
	switch lower, upper := minExp.Int64(), maxExp.Int64(); {
	case mantBits <= 24 && lower >= -149 && upper <= 104:
		return 4
	case mantBits <= 53 && lower >= -1074 && upper <= 971:
		return 8
	}
	return 0
}

// encodeReal encodes a REAL value into e.buf (Rec. ITU-T X.696, section 12).
func (e *encodeState) encodeReal(b binding.Binding[*oerCodec], val binding.Value) error {
	size := 0
	if b.Constraints() != nil {
		size = realFormat(b)
	}
	if size == 0 {
		return e.withLengthDeterminant(func(e *encodeState) error {
			if val.Kind() == binding.KindBigFloat {
				e.buf = x690.AppendBigReal(e.buf, val.BigFloat(), b.RealBase())
			} else {
				e.buf = x690.AppendReal(e.buf, val.Float64(), b.RealBase(), b.Type.Bits())
			}
			return nil
		})
	}

	// The constraints make sure that the format can represent val exactly.
	var f float64
	if val.Kind() == binding.KindBigFloat {
		f, _ = val.BigFloat().Float64()
	} else {
		f = val.Float64()
	}
	if math.IsNaN(f) {
		// All NaN values are the same ASN.1 value, so they use the same encoding.
		f = math.Float64frombits(0x7FF8 << 48)
	}
	if size == 4 {
		e.buf = binary.BigEndian.AppendUint32(e.buf, math.Float32bits(float32(f)))
	} else {
		e.buf = binary.BigEndian.AppendUint64(e.buf, math.Float64bits(f))
	}
	return nil
}

// decodeReal decodes a REAL value from d (Rec. ITU-T X.696, section 12). It
// returns the decoded value and the encoded base (2, 10, or 0 for zero and
// special values).
func (d *decodeState) decodeReal(b binding.Binding[*oerCodec]) (binding.Value, int, error) {
	var size int
	if b.Constraints() != nil {
		size = realFormat(b)
	}
	if size > 0 {
		bs, err := d.r.Next(size)
		if err != nil {
			return binding.Value{}, 0, err
		}
		if size == 4 {
			return binding.Float64Value(float64(math.Float32frombits(binary.BigEndian.Uint32(bs)))), 2, nil
		}
		return binding.Float64Value(math.Float64frombits(binary.BigEndian.Uint64(bs))), 2, nil
	}

	off := d.r.Offset()
	bs, err := d.readContents()
	if err != nil {
		return binding.Value{}, 0, err
	}
	// BASIC-OER also requires the contents octets of DER.
	if b.Kind == binding.KindBigFloat {
		x, base, err := x690.DecodeBigReal(bs, true)
		if err != nil {
			return binding.Value{}, 0, contentsError(off, b.Type, err)
		}
		return binding.BigFloatValue(x), base, nil
	}
	f, base, err := x690.DecodeReal(bs, b.Type.Bits(), true)
	if err != nil {
		return binding.Value{}, 0, contentsError(off, b.Type, err)
	}
	return binding.Float64Value(f), base, nil
}

//endregion

//region [UNIVERSAL 10] ENUMERATED

// encodeEnumerated encodes an ENUMERATED value into e.buf (Rec. ITU-T X.696,
// sections 11 and 31.5).
func (e *encodeState) encodeEnumerated(val binding.Value) error {
	n := intLen(val, true)
	if n > 127 {
		return errors.New("ENUMERATED value exceeds maximum OER length")
	}
	var negative bool
	switch val.Kind() {
	case binding.KindInt64:
		negative = val.Int64() < 0
	case binding.KindBigInt:
		negative = val.BigInt().Sign() < 0
	}
	// The short form is a single octet for the values 0 to 127.
	if negative || n > 1 {
		e.writeByte(0x80 | byte(n)) // long form
	}
	e.writeInt(val, n)
	return nil
}

// decodeEnumerated decodes an ENUMERATED value from d (Rec. ITU-T X.696,
// sections 11 and 31.5).
func (d *decodeState) decodeEnumerated(b binding.Binding[*oerCodec]) (binding.Value, error) {
	off := d.r.Offset()
	b0, err := d.r.ReadByte()
	if err != nil {
		return binding.Value{}, err
	}
	if b0&0x80 == 0 {
		return binding.Int64Value(int64(b0)), nil
	}
	n := int(b0 & 0x7F)
	if n == 0 {
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("invalid enumerated length 0x80")}
	}
	val, err := d.readInt(n, off, true, b.Kind, b.Type)
	if err != nil {
		return binding.Value{}, err
	}
	if options.Test(d.opts, options.FlagMinimalIntegers) && n == 1 && val.Kind() == binding.KindInt64 && val.Int64() >= 0 {
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("enumerated value is not minimally encoded")}
	}
	return val, nil
}

//endregion

//region [UNIVERSAL 12] UTF8String, [UNIVERSAL 18] NumericString, [UNIVERSAL 19] PrintableString, [UNIVERSAL 22] IA5String, [UNIVERSAL 26] VisibleString, [UNIVERSAL 28] UniversalString, [UNIVERSAL 30] BMPString

// charSize returns the number of octets of each character of the
// known-multiplier character string type builtin, or 0 if builtin is another
// type (Rec. ITU-T X.696, section 27.1).
func charSize(builtin asn1.Builtin) int {
	switch builtin {
	case asn1.BuiltinNumericString, asn1.BuiltinPrintableString, asn1.BuiltinIA5String, asn1.BuiltinVisibleString:
		return 1
	case asn1.BuiltinBMPString:
		return 2
	case asn1.BuiltinUniversalString:
		return 4
	}
	return 0
}

// encodeCharString encodes a character string value into e.buf (Rec. ITU-T
// X.696, section 27).
func (e *encodeState) encodeCharString(b binding.Binding[*oerCodec], s string) {
	size := charSize(b.Schema.Builtin)
	if _, fixed := b.FixedSize(); !fixed || size == 0 {
		n := len(s)
		if size > 1 {
			n = size * utf8.RuneCountInString(s)
		}
		e.writeLengthDeterminant(n)
	}
	e.buf = x690.AppendString(e.buf, b.Schema.Builtin, s)
}

// decodeCharString decodes a character string value from d (Rec. ITU-T X.696,
// section 27).
func (d *decodeState) decodeCharString(b binding.Binding[*oerCodec]) (binding.Value, error) {
	off := d.r.Offset()
	var bs []byte
	var err error
	size := charSize(b.Schema.Builtin)
	if n, fixed := b.FixedSize(); fixed && size > 0 {
		if n > math.MaxInt/size {
			return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("string too large")}
		}
		bs, err = d.r.Next(n * size)
	} else {
		bs, err = d.readContents()
	}
	if err != nil {
		return binding.Value{}, err
	}
	s, err := x690.DecodeString(b.Schema.Builtin, string(bs))
	if err != nil {
		return binding.Value{}, contentsError(off, b.Type, err)
	}
	return binding.StringValue(s), nil
}

//endregion

//region [UNIVERSAL 13] RELATIVE-OID

// encodeRelativeOID encodes a RELATIVE-OID value into e.buf (Rec. ITU-T X.696,
// section 22).
func (e *encodeState) encodeRelativeOID(oid asn1.RelativeOID) error {
	return e.withLengthDeterminant(func(e *encodeState) error {
		e.buf = x690.AppendRelativeOID(e.buf, oid)
		return nil
	})
}

// decodeRelativeOID decodes a RELATIVE-OID value from d (Rec. ITU-T X.696,
// section 22).
func (d *decodeState) decodeRelativeOID(typ reflect.Type) (binding.Value, error) {
	off := d.r.Offset()
	bs, err := d.readContents()
	if err != nil {
		return binding.Value{}, err
	}
	oid, err := x690.DecodeRelativeOID(bs)
	if err != nil {
		return binding.Value{}, contentsError(off, typ, err)
	}
	return binding.RelativeOIDValue(oid), nil
}

//endregion

//region [UNIVERSAL 14] TIME, [UNIVERSAL 23] UTCTime, [UNIVERSAL 24] GeneralizedTime

// encodeTime encodes a TIME, UTCTime, or GeneralizedTime value into e.buf (Rec.
// ITU-T X.696, sections 8.4.4, 29.1.6, and 31.11).
func (e *encodeState) encodeTime(builtin asn1.Builtin, t time.Time) error {
	return e.withLengthDeterminant(func(e *encodeState) (err error) {
		e.buf, err = x690.AppendTime(e.buf, builtin, t, options.Test(e.opts, options.FlagCanonicalTimes))
		return err
	})
}

// decodeTime decodes a TIME, UTCTime, or GeneralizedTime value from d (Rec.
// ITU-T X.696, sections 8.4.4, 29.1.6, and 31.11).
func (d *decodeState) decodeTime(b binding.Binding[*oerCodec]) (binding.Value, error) {
	off := d.r.Offset()
	bs, err := d.readContents()
	if err != nil {
		return binding.Value{}, err
	}
	builtin := b.Schema.Builtin
	// BASIC-OER also requires the contents octets of DER for TIME.
	canonical := builtin == asn1.BuiltinTime || options.Test(d.opts, options.FlagCanonicalTimes)
	t, err := x690.DecodeTime(builtin, string(bs), canonical)
	if err != nil {
		return binding.Value{}, contentsError(off, b.Type, err)
	}
	return binding.TimeValue(t), nil
}

//endregion

//region [UNIVERSAL 31] DATE, [UNIVERSAL 32] TIME-OF-DAY, [UNIVERSAL 33] DATE-TIME

// encodeDateTime encodes a DATE, TIME-OF-DAY, or DATE-TIME value into e.buf
// (Rec. ITU-T X.696, sections 29.1.5, 29.2.3, and 29.3.5).
func (e *encodeState) encodeDateTime(builtin asn1.Builtin, tm time.Time) {
	if builtin != asn1.BuiltinTimeOfDay {
		year, month, day := tm.Date()
		e.writeVarInt(binding.Int64Value(int64(year)), true)
		e.buf = append(e.buf, byte(month), byte(day))
	}
	if builtin != asn1.BuiltinDate {
		hour, minute, sec := tm.Clock()
		e.buf = append(e.buf, byte(hour), byte(minute), byte(sec))
	}
}

// decodeDateTime decodes a DATE, TIME-OF-DAY, or DATE-TIME value from d (Rec.
// ITU-T X.696, sections 29.1.5, 29.2.3, and 29.3.5).
func (d *decodeState) decodeDateTime(b binding.Binding[*oerCodec]) (binding.Value, error) {
	off := d.r.Offset()
	builtin := b.Schema.Builtin
	year := int64(1)
	date := [2]byte{1, 1} // month, day
	var clock [3]byte     // hour, minute, second
	if builtin != asn1.BuiltinTimeOfDay {
		val, err := d.readVarInt(true, binding.KindInt64, b.Type)
		_, tooLarge := errors.AsType[*StructuralError](err)
		switch {
		case err != nil && !tooLarge:
			return binding.Value{}, err
		case err == nil && val.Kind() == binding.KindInt64:
			year = val.Int64()
		}
		if year < 1582 || year > 9999 {
			return binding.Value{}, &SyntaxError{ByteOffset: off, Err: fmt.Errorf("invalid %s", builtin)}
		}
		for i := range date {
			if date[i], err = d.r.ReadByte(); err != nil {
				return binding.Value{}, err
			}
		}
	}
	if builtin != asn1.BuiltinDate {
		for i := range clock {
			var err error
			if clock[i], err = d.r.ReadByte(); err != nil {
				return binding.Value{}, err
			}
		}
	}
	day := time.Date(int(year), time.Month(date[0]), int(date[1]), 0, 0, 0, 0, asn1.LocalTime)
	validDate := day.Month() == time.Month(date[0]) && day.Day() == int(date[1])
	// A DATE-TIME can use 24:00:00 for the end of the day.
	validClock := clock[0] < 24 && clock[1] < 60 && clock[2] < 60 ||
		builtin == asn1.BuiltinDateTime && clock == [3]byte{24}
	if !validDate || !validClock {
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: fmt.Errorf("invalid %s", builtin)}
	}
	sinceMidnight := time.Duration(clock[0])*time.Hour + time.Duration(clock[1])*time.Minute + time.Duration(clock[2])*time.Second
	return binding.TimeValue(day.Add(sinceMidnight)), nil
}

//endregion

//region [UNIVERSAL 34] DURATION

// durationUnits are the supported DURATION components. The component at index i
// uses bit 0x08>>i of the preamble.
var durationUnits = [...]time.Duration{time.Hour, time.Minute, time.Second}

// encodeDuration encodes a DURATION value into e.buf (Rec. ITU-T X.696, section
// 29.4).
func (e *encodeState) encodeDuration(dur time.Duration) {
	start := len(e.buf)
	e.writeByte(0)
	rem := dur
	for i, unit := range durationUnits {
		n := rem / unit
		rem %= unit
		// A fraction belongs to the seconds. The zero duration is 0 seconds.
		if n > 0 || unit == time.Second && (rem > 0 || dur == 0) {
			e.buf[start] |= 0x08 >> i
			e.writeVarInt(binding.Int64Value(int64(n)), false)
		}
	}
	if rem > 0 {
		digits := int64(9)
		for ; rem%10 == 0; rem /= 10 {
			digits--
		}
		e.buf[start] |= 0x01
		e.writeVarInt(binding.Int64Value(digits), false)
		e.writeVarInt(binding.Int64Value(int64(rem)), false)
	}
}

// decodeDuration decodes a DURATION value from d (Rec. ITU-T X.696, section
// 29.4).
func (d *decodeState) decodeDuration(typ reflect.Type) (binding.Value, error) {
	off := d.r.Offset()
	bitmap, err := d.r.ReadByte()
	if err != nil {
		return binding.Value{}, err
	}
	switch {
	case bitmap&0x20 != 0 && bitmap&0xDE != 0:
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("DURATION weeks cannot be combined with other components")}
	case bitmap&0xF0 != 0:
		return binding.Value{}, &StructuralError{Type: typ, ByteOffset: off, Err: errors.New("DURATION with years, months, weeks, or days is not supported")}
	case bitmap&0x0E == 0:
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("DURATION has no time component")}
	}

	var total, unit time.Duration
	for i, u := range durationUnits {
		if bitmap&(0x08>>i) == 0 {
			continue
		}
		unit = u
		val, err := d.readVarInt(false, binding.KindUint64, typ)
		if err != nil {
			return binding.Value{}, err
		}
		n := val.Uint64()
		if n == 0 && bitmap&0x0E&(0x07>>i) != 0 {
			return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("zero component in DURATION")}
		}
		if n > uint64((math.MaxInt64-total)/unit) {
			return binding.Value{}, &StructuralError{Type: typ, ByteOffset: off, Err: errors.New("DURATION overflows time.Duration")}
		}
		total += time.Duration(n) * unit
	}
	if bitmap&0x01 == 0 {
		return binding.DurationValue(total), nil
	}

	// The fraction belongs to the least significant component (section 29.4.6).
	digits, err := d.readVarInt(false, binding.KindUint64, typ)
	if err != nil {
		return binding.Value{}, err
	}
	frac, err := d.readVarInt(false, binding.KindUint64, typ)
	if err != nil {
		return binding.Value{}, err
	}
	// Calculate unit * frac / 10^digits, starting with the last digit. Digits
	// below one nanosecond are discarded.
	var f time.Duration
	rem := frac.Uint64()
	for n := digits.Uint64(); n > 0 && (rem > 0 || f > 0); n-- {
		f = (f + time.Duration(rem%10)*unit) / 10
		rem /= 10
	}
	if digits.Uint64() == 0 || rem > 0 {
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("invalid fraction in DURATION")}
	}
	if f > math.MaxInt64-total {
		return binding.Value{}, &StructuralError{Type: typ, ByteOffset: off, Err: errors.New("DURATION overflows time.Duration")}
	}
	return binding.DurationValue(total + f), nil
}

//endregion
