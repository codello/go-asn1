package ber

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/vlq"
	"codello.dev/asn1/tlv"
)

// planScalar plans the BER encoding of a scalar value dv under binding b.
func planScalar(p *encodePlan, b binding.Binding[*berCodec], dv reflect.Value) error {
	tag := b.ValueTag
	if b.Schema.Builtin == asn1.BuiltinOctetString && b.AppendBytes != nil {
		bs, err := b.AppendBytes(dv, p.reserveBuffer(32))
		if err != nil {
			return &EncodeError{dv, err}
		}
		if err := b.ValidateSize(len(bs)); err != nil {
			return &EncodeError{dv, err}
		}
		planString(p, tag, p.keepBuffer(bs))
		return nil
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
		planBool(p, val.Bool(), tag)
	case asn1.BuiltinInteger, asn1.BuiltinEnumerated:
		planInt(p, val, tag)
	case asn1.BuiltinBitString:
		planBitString(p, b, val)
	case asn1.BuiltinOctetString:
		if val.Kind() == binding.KindString {
			s := val.Str()
			planString(p, tag, unsafe.Slice(unsafe.StringData(s), len(s))) //nolint:gosec // The encoder only reads the bytes, so they can share the memory of s.
		} else {
			planString(p, tag, val.Bytes())
		}
	case asn1.BuiltinNull:
		p.addPrimitive(tag, nil)
	case asn1.BuiltinOID:
		if err := planOID(p, dv, val.OID(), tag); err != nil {
			return err
		}
	case asn1.BuiltinReal:
		bitSize := 0
		if val.Kind() == binding.KindFloat64 {
			bitSize = b.Type.Bits()
		}
		planReal(p, val, tag, b.RealBase(), bitSize)
	case asn1.BuiltinRelativeOID:
		planRelativeOID(p, val.RelativeOID(), tag)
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
		planCharString(p, b.Schema.Builtin, val.Str(), tag)
	case asn1.BuiltinTime,
		asn1.BuiltinUTCTime,
		asn1.BuiltinGeneralizedTime,
		asn1.BuiltinDate,
		asn1.BuiltinTimeOfDay,
		asn1.BuiltinDateTime:
		if err := planTime(p, dv, b.Schema.Builtin, val.Time(), tag); err != nil {
			return err
		}
	case asn1.BuiltinDuration:
		planDuration(p, val.Duration(), tag)
	default:
		return &asn1.UnsupportedTypeError{Type: b.Type}
	}
	return nil
}

// decodeScalar decodes the next scalar BER data value from d into dv under
// binding b.
func decodeScalar(d *tlv.Decoder, b binding.Binding[*berCodec], dv reflect.Value) error {
	var val binding.Value
	var wireBase int
	var err error
	switch b.Schema.Builtin {
	case asn1.BuiltinBoolean:
		val, err = decodeBool(d)
	case asn1.BuiltinInteger, asn1.BuiltinEnumerated:
		val, err = decodeInt(d, b)
	case asn1.BuiltinBitString:
		val, err = decodeBitString(d, b)
	case asn1.BuiltinOctetString:
		val, err = decodeOctetString(d, b)
	case asn1.BuiltinNull:
		val, err = decodeNull(d)
	case asn1.BuiltinOID:
		val, err = decodeOID(d)
	case asn1.BuiltinReal:
		val, wireBase, err = decodeReal(d, b)
	case asn1.BuiltinRelativeOID:
		val, err = decodeRelativeOIDValue(d)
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
		val, err = decodeCharString(d, b.Schema.Builtin)
	case asn1.BuiltinTime,
		asn1.BuiltinUTCTime,
		asn1.BuiltinGeneralizedTime,
		asn1.BuiltinDate,
		asn1.BuiltinTimeOfDay,
		asn1.BuiltinDateTime:
		val, err = decodeTime(d, b.Schema.Builtin)
	case asn1.BuiltinDuration:
		val, err = decodeDuration(d, b.Type)
	default:
		return &asn1.InvalidDecodeError{Value: dv}
	}
	if err != nil {
		return err
	}
	if b.Schema.Builtin == asn1.BuiltinReal {
		if err = b.ValidateRealValue(val, wireBase); err != nil {
			return &StructuralError{Type: b.Type, Err: err}
		}
	} else if err = b.ValidateValue(val); err != nil {
		return &StructuralError{Type: b.Type, Err: err}
	}
	if err = b.Set(dv, val); err != nil {
		return &StructuralError{Type: b.Type, Err: err}
	}
	return nil
}

//region [UNIVERSAL 1] BOOLEAN

// planBool plans the BER encoding of a BOOLEAN value.
func planBool(p *encodePlan, v bool, tag asn1.Tag) {
	c := byte(0x00)
	if v {
		c = cmp.Or(options.TrueByte(p.opts), 0xFF)
	}
	b := append(p.reserveBuffer(1), c)
	p.addPrimitive(tag, p.keepBuffer(b))
}

// decodeBool decodes an ASN.1 BOOLEAN data value from d.
func decodeBool(d *tlv.Decoder) (binding.Value, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return binding.Value{}, err
	}
	tag := h.Tag
	if h.Constructed {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	if r.Len() != 1 {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("invalid boolean")}
	}
	bt, err := r.ReadByte()
	if err != nil {
		return binding.Value{}, err
	}
	if tb := options.TrueByte(d.Options()); tb != 0 && bt != 0 && bt != tb {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("invalid boolean")}
	}
	return binding.BoolValue(bt != 0), nil
}

//endregion

//region [UNIVERSAL 2] INTEGER and [UNIVERSAL 10] ENUMERATED

// planInt plans the BER encoding of an INTEGER or ENUMERATED value.
func planInt(p *encodePlan, val binding.Value, tag asn1.Tag) {
	var b []byte
	switch val.Kind() {
	case binding.KindInt64:
		b = appendInt(p.reserveBuffer(9), val.Int64())
	case binding.KindUint64:
		b = appendUint(p.reserveBuffer(9), val.Uint64())
	case binding.KindBigInt:
		n := val.BigInt()
		b = appendBigInt(p.reserveBuffer(n.BitLen()/8+1), n)
	}
	p.addPrimitive(tag, p.keepBuffer(b))
}

// decodeInt decodes an ASN.1 INTEGER or ENUMERATED data value from d according
// to b.Kind.
func decodeInt(d *tlv.Decoder, b binding.Binding[*berCodec]) (binding.Value, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return binding.Value{}, err
	}
	tag := h.Tag
	if h.Constructed {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	if r.Len() == 0 {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("empty integer")}
	}
	if b.Kind == binding.KindBigInt && r.Len() > 8 {
		bs, err := r.AppendTo(nil)
		if err != nil {
			return binding.Value{}, err
		}
		if len(bs) > 1 && ((bs[0] == 0x00 && bs[1]&0x80 == 0x00) || (bs[0] == 0xFF && bs[1]&0x80 == 0x80)) {
			return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
		}
		i := new(big.Int)
		if bs[0]&0x80 == 0x80 {
			for j := range bs {
				bs[j] = ^bs[j]
			}
			i.SetBytes(bs)
			i.Add(i, bigOne)
			i.Neg(i)
		} else {
			i.SetBytes(bs)
		}
		return binding.BigIntValue(i), nil
	}

	signed := b.Kind != binding.KindUint64
	bt, err := r.ReadByte()
	if err != nil {
		return binding.Value{}, err
	}
	neg := bt&0x80 != 0
	val := uint64(bt)
	if neg && !signed {
		return binding.Value{}, &StructuralError{Tag: tag, Type: b.Type, Err: errors.New("integer is signed")}
	}
	if bt == 0 && !signed && r.Len() > 0 {
		// In two's complement, a leading 0x00 byte makes the value positive.
		// It does not count toward the 8-byte size of uint64.
		if bt, err = r.ReadByte(); err != nil {
			return binding.Value{}, err
		}
		if bt&0x80 == 0 {
			return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
		}
		val = uint64(bt)
	}
	read := 1
	for r.Len() > 0 && read < 8 {
		bt, err = r.ReadByte()
		if err != nil {
			return binding.Value{}, err
		}
		read++
		val <<= 8
		val |= uint64(bt)
		if read == 2 && signed && (val&0xff80 == 0 || val&0xff80 == 0xff80) {
			return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("integer not minimally-encoded")}
		}
	}
	if r.Len() > 0 {
		return binding.Value{}, &StructuralError{Tag: tag, Type: b.Type, Err: errors.New("integer too large")}
	}
	if signed {
		i := int64(val)
		i <<= 64 - read*8
		i >>= 64 - read*8
		return binding.Int64Value(i), nil
	}
	return binding.Uint64Value(val), nil
}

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

// planBitString plans the BER encoding of a BIT STRING value.
func planBitString(p *encodePlan, b binding.Binding[*berCodec], val binding.Value) {
	tag := b.ValueTag
	var buf [8]byte
	s := val.BitStringBuf(&buf)
	if len(b.Schema.NamedNumbers) > 0 && options.Test(p.opts, options.FlagCanonicalBitStrings) {
		s = s.Trim()
	}
	bitLen := s.BitLength
	data := s.Bytes[:(s.BitLength+7)/8]
	padding := byte((8 - bitLen%8) % 8)
	segmentSize := options.SegmentSize(p.opts)
	segmented := segmentSize > 0 && 1+len(data) > segmentSize
	if segmented {
		p.beginConstructed(tag)
		tag = asn1.TagBitString // segments are always BIT STRING, even for IMPLICIT
	} else {
		// The primitive form is a single segment.
		segmentSize = 1 + len(data)
	}
	// Run the loop at least once to also write an empty BIT STRING.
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
}

// decodeBitString decodes an ASN.1 BIT STRING data value from d.
func decodeBitString(d *tlv.Decoder, b binding.Binding[*berCodec]) (binding.Value, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return binding.Value{}, err
	}
	sr.Tag = asn1.TagBitString
	tag := sr.Header().Tag
	canonical := options.Test(d.Options(), options.FlagCanonicalBitStrings)
	namedBits := len(b.Schema.NamedNumbers) > 0
	isUint := b.Type.Kind() >= reflect.Uint && b.Type.Kind() <= reflect.Uint64

	var buf []byte
	var uintBuf [8]byte // allocation-free fast path for isUint
	var nBytes int
	var lastByte byte
	var overflow bool
	padding := byte(0)
	for seg, err := range sr.Segments() {
		if err != nil {
			return binding.Value{}, err
		}
		if padding != 0 {
			return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("non-zero padding in constructed BIT STRING")}
		}
		if seg.Len() == 0 {
			return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("zero length BIT STRING")}
		}
		if padding, err = seg.ReadByte(); err != nil {
			return binding.Value{}, err
		}
		if padding > 7 || seg.Len() == 0 && padding > 0 {
			return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("invalid padding bits in BIT STRING")}
		}
		if !isUint {
			if buf, err = seg.AppendTo(buf); err != nil {
				return binding.Value{}, err
			}
			nBytes = len(buf)
			if nBytes > 0 {
				lastByte = buf[nBytes-1]
				buf[nBytes-1] &^= byte(1<<padding - 1)
			}
			continue
		}
		for seg.Len() > 0 {
			bt, err := seg.ReadByte()
			if err != nil {
				return binding.Value{}, err
			}
			lastByte = bt
			if seg.Len() == 0 {
				bt &^= byte(1<<padding - 1)
			}
			if nBytes < len(uintBuf) {
				uintBuf[nBytes] = bt
			} else if bt != 0 {
				overflow = true
			}
			nBytes++
		}
	}
	if canonical && nBytes > 0 && lastByte&byte(1<<padding-1) != 0 {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("non-zero unused bits in BIT STRING")}
	}
	if canonical && namedBits && nBytes > 0 && lastByte&(1<<padding) == 0 {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("trailing zero bits in BIT STRING")}
	}
	bitLen := nBytes*8 - int(padding)
	switch {
	case isUint && overflow:
		return binding.Value{}, &StructuralError{Tag: tag, Type: b.Type, Err: errors.New("bit string exceeds 64 bits")}
	case isUint && bitLen <= 64:
		u := bits.Reverse64(binary.BigEndian.Uint64(uintBuf[:]))
		return binding.BitStringUintValue(u, bitLen), nil
	case isUint:
		buf = make([]byte, nBytes) // all bits after uintBuf are zero
		copy(buf, uintBuf[:])
	}
	return binding.BitStringValue(asn1.BitString{BitLength: bitLen, Bytes: buf}), nil
}

//endregion

//region [UNIVERSAL 4] OCTET STRING

// decodeOctetString decodes an ASN.1 OCTET STRING data value from d.
func decodeOctetString(d *tlv.Decoder, b binding.Binding[*berCodec]) (binding.Value, error) {
	s, err := NewStringReader(d)
	if err != nil {
		return binding.Value{}, err
	}
	if b.Kind == binding.KindString {
		str, err := s.ReadString()
		if err != nil {
			return binding.Value{}, err
		}
		return binding.StringValue(str), nil
	}
	bs, err := s.AppendTo(nil)
	if err != nil {
		return binding.Value{}, err
	}
	return binding.BytesValue(bs), nil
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

// decodeNull decodes an ASN.1 NULL data value from d.
func decodeNull(d *tlv.Decoder) (binding.Value, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return binding.Value{}, err
	}
	if h.Constructed || r.Len() > 0 {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errors.New("invalid NULL value")}
	}
	return binding.NullValue(), nil
}

//endregion

//region [UNIVERSAL 6] OBJECT IDENTIFIER

// planOID plans the BER encoding of an OBJECT IDENTIFIER value.
func planOID(p *encodePlan, dv reflect.Value, oid asn1.ObjectIdentifier, tag asn1.Tag) error {
	// The first two arcs are encoded as one number (X.690, 8.19.4).
	if oid[1] > math.MaxUint-80 {
		return &EncodeError{dv, errors.New("second arc too large")}
	}
	b := vlq.Append(p.reserveBuffer(vlq.Size(oid[0]*40+oid[1])+vlqSize(oid[2:])), oid[0]*40+oid[1])
	for _, n := range oid[2:] {
		b = vlq.Append(b, n)
	}
	p.addPrimitive(tag, p.keepBuffer(b))
	return nil
}

// decodeOID decodes an ASN.1 OBJECT IDENTIFIER data value from d.
func decodeOID(d *tlv.Decoder) (binding.Value, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return binding.Value{}, err
	}
	tag := h.Tag
	if h.Constructed {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	if r.Len() == 0 {
		return binding.Value{}, &SyntaxError{Tag: tag, Err: errors.New("zero length OBJECT IDENTIFIER")}
	}
	// The first varint is 40*value1 + value2:
	// When value1 = 0 or value1 = 1, value2 is <= 39. When value1 = 2, there
	// are no restrictions on value2.
	n, err := decodeSubidentifier(r)
	if err != nil {
		return binding.Value{}, err
	}
	s := make(asn1.ObjectIdentifier, 2, min(16, r.Len()+2))
	if n < 80 {
		s[0] = n / 40
		s[1] = n % 40
	} else {
		s[0] = 2
		s[1] = n - 80
	}
	s, err = decodeRelativeOID(r, s)
	if err != nil {
		return binding.Value{}, err
	}
	return binding.OIDValue(s), nil
}

//endregion

//region [UNIVERSAL 9] REAL

// planReal plans the BER encoding of a REAL value.
func planReal(p *encodePlan, val binding.Value, tag asn1.Tag, base, bitSize int) {
	var b []byte
	switch val.Kind() {
	case binding.KindFloat64:
		if base == 10 {
			b = appendDecimalReal(p.reserveBuffer(32), val.Float64(), bitSize)
		} else {
			b = appendReal(p.reserveBuffer(10), val.Float64())
		}
	case binding.KindBigFloat:
		x := val.BigFloat()
		if base == 10 {
			b = appendDecimalBigReal(p.reserveBuffer(32), x)
		} else {
			// first octet, exponent length, up to 8 exponent octets, mantissa
			b = appendBigReal(p.reserveBuffer(1+1+8+int(x.MinPrec())/8+1), x)
		}
	}
	p.addPrimitive(tag, p.keepBuffer(b))
}

// decodeReal decodes an ASN.1 REAL data value from d according to b.Kind.
// It returns the decoded value and the encoded base (2, 10, or 0 for zero and
// special values).
func decodeReal(d *tlv.Decoder, b binding.Binding[*berCodec]) (binding.Value, int, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return binding.Value{}, 0, err
	}
	tag := h.Tag
	if h.Constructed {
		return binding.Value{}, 0, &SyntaxError{Tag: tag, Err: errConstructed}
	}
	normalized := options.Test(d.Options(), options.FlagNormalizedReals)
	if b.Kind == binding.KindBigFloat {
		if r.Len() == 0 {
			return binding.BigFloatValue(new(big.Float)), 0, nil
		}
		bt, err := r.ReadByte()
		if err != nil {
			return binding.Value{}, 0, err
		}
		var ret *big.Float
		var wireBase int
		switch {
		case bt&0xC0 == 0x40: // 0b01xxxxxx: special value
			switch bt {
			case 0b01000000:
				ret = big.NewFloat(math.Inf(1))
			case 0b01000001:
				ret = big.NewFloat(math.Inf(-1))
			case 0b01000010:
				return binding.Value{}, 0, &StructuralError{Tag: tag, Type: b.Type, Err: errors.New("big.Float cannot represent NaN")}
			case 0b01000011:
				ret = big.NewFloat(math.Copysign(0, -1))
			default:
				return binding.Value{}, 0, &SyntaxError{Tag: tag, Err: errors.New("invalid special value")}
			}
		case bt&0x80 == 0x80:
			wireBase = 2
			ret, err = parseBinaryBigReal(tag, b.Type, bt, r, normalized)
		default:
			wireBase = 10
			ret, err = parseDecimalBigReal(tag, b.Type, bt, r, normalized)
		}
		if err == io.EOF {
			return binding.Value{}, 0, &SyntaxError{Tag: tag, Err: errors.New("REAL value too short")}
		} else if err != nil {
			return binding.Value{}, 0, err
		}
		return binding.BigFloatValue(ret), wireBase, nil
	}

	if r.Len() == 0 {
		return binding.Float64Value(0), 0, nil
	}
	bt, err := r.ReadByte()
	if err != nil {
		return binding.Value{}, 0, err
	}
	var ret float64
	var wireBase int
	switch {
	case bt&0xC0 == 0x40: // 0b01xxxxxx: special value
		switch bt {
		case 0b01000000:
			ret = math.Inf(1)
		case 0b01000001:
			ret = math.Inf(-1)
		case 0b01000010:
			ret = math.NaN()
		case 0b01000011:
			ret = math.Copysign(0, -1)
		default:
			return binding.Value{}, 0, &SyntaxError{Tag: tag, Err: errors.New("invalid special value")}
		}
	case bt&0x80 == 0x80:
		wireBase = 2
		ret, err = parseBinaryReal(tag, b.Type, bt, r, normalized)
	default:
		wireBase = 10
		ret, err = parseDecimalReal(tag, b.Type, bt, r, normalized)
	}
	if err == io.EOF {
		return binding.Value{}, 0, &SyntaxError{Tag: tag, Err: errors.New("REAL value too short")}
	} else if err != nil {
		return binding.Value{}, 0, err
	}
	return binding.Float64Value(ret), wireBase, nil
}

// appendDecimalReal appends the canonical NR3 decimal REAL encoding
// (Rec. ITU-T X.690, sections 8.5.8 and 11.3.2) of f to dst.
func appendDecimalReal(dst []byte, f float64, bitSize int) []byte {
	switch {
	case f == 0 && !math.Signbit(f):
		return dst
	case f == 0:
		return append(dst, 0b01000011)
	case math.IsInf(f, 1):
		return append(dst, 0b01000000)
	case math.IsInf(f, -1):
		return append(dst, 0b01000001)
	case math.IsNaN(f):
		return append(dst, 0b01000010)
	}
	if bitSize != 32 {
		bitSize = 64
	}
	var rawBuf [32]byte
	return appendNormalizedNR3(dst, strconv.AppendFloat(rawBuf[:0], f, 'e', -1, bitSize))
}

// appendDecimalBigReal appends the canonical NR3 decimal REAL encoding
// (Rec. ITU-T X.690, sections 8.5.8 and 11.3.2) of x to dst.
func appendDecimalBigReal(dst []byte, x *big.Float) []byte {
	switch {
	case x.Sign() == 0 && !x.Signbit():
		return dst
	case x.Sign() == 0:
		return append(dst, 0b01000011)
	case x.IsInf() && !x.Signbit():
		return append(dst, 0b01000000)
	case x.IsInf():
		return append(dst, 0b01000001)
	}
	var rawBuf [64]byte
	return appendNormalizedNR3(dst, x.Append(rawBuf[:0], 'e', -1))
}

// appendNormalizedNR3 converts a finite non-zero decimal number in Go 'e'
// format to the canonical ISO 6093 NR3 encoding of X.690 section 11.3.2.
func appendNormalizedNR3(dst, raw []byte) []byte {
	neg, digits, exp := binding.ParseDecimalScientific(raw)
	dst = append(dst, 0x03)
	if neg {
		dst = append(dst, '-')
	}
	dst = append(dst, digits...)
	dst = append(dst, '.', 'E')
	if exp == 0 {
		return append(dst, '+', '0')
	}
	return strconv.AppendInt(dst, exp, 10)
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
	frac, e := math.Frexp(math.Abs(f))
	m := uint64(math.Ldexp(frac, 53))
	shift := bits.TrailingZeros64(m)
	m >>= shift
	e += shift - 53

	// An IEEE765 double has an exponent of 11 bits so this is either 1 or 2 bytes.
	// We are in case a) or b) of Rec. ITU-T X.690, section 8.5.7.4.
	// In particular, we do not need an extra byte for the number of exponent bytes.
	el := ((bits.Len(uint(max(e, -e-1))) + 1) + 8 - 1) / 8
	ml := (bits.Len64(m) + 8 - 1) / 8 // mantissa is never 0

	var s byte
	if f < 0 {
		s = 1
	}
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
// If normalized is true, the value must be normalized (see Rec. ITU-T X.690,
// section 11.3).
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
// See Rec. ITU-T X.690, section 8.5, in particular section 8.5.7.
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
			// A short form could encode the exponent. Rec. ITU-T X.690, section 11.3.1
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
		// section 8.5.7.4 d), DER and CER for all forms (section 11.3.1).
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
	// Zero has its own encodings (Rec. ITU-T X.690, sections 8.5.2 and 8.5.3), so
	// the sum of the digits must not be zero.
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

// isNormalizedDecimalReal reports whether s has the form of Rec. ITU-T X.690,
// section 11.3.2: no SPACE, a MINUS SIGN only for negative values, no 0 as the
// first or the last digit of the mantissa, FULL STOP and "E" after the
// mantissa, and an exponent "+0" or without a first 0 and PLUS SIGN.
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

	var digits uint
	for i := range len(s) {
		if s[i] == 'e' || s[i] == 'E' {
			break
		}
		if s[i] >= '0' && s[i] <= '9' {
			digits++
		}
	}
	prec := max(uint(128), digits*4)
	f, _, err := new(big.Float).SetPrec(prec).Parse(s, 10)
	if err != nil {
		// s is valid, so the value is out of range.
		return nil, &StructuralError{Tag: tag, Type: t, Err: errors.New("value out of range")}
	}
	return f, nil
}

//endregion

//region [UNIVERSAL 12] UTF8String, [UNIVERSAL 18] NumericString, [UNIVERSAL 19] PrintableString, [UNIVERSAL 22] IA5String, [UNIVERSAL 26] VisibleString, [UNIVERSAL 28] UniversalString, [UNIVERSAL 30] BMPString

// planCharString plans the BER encoding of a character string value for builtin.
func planCharString(p *encodePlan, builtin asn1.Builtin, s string, tag asn1.Tag) {
	switch builtin {
	case asn1.BuiltinUniversalString:
		b := p.reserveBuffer(4 * utf8.RuneCountInString(s))
		for _, r := range s {
			b = append(b, byte(r>>24), byte(r>>16), byte(r>>8), byte(r))
		}
		planString(p, tag, p.keepBuffer(b))
		return
	case asn1.BuiltinBMPString:
		b := p.reserveBuffer(2 * utf8.RuneCountInString(s))
		for _, r := range s {
			b = append(b, byte(r>>8), byte(r))
		}
		planString(p, tag, p.keepBuffer(b))
		return
	}
	planString(p, tag, unsafe.Slice(unsafe.StringData(s), len(s))) //nolint:gosec // The encoder only reads the bytes, so they can share the memory of s.
}

// decodeCharString decodes a character string data value for builtin from d.
func decodeCharString(d *tlv.Decoder, builtin asn1.Builtin) (binding.Value, error) {
	s, err := decodeString(d, builtin.Tag())
	if err != nil {
		return binding.Value{}, err
	}
	return binding.StringValue(s), nil
}

// validString reports whether s is valid for the character string type typ.
func validString(typ asn1.Tag, s string) bool {
	switch typ {
	case asn1.TagUTF8String:
		return asn1.UTF8String(s).IsValid()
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
	return true
}

// decodeString decodes the next data value of d as a character string of type typ.
func decodeString(d *tlv.Decoder, typ asn1.Tag) (string, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return "", err
	}
	h := sr.Header()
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

// planRelativeOID plans the BER encoding of a RELATIVE-OID value.
func planRelativeOID(p *encodePlan, oid asn1.RelativeOID, tag asn1.Tag) {
	b := p.reserveBuffer(vlqSize(oid))
	for _, n := range oid {
		b = vlq.Append(b, n)
	}
	p.addPrimitive(tag, p.keepBuffer(b))
}

// decodeRelativeOIDValue decodes an ASN.1 RELATIVE-OID data value from d.
func decodeRelativeOIDValue(d *tlv.Decoder) (binding.Value, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return binding.Value{}, err
	}
	if h.Constructed {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errConstructed}
	}
	if r.Len() == 0 {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errors.New("zero length RELATIVE-OID")}
	}
	oid, err := decodeRelativeOID[asn1.RelativeOID](r, nil)
	if err != nil {
		return binding.Value{}, err
	}
	return binding.RelativeOIDValue(oid), nil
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

// planTime plans the BER encoding of an ASN.1 time value for builtin.
func planTime(p *encodePlan, dv reflect.Value, builtin asn1.Builtin, t time.Time, tag asn1.Tag) error {
	if (builtin == asn1.BuiltinUTCTime || builtin == asn1.BuiltinGeneralizedTime) && options.Test(p.opts, options.FlagCanonicalTimes) {
		if loc := t.Location(); loc == time.Local || loc == asn1.LocalTime {
			return &EncodeError{dv, errors.New("local time without time zone")}
		}
		t = t.UTC()
		if builtin == asn1.BuiltinUTCTime && !asn1.UTCTime(t).IsValid() {
			return &EncodeError{dv, errors.New("cannot represent time as UTCTime")}
		}
		if builtin == asn1.BuiltinGeneralizedTime && !asn1.GeneralizedTime(t).IsValid() {
			return &EncodeError{dv, errors.New("cannot represent time as GeneralizedTime")}
		}
	}
	var b []byte
	switch builtin {
	case asn1.BuiltinUTCTime:
		b = t.AppendFormat(p.reserveBuffer(17), "060102150405Z0700")
	case asn1.BuiltinGeneralizedTime:
		layout := "20060102150405.999999999Z0700"
		if loc := t.Location(); loc == time.Local || loc == asn1.LocalTime {
			layout = "20060102150405.999999999"
		}
		b = t.AppendFormat(p.reserveBuffer(29), layout)
	case asn1.BuiltinDate:
		b = t.AppendFormat(p.reserveBuffer(8), "20060102")
	case asn1.BuiltinTimeOfDay:
		b = t.AppendFormat(p.reserveBuffer(6), "150405")
	case asn1.BuiltinDateTime:
		b = t.AppendFormat(p.reserveBuffer(14), "20060102150405")
	default:
		layout := time.RFC3339Nano
		if loc := t.Location(); loc == time.Local || loc == asn1.LocalTime {
			layout = "2006-01-02T15:04:05.999999999"
		}
		b = p.reserveBuffer(40)
		if t.Year() > 9999 {
			b = append(b, '+')
		}
		b = t.AppendFormat(b, layout)
		if _, offset := t.Zone(); offset%3600 == 0 && offset != 0 && layout == time.RFC3339Nano {
			b = bytes.TrimSuffix(b, []byte(":00"))
		}
	}
	p.addPrimitive(tag, p.keepBuffer(b))
	return nil
}

// decodeTime decodes an ASN.1 time data value for builtin from d.
func decodeTime(d *tlv.Decoder, builtin asn1.Builtin) (binding.Value, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return binding.Value{}, err
	}
	h := sr.Header()
	typ := builtin.Tag()
	// UTCTime and GeneralizedTime are VisibleStrings, which can be constructed.
	if h.Constructed && typ != asn1.TagUTCTime && typ != asn1.TagGeneralizedTime {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errConstructed}
	}
	s, err := sr.ReadString()
	if err != nil {
		return binding.Value{}, err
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
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errors.New("invalid " + name)}
	}
	if options.Test(d.Options(), options.FlagCanonicalTimes) && !isCanonicalTime(typ, s) {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errors.New(name + " is not in canonical form")}
	}
	return binding.TimeValue(t), nil
}

// isCanonicalTime reports whether s, a valid value of the time type typ, has
// the canonical form of Rec. ITU-T X.690, sections 11.7 to 11.9.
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
		// Rec. ITU-T X.690, section 11.9.1 d): no zero components, except the least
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

// seqDataValue is the [DataValue] for an iterator function. It encodes each
// element yielded by b.Elems(v) using b.Elem.
type seqDataValue struct {
	v reflect.Value
	b binding.Binding[*berCodec]
}

func (sv seqDataValue) WriteBER(e *tlv.Encoder, h tlv.Header) error {
	if _, err := e.WriteHeader(h); err != nil {
		return err
	}
	s := newEncodeState(e.Options())
	defer s.release()
	count := 0
	for x := range sv.b.Elems(sv.v) {
		count++
		if err := sv.b.ValidateMaxSize(count); err != nil {
			return &EncodeError{sv.v, err}
		}
		s.depth = e.StackDepth() // for max nesting depth
		if err := planValue(&s.encodePlan, sv.b.Elem, x); err != nil {
			return err
		}
		s.finalize()
		if err := s.write(e); err != nil {
			return err
		}
	}
	if err := sv.b.ValidateSize(count); err != nil {
		return &EncodeError{sv.v, err}
	}
	_, err := e.WriteHeader(tlv.EndOfContents)
	return err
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

// planDuration plans the BER encoding of a DURATION value.
func planDuration(p *encodePlan, d time.Duration, tag asn1.Tag) {
	if d == 0 {
		p.addPrimitive(tag, []byte("T0S"))
		return
	}
	b := p.reserveBuffer(32)
	u := uint64(d)
	b = append(b, 'T')
	if h := u / uint64(time.Hour); h > 0 {
		b = strconv.AppendUint(b, h, 10)
		b = append(b, 'H')
	}
	if m := u / uint64(time.Minute) % 60; m > 0 {
		b = strconv.AppendUint(b, m, 10)
		b = append(b, 'M')
	}
	if ns := u % uint64(time.Minute); ns > 0 {
		b = strconv.AppendUint(b, ns/uint64(time.Second), 10)
		if frac := ns % uint64(time.Second); frac > 0 {
			var digits [10]byte
			f := strconv.AppendUint(digits[:0], frac+uint64(time.Second), 10)[1:]
			b = append(b, '.')
			b = append(b, bytes.TrimRight(f, "0")...)
		}
		b = append(b, 'S')
	}
	p.addPrimitive(tag, p.keepBuffer(b))
}

// decodeDuration decodes an ASN.1 DURATION data value from d.
func decodeDuration(d *tlv.Decoder, typ reflect.Type) (binding.Value, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return binding.Value{}, err
	}
	h := sr.Header()
	if h.Constructed {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errConstructed}
	}
	s, err := sr.ReadString()
	if err != nil {
		return binding.Value{}, err
	}
	val, err := parseDuration(s)
	if err == errDurationRange {
		return binding.Value{}, &StructuralError{Tag: h.Tag, Type: typ, Err: err}
	}
	if err != nil {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: err}
	}
	if options.Test(d.Options(), options.FlagCanonicalTimes) && !isCanonicalTime(asn1.TagDuration, s) {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errors.New("DURATION is not in canonical form")}
	}
	return binding.DurationValue(val), nil
}

var (
	errInvalidDuration = errors.New("invalid DURATION")
	errDurationRange   = errors.New("DURATION overflows time.Duration")
)

// parseDuration parses the contents octets of a DURATION value (the value
// notation without "P"). Only hours, minutes, and seconds are supported. If the
// value is too large for a [time.Duration], it returns [errDurationRange].
func parseDuration(s string) (time.Duration, error) {
	s, ok := strings.CutPrefix(s, "T")
	if !ok || s == "" {
		return 0, errInvalidDuration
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
			return 0, errInvalidDuration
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
				return 0, errInvalidDuration
			}
		}
		if s == "" {
			return 0, errInvalidDuration
		}
		i := strings.IndexByte(units, s[0])
		if i < 0 {
			return 0, errInvalidDuration
		}
		unit := [...]time.Duration{time.Hour, time.Minute, time.Second}[i+3-len(units)]
		units = units[i+1:]
		s = s[1:]
		// Only the last component can have a fraction.
		if frac != "" && s != "" {
			return 0, errInvalidDuration
		}
		v, err := strconv.ParseInt(integral, 10, 64)
		if err != nil || v > int64(math.MaxInt64-d)/int64(unit) {
			return 0, errDurationRange
		}
		d += time.Duration(v) * unit
		// Digits below one nanosecond are discarded.
		var f time.Duration
		for _, c := range slices.Backward([]byte(frac)) {
			f = (f + time.Duration(c-'0')*unit) / 10
		}
		if f > math.MaxInt64-d {
			return 0, errDurationRange
		}
		d += f
	}
	return d, nil
}

//endregion
