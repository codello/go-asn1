package ber

import (
	"cmp"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"slices"
	"time"
	"unicode/utf8"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/vlq"
	"codello.dev/asn1/internal/x690"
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
		val, err = decodeOID(d, b.Type)
	case asn1.BuiltinReal:
		val, wireBase, err = decodeReal(d, b)
	case asn1.BuiltinRelativeOID:
		val, err = decodeRelativeOID(d, b.Type)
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
		val, err = decodeCharString(d, b)
	case asn1.BuiltinTime,
		asn1.BuiltinUTCTime,
		asn1.BuiltinGeneralizedTime,
		asn1.BuiltinDate,
		asn1.BuiltinTimeOfDay,
		asn1.BuiltinDateTime:
		val, err = decodeTime(d, b)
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

// readPrimitive reads the next data value of d, which must use the primitive
// encoding. It returns the tag and the contents octets. If the contents octets
// fit into buf, readPrimitive uses buf to store them.
func readPrimitive(d *tlv.Decoder, buf []byte) (asn1.Tag, []byte, error) {
	h, r, err := d.ReadHeader()
	if err != nil {
		return 0, nil, err
	}
	if h.Constructed {
		return 0, nil, &SyntaxError{Tag: h.Tag, Err: errConstructed}
	}
	n := r.Len()
	if n > len(buf) {
		b, err := r.AppendTo(nil)
		return h.Tag, b, err
	}
	// Using r.AppendTo would move buf to the heap.
	for i := range n {
		if buf[i], err = r.ReadByte(); err != nil {
			return 0, nil, err
		}
	}
	return h.Tag, buf[:n], nil
}

// contentsError returns the error for the contents octets of a data value that
// package x690 cannot decode into the Go type typ.
func contentsError(tag asn1.Tag, typ reflect.Type, err error) error {
	if _, ok := errors.AsType[x690.RangeError](err); ok {
		return &StructuralError{Tag: tag, Type: typ, Err: err}
	}
	return &SyntaxError{Tag: tag, Err: err}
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
	// The first two arcs share one number, which needs at most as many bytes as
	// two numbers.
	size := 0
	for _, n := range oid {
		size += vlq.Size(n)
	}
	b, err := x690.AppendOID(p.reserveBuffer(size), oid)
	if err != nil {
		return &EncodeError{dv, err}
	}
	p.addPrimitive(tag, p.keepBuffer(b))
	return nil
}

// decodeOID decodes an ASN.1 OBJECT IDENTIFIER data value from d.
func decodeOID(d *tlv.Decoder, typ reflect.Type) (binding.Value, error) {
	var buf [64]byte
	tag, b, err := readPrimitive(d, buf[:])
	if err != nil {
		return binding.Value{}, err
	}
	oid, err := x690.DecodeOID(b)
	if err != nil {
		return binding.Value{}, contentsError(tag, typ, err)
	}
	return binding.OIDValue(oid), nil
}

//endregion

//region [UNIVERSAL 9] REAL

// planReal plans the BER encoding of a REAL value.
func planReal(p *encodePlan, val binding.Value, tag asn1.Tag, base, bitSize int) {
	size := 32
	var b []byte
	switch val.Kind() {
	case binding.KindFloat64:
		if base != 10 {
			size = 10
		}
		b = x690.AppendReal(p.reserveBuffer(size), val.Float64(), base, bitSize)
	case binding.KindBigFloat:
		x := val.BigFloat()
		if base != 10 {
			// first octet, exponent length, up to 8 exponent octets, mantissa
			size = 1 + 1 + 8 + int(x.MinPrec())/8 + 1
		}
		b = x690.AppendBigReal(p.reserveBuffer(size), x, base)
	}
	p.addPrimitive(tag, p.keepBuffer(b))
}

// decodeReal decodes an ASN.1 REAL data value from d according to b.Kind. It
// returns the decoded value and the encoded base (2, 10, or 0 for zero and
// special values).
func decodeReal(d *tlv.Decoder, b binding.Binding[*berCodec]) (binding.Value, int, error) {
	var buf [64]byte
	tag, bs, err := readPrimitive(d, buf[:])
	if err != nil {
		return binding.Value{}, 0, err
	}
	normalized := options.Test(d.Options(), options.FlagNormalizedReals)
	if b.Kind == binding.KindBigFloat {
		x, base, err := x690.DecodeBigReal(bs, normalized)
		if err != nil {
			return binding.Value{}, 0, contentsError(tag, b.Type, err)
		}
		return binding.BigFloatValue(x), base, nil
	}
	f, base, err := x690.DecodeReal(bs, b.Type.Bits(), normalized)
	if err != nil {
		return binding.Value{}, 0, contentsError(tag, b.Type, err)
	}
	return binding.Float64Value(f), base, nil
}

//endregion

//region [UNIVERSAL 12] UTF8String, [UNIVERSAL 18] NumericString, [UNIVERSAL 19] PrintableString, [UNIVERSAL 22] IA5String, [UNIVERSAL 26] VisibleString, [UNIVERSAL 28] UniversalString, [UNIVERSAL 30] BMPString

// planCharString plans the BER encoding of a character string value for builtin.
func planCharString(p *encodePlan, builtin asn1.Builtin, s string, tag asn1.Tag) {
	switch builtin {
	case asn1.BuiltinUniversalString:
		b := x690.AppendString(p.reserveBuffer(4*utf8.RuneCountInString(s)), builtin, s)
		planString(p, tag, p.keepBuffer(b))
	case asn1.BuiltinBMPString:
		b := x690.AppendString(p.reserveBuffer(2*utf8.RuneCountInString(s)), builtin, s)
		planString(p, tag, p.keepBuffer(b))
	default:
		planString(p, tag, unsafe.Slice(unsafe.StringData(s), len(s))) //nolint:gosec // The encoder only reads the bytes, so they can share the memory of s.
	}
}

// decodeCharString decodes a character string data value according to
// b.Schema.Builtin from d.
func decodeCharString(d *tlv.Decoder, b binding.Binding[*berCodec]) (binding.Value, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return binding.Value{}, err
	}
	tag := sr.Header().Tag
	s, err := sr.ReadString()
	if err != nil {
		return binding.Value{}, err
	}
	if s, err = x690.DecodeString(b.Schema.Builtin, s); err != nil {
		return binding.Value{}, contentsError(tag, b.Type, err)
	}
	return binding.StringValue(s), nil
}

//endregion

//region [UNIVERSAL 13] RELATIVE-OID

// planRelativeOID plans the BER encoding of a RELATIVE-OID value.
func planRelativeOID(p *encodePlan, oid asn1.RelativeOID, tag asn1.Tag) {
	size := 0
	for _, n := range oid {
		size += vlq.Size(n)
	}
	b := x690.AppendRelativeOID(p.reserveBuffer(size), oid)
	p.addPrimitive(tag, p.keepBuffer(b))
}

// decodeRelativeOID decodes an ASN.1 RELATIVE-OID data value from d.
func decodeRelativeOID(d *tlv.Decoder, typ reflect.Type) (binding.Value, error) {
	var buf [64]byte
	tag, b, err := readPrimitive(d, buf[:])
	if err != nil {
		return binding.Value{}, err
	}
	oid, err := x690.DecodeRelativeOID(b)
	if err != nil {
		return binding.Value{}, contentsError(tag, typ, err)
	}
	return binding.RelativeOIDValue(oid), nil
}

//endregion

//region [UNIVERSAL 14] TIME, [UNIVERSAL 23] UTCTime, [UNIVERSAL 24] GeneralizedTime, [UNIVERSAL 31] DATE, [UNIVERSAL 32] TIME-OF-DAY, [UNIVERSAL 33] DATE-TIME

// planTime plans the BER encoding of a time value for builtin.
func planTime(p *encodePlan, dv reflect.Value, builtin asn1.Builtin, t time.Time, tag asn1.Tag) error {
	canonical := options.Test(p.opts, options.FlagCanonicalTimes)
	b, err := x690.AppendTime(p.reserveBuffer(40), builtin, t, canonical)
	if err != nil {
		return &EncodeError{dv, err}
	}
	p.addPrimitive(tag, p.keepBuffer(b))
	return nil
}

// decodeTime decodes an ASN.1 time data value according to b.Schema.Builtin
// from d.
func decodeTime(d *tlv.Decoder, b binding.Binding[*berCodec]) (binding.Value, error) {
	sr, err := NewStringReader(d)
	if err != nil {
		return binding.Value{}, err
	}
	h := sr.Header()
	builtin := b.Schema.Builtin
	// UTCTime and GeneralizedTime are VisibleStrings, which can be constructed.
	if h.Constructed && builtin != asn1.BuiltinUTCTime && builtin != asn1.BuiltinGeneralizedTime {
		return binding.Value{}, &SyntaxError{Tag: h.Tag, Err: errConstructed}
	}
	s, err := sr.ReadString()
	if err != nil {
		return binding.Value{}, err
	}
	t, err := x690.DecodeTime(builtin, s, options.Test(d.Options(), options.FlagCanonicalTimes))
	if err != nil {
		return binding.Value{}, contentsError(h.Tag, b.Type, err)
	}
	return binding.TimeValue(t), nil
}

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

//region [UNIVERSAL 34] DURATION

// planDuration plans the BER encoding of a DURATION value.
func planDuration(p *encodePlan, d time.Duration, tag asn1.Tag) {
	b := x690.AppendDuration(p.reserveBuffer(32), d)
	p.addPrimitive(tag, p.keepBuffer(b))
}

// decodeDuration decodes an ASN.1 DURATION data value from d.
func decodeDuration(d *tlv.Decoder, typ reflect.Type) (binding.Value, error) {
	var buf [64]byte
	tag, b, err := readPrimitive(d, buf[:])
	if err != nil {
		return binding.Value{}, err
	}
	val, err := x690.DecodeDuration(string(b), options.Test(d.Options(), options.FlagCanonicalTimes))
	if err != nil {
		return binding.Value{}, contentsError(tag, typ, err)
	}
	return binding.DurationValue(val), nil
}

//endregion
