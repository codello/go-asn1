package oer_test

import (
	"bytes"
	"encoding/hex"
	"math"
	"math/big"
	"net/netip"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func TestBooleanAndNull(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[bool]{
		"False": {val: false, data: []byte{0x00}},
		"True":  {val: true, data: []byte{0xFF}},
	})
	testCodec(t, map[string]testCase[asn1.Null]{"Null": {data: []byte{}}})
}

func TestInteger(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[int64]{
		"Zero":     {val: 0, data: []byte{0x01, 0x00}},
		"127":      {val: 127, data: []byte{0x01, 0x7F}},
		"128":      {val: 128, data: []byte{0x02, 0x00, 0x80}},
		"Minus1":   {val: -1, data: []byte{0x01, 0xFF}},
		"Minus128": {val: -128, data: []byte{0x01, 0x80}},
		"Minus129": {val: -129, data: []byte{0x02, 0xFF, 0x7F}},
		"Max":      {val: math.MaxInt64, data: []byte{0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
		"Min":      {val: math.MinInt64, data: []byte{0x08, 0x80, 0, 0, 0, 0, 0, 0, 0}},
	})
	testCodec(t, map[string]testCase[uint64]{
		"MaxUint64": {val: math.MaxUint64, data: []byte{0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
	})
	pow2 := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
	testCodec(t, map[string]testCase[*big.Int]{
		"BigSmall":       {val: big.NewInt(-129), data: []byte{0x02, 0xFF, 0x7F}},
		"Big2Pow71":      {val: pow2(71), data: []byte{0x0A, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}},
		"Big2Pow72":      {val: pow2(72), data: []byte{0x0A, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		"BigMinus2Pow71": {val: new(big.Int).Neg(pow2(71)), data: []byte{0x09, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}},
	})

	testDecode(t, map[string]testCase[int8]{
		"NoOctets":     {data: []byte{0x00}, wantErr: new(*oer.SyntaxError)},
		"Int8Overflow": {data: []byte{0x02, 0x00, 0x80}, wantErr: new(*oer.StructuralError)},
	})
	testDecode(t, map[string]testCase[int64]{
		"Int64Overflow":  {data: []byte{0x09, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0}, wantErr: new(*oer.StructuralError)},
		"Int64Underflow": {data: []byte{0x09, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, wantErr: new(*oer.StructuralError)},
	})
	testDecode(t, map[string]testCase[uint64]{
		"Uint64Negative": {data: []byte{0x01, 0xFF}, wantErr: new(*oer.StructuralError)},
		"Uint64Overflow": {data: []byte{0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}, wantErr: new(*oer.StructuralError)},
	})
}

// The effective value constraint selects the encoding (Rec. ITU-T X.696,
// section 10).
func TestInteger_Constraints(t *testing.T) {
	t.Parallel()
	pow2 := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }

	testCodec(t, map[string]testCase[uint64]{
		"Uint8":        {val: 255, data: []byte{0xFF}, opts: withValue(0, 255)},
		"Uint16Lowest": {val: 1, data: []byte{0x00, 0x01}, opts: withValue(0, 256)},
		"Uint16":       {val: math.MaxUint16, data: []byte{0xFF, 0xFF}, opts: withValue(0, math.MaxUint16)},
		"Uint32Lowest": {val: 1, data: []byte{0, 0, 0, 1}, opts: withValue(0, math.MaxUint16+1)},
		"Uint32":       {val: math.MaxUint32, data: []byte{0xFF, 0xFF, 0xFF, 0xFF}, opts: withValue(0, math.MaxUint32)},
		"Uint64Lowest": {val: 1, data: []byte{0, 0, 0, 0, 0, 0, 0, 1}, opts: withValue(0, math.MaxUint32+1)},
		"Uint64":       {val: math.MaxUint64, data: bytes.Repeat([]byte{0xFF}, 8), opts: withValue(0, uint64(math.MaxUint64))},

		"UnsignedNoUpper":  {val: 128, data: []byte{0x01, 0x80}, opts: withValue(0, nil)},
		"UnsignedMax":      {val: math.MaxUint64, data: append([]byte{0x08}, bytes.Repeat([]byte{0xFF}, 8)...), opts: withValue(0, nil)},
		"UnsignedBigUpper": {val: 256, data: []byte{0x02, 0x01, 0x00}, opts: withValue(0, pow2(64))},
	})
	testCodec(t, map[string]testCase[int64]{
		"Int8":           {val: -128, data: []byte{0x80}, opts: withValue(-128, 127)},
		"Int16Lower":     {val: -1, data: []byte{0xFF, 0xFF}, opts: withValue(-129, 0)},
		"Int16Upper":     {val: 128, data: []byte{0x00, 0x80}, opts: withValue(-1, 128)},
		"Int16":          {val: math.MinInt16, data: []byte{0x80, 0x00}, opts: withValue(math.MinInt16, math.MaxInt16)},
		"Int32Lower":     {val: -1, data: []byte{0xFF, 0xFF, 0xFF, 0xFF}, opts: withValue(math.MinInt16-1, 0)},
		"Int32":          {val: math.MinInt32, data: []byte{0x80, 0, 0, 0}, opts: withValue(math.MinInt32, math.MaxInt32)},
		"Int64Upper":     {val: -1, data: bytes.Repeat([]byte{0xFF}, 8), opts: withValue(-1, math.MaxInt32+1)},
		"Int64":          {val: math.MinInt64, data: []byte{0x80, 0, 0, 0, 0, 0, 0, 0}, opts: withValue(math.MinInt64, math.MaxInt64)},
		"SignedNoLower":  {val: 100, data: []byte{0x01, 0x64}, opts: withValue(nil, 100)},
		"SignedBigUpper": {val: 5, data: []byte{0x01, 0x05}, opts: withValue(-1, pow2(63))},
		"Extensible": {val: 300, data: []byte{0x02, 0x01, 0x2C}, opts: withSchema(asn1.BuiltinInteger,
			asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}, Extensible: true})},
	})
	testCodec(t, map[string]testCase[*big.Int]{
		"Big": {val: pow2(64), data: []byte{0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}, opts: withValue(0, nil)},
	})

	testEncode(t, map[string]testCase[int]{
		"OutOfRange": {val: 101, opts: withValue(10, 100), wantErr: new(*oer.EncodeError)},
	})
	testDecode(t, map[string]testCase[int]{
		"OutOfRange": {data: []byte{101}, opts: withValue(10, 100), wantErr: new(*oer.StructuralError)},
		"NoOctets":   {data: []byte{0x00}, opts: withValue(0, nil), wantErr: new(*oer.SyntaxError)},
	})
}

func TestEnumerated(t *testing.T) {
	t.Parallel()
	named := func(extensible bool) []asn1.Option {
		return []asn1.Option{asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinEnumerated,
			Extensible:   extensible,
			NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 2}},
		})}
	}
	testCodec(t, map[string]testCase[asn1.Enumerated]{
		"Zero":       {val: 0, data: []byte{0x00}},
		"127":        {val: 127, data: []byte{0x7F}},
		"128":        {val: 128, data: []byte{0x82, 0x00, 0x80}},
		"Minus1":     {val: -1, data: []byte{0x81, 0xFF}},
		"Minus129":   {val: -129, data: []byte{0x82, 0xFF, 0x7F}},
		"Named":      {val: 2, data: []byte{0x02}, opts: named(false)},
		"Extensible": {val: 99, data: []byte{0x63}, opts: named(true)},
	})
	testCodec(t, map[string]testCase[uint64]{
		"Uint64": {val: 1 << 63, data: []byte{0x89, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0}, opts: withSchema(asn1.BuiltinEnumerated, asn1.Constraints{})},
	})
	testEncode(t, map[string]testCase[asn1.Enumerated]{
		"Undefined": {val: 1, opts: named(false), wantErr: new(*oer.EncodeError)},
	})
	testDecode(t, map[string]testCase[asn1.Enumerated]{
		"Undefined": {data: []byte{0x01}, opts: named(false), wantErr: new(*oer.StructuralError)},
		"NoOctets":  {data: []byte{0x80}, wantErr: new(*oer.SyntaxError)},
	})
}

func TestReal(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[float64]{
		"Zero":         {val: 0, data: []byte{0x00}},
		"NegativeZero": {val: math.Copysign(0, -1), data: []byte{0x01, 0x43}},
		"Infinity":     {val: math.Inf(1), data: []byte{0x01, 0x40}},
		"NaN":          {val: math.NaN(), data: []byte{0x01, 0x42}},
		"Fraction":     {val: -1.5, data: []byte{0x03, 0xC0, 0xFF, 0x03}},
	})
	testCodec(t, map[string]testCase[*big.Float]{
		"Big": {val: big.NewFloat(-1.5), data: []byte{0x03, 0xC0, 0xFF, 0x03}},
	})
	testDecode(t, map[string]testCase[*big.Float]{
		"BigNaN": {data: []byte{0x01, 0x42}, wantErr: new(*oer.StructuralError)},
	})
	testDecode(t, map[string]testCase[float32]{
		"Float32Overflow": {data: []byte{0x04, 0x81, 0x00, 0x80, 0x01}, wantErr: new(*oer.StructuralError)}, // 2^128
		"EvenMantissa":    {data: []byte{0x03, 0x80, 0x00, 0x02}, wantErr: new(*oer.SyntaxError)},
		"TrailingOctet":   {data: []byte{0x02, 0x40, 0x00}, wantErr: new(*oer.SyntaxError)},
		"DecimalNR1":      {data: prefixed("\x011"), wantErr: new(*oer.SyntaxError)},
	})
}

// The effective constraints on the mantissa, base, and exponent select the
// encoding (Rec. ITU-T X.696, section 12).
func TestReal_Constraints(t *testing.T) {
	t.Parallel()
	// A mantissa of 0 means no constraint.
	constraints := func(base, mantissa, minExp, maxExp int) []asn1.Option {
		c := asn1.Constraints{Base: base, Exponent: asn1.Bounds{Lower: minExp, Upper: maxExp}}
		if mantissa > 0 {
			c.Mantissa = asn1.Bounds{Lower: -mantissa, Upper: mantissa}
		}
		return withSchema(asn1.BuiltinReal, c)
	}
	single, double := constraints(2, 1<<24-1, -149, 104), constraints(2, 1<<53-1, -1074, 971)
	binary32 := []byte{0x3F, 0xC0, 0x00, 0x00}
	binary64 := []byte{0x3F, 0xF8, 0, 0, 0, 0, 0, 0}
	der := []byte{0x03, 0x80, 0xFF, 0x03}

	testCodec(t, map[string]testCase[float64]{
		"Binary32":            {val: 1.5, data: binary32, opts: single},
		"Binary32Mantissa":    {val: 1.5, data: binary64, opts: constraints(2, 1<<24, -149, 104)},
		"Binary32MinExponent": {val: 1.5, data: binary64, opts: constraints(2, 1<<24-1, -150, 104)},
		"Binary32MaxExponent": {val: 1.5, data: binary64, opts: constraints(2, 1<<24-1, -149, 105)},
		"Binary64":            {val: 1.5, data: binary64, opts: double},
		"Binary64Mantissa":    {val: 1.5, data: der, opts: constraints(2, 1<<53, -1074, 971)},
		"Binary64MinExponent": {val: 1.5, data: der, opts: constraints(2, 1<<53-1, -1075, 971)},
		"Binary64MaxExponent": {val: 1.5, data: der, opts: constraints(2, 1<<53-1, -1074, 972)},
		"AnyBase":             {val: 1.5, data: der, opts: constraints(0, 99999, -20, 20)},
		"AnyMantissa":         {val: 1.5, data: der, opts: constraints(2, 0, -20, 20)},
		"Base10":              {val: 1.5, data: prefixed("\x0315.E-1"), opts: constraints(10, 99999, -20, 20)},

		"SingleNegativeZero": {val: math.Copysign(0, -1), data: []byte{0x80, 0, 0, 0}, opts: single},
		"SingleInfinity":     {val: math.Inf(1), data: []byte{0x7F, 0x80, 0, 0}, opts: single},
		"SingleSmallest":     {val: math.SmallestNonzeroFloat32, data: []byte{0, 0, 0, 1}, opts: single},
		"DoubleInfinity":     {val: math.Inf(-1), data: []byte{0xFF, 0xF0, 0, 0, 0, 0, 0, 0}, opts: double},
		"DoubleNaN":          {val: math.NaN(), data: []byte{0x7F, 0xF8, 0, 0, 0, 0, 0, 0}, opts: double},
	})
	testCodec(t, map[string]testCase[*big.Float]{
		"BigSingle": {val: big.NewFloat(1.5), data: binary32, opts: single},
		"BigDouble": {val: big.NewFloat(1.5), data: binary64, opts: double},
	})
	testEncode(t, map[string]testCase[float64]{
		"Inexact": {val: 0.1, opts: single, wantErr: new(*oer.EncodeError)},
	})
	testDecode(t, map[string]testCase[float32]{
		"Float32Overflow":    {data: []byte{0x7F, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, opts: double, wantErr: new(*oer.StructuralError)},
		"MantissaOutOfRange": {data: binary32, opts: constraints(2, 2, -20, 20), wantErr: new(*oer.StructuralError)},
		"WrongBase":          {data: der, opts: constraints(10, 99999, -20, 20), wantErr: new(*oer.StructuralError)},
	})
}

func TestBitString(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.BitString]{
		"Empty":  {data: []byte{0x01, 0x00}},
		"Five":   {val: asn1.BitString{Bytes: []byte{0xA8}, BitLength: 5}, data: []byte{0x02, 0x03, 0xA8}},
		"Eight":  {val: asn1.BitString{Bytes: []byte{0xFF}, BitLength: 8}, data: []byte{0x02, 0x00, 0xFF}},
		"Twelve": {val: asn1.BitString{Bytes: []byte{0xA0, 0xF0}, BitLength: 12}, data: []byte{0x03, 0x04, 0xA0, 0xF0}},
		"Fixed0": {data: []byte{}, opts: withSchema(asn1.BuiltinBitString, sizeRange(0, 0))},
		"Fixed10": {val: asn1.BitString{Bytes: []byte{0xFF, 0xC0}, BitLength: 10}, data: []byte{0xFF, 0xC0},
			opts: withSchema(asn1.BuiltinBitString, sizeRange(10, 10))},
	})
	testEncode(t, map[string]testCase[asn1.BitString]{
		"PaddingBitsSet": {val: asn1.BitString{Bytes: []byte{0xAF}, BitLength: 5}, data: []byte{0x02, 0x03, 0xA8}},
	})
	testDecode(t, map[string]testCase[asn1.BitString]{
		"NoOctets":           {data: []byte{0x00}, wantErr: new(*oer.SyntaxError)},
		"UnusedWithoutBits":  {data: []byte{0x01, 0x01}, wantErr: new(*oer.SyntaxError)},
		"UnusedTooLarge":     {data: []byte{0x02, 0x08, 0x00}, wantErr: new(*oer.SyntaxError)},
		"PaddingBitsSet":     {data: []byte{0x02, 0x03, 0xA9}, wantErr: new(*oer.SyntaxError)},
		"FixedPaddingBitSet": {data: []byte{0xA9}, opts: withSchema(asn1.BuiltinBitString, sizeRange(5, 5)), wantErr: new(*oer.SyntaxError)},
	})

	bits := withSchema(asn1.BuiltinBitString, asn1.Constraints{})
	size := withSchema(asn1.BuiltinBitString, sizeRange(4, 8))
	testCodec(t, map[string]testCase[uint16]{
		"Uint16": {val: 1 << 0, data: []byte{0x03, 0x00, 0x80, 0x00}, opts: bits},
	})
	testDecode(t, map[string]testCase[uint8]{
		"Uint8LongZeros": {val: 1, data: []byte{0x0A, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}, opts: bits},
		"Uint8Overflow":  {data: []byte{0x03, 0x00, 0x00, 0x80}, opts: bits, wantErr: new(*oer.StructuralError)},
		// The size constraint applies to the encoded length, including trailing zero bits.
		"Uint8Size":     {val: 0, data: []byte{0x02, 0x04, 0x00}, opts: size},
		"Uint8TooShort": {data: []byte{0x02, 0x05, 0x80}, opts: size, wantErr: new(*oer.StructuralError)},
		"Uint8TooLong":  {data: []byte{0x03, 0x07, 0x80, 0x00}, opts: size, wantErr: new(*oer.StructuralError)},
	})
}

// For a type with named bits, zero bits are added or removed to satisfy the
// size constraint (Rec. ITU-T X.696, section 13).
func TestBitString_Named(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[uint16]{
		"FixedRemove": {val: 1<<0 | 1<<9, data: []byte{0x80, 0x40}, opts: namedBits(sizeRange(10, 10))},
		"FixedAdd":    {val: 1<<0 | 1<<9, data: []byte{0x80, 0x40, 0x00}, opts: namedBits(sizeRange(20, 20))},
		"Remove":      {val: 1 << 0, data: []byte{0x02, 0x00, 0x80}, opts: namedBits(sizeRange(4, 8))},
	})
	testEncode(t, map[string]testCase[asn1.BitString]{
		"Add": {val: asn1.BitString{Bytes: []byte{0x80}, BitLength: 2}, data: []byte{0x02, 0x04, 0x80}, opts: namedBits(sizeRange(4, 8))},
		"AddPaddingBitsSet": {val: asn1.BitString{Bytes: []byte{0xBF}, BitLength: 2}, data: []byte{0x03, 0x04, 0x80, 0x00},
			opts: namedBits(sizeRange(12, 16))},
	})
}

// namedBits returns options for a BIT STRING with named bits and constraints.
func namedBits(c asn1.Constraints) []asn1.Option {
	return []asn1.Option{asn1.WithSchema(&asn1.Schema{
		Builtin:      asn1.BuiltinBitString,
		NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 4}},
		Constraints:  &c,
	})}
}

func TestOctetString(t *testing.T) {
	t.Parallel()
	long := bytes.Repeat([]byte{0xAB}, 300)
	testCodec(t, map[string]testCase[[]byte]{
		"Empty":          {val: []byte{}, data: []byte{0x00}},
		"Short":          {val: []byte{0xDE, 0xAD}, data: []byte{0x02, 0xDE, 0xAD}},
		"OneOctetLength": {val: long[:128], data: append([]byte{0x81, 0x80}, long[:128]...)},
		"TwoOctetLength": {val: long, data: append([]byte{0x82, 0x01, 0x2C}, long...)},
		"Fixed":          {val: []byte{7, 8}, data: []byte{7, 8}, opts: withSchema(asn1.BuiltinOctetString, sizeRange(2, 2))},
	})
	testCodec(t, map[string]testCase[[4]byte]{"Array": {val: [4]byte{1, 2, 3, 4}, data: []byte{1, 2, 3, 4}}})
	testCodec(t, map[string]testCase[string]{
		"String":      {val: "hi", data: prefixed("hi"), opts: withSchema(asn1.BuiltinOctetString, asn1.Constraints{})},
		"StringFixed": {val: "hi", data: []byte("hi"), opts: withSchema(asn1.BuiltinOctetString, sizeRange(2, 2))},
	})

	addr := netip.MustParseAddr("192.0.2.1") // an encoding.BinaryAppender
	testCodec(t, map[string]testCase[netip.Addr]{
		"Binary":      {val: addr, data: []byte{0x04, 192, 0, 2, 1}},
		"BinaryFixed": {val: addr, data: []byte{192, 0, 2, 1}, opts: withSchema(asn1.BuiltinOctetString, sizeRange(4, 4))},
	})
	testEncode(t, map[string]testCase[netip.Addr]{
		"BinaryWrongSize": {val: addr, opts: withSchema(asn1.BuiltinOctetString, sizeRange(2, 2)), wantErr: new(*oer.EncodeError)},
	})
}

func TestObjectIdentifier(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.ObjectIdentifier]{
		"OID": {val: asn1.ObjectIdentifier{2, 999, 3}, data: []byte{0x03, 0x88, 0x37, 0x03}},
	})
	testCodec(t, map[string]testCase[asn1.RelativeOID]{
		"Relative": {val: asn1.RelativeOID{8571, 3, 2}, data: []byte{0x04, 0xC2, 0x7B, 0x03, 0x02}},
	})
	testEncode(t, map[string]testCase[asn1.ObjectIdentifier]{
		"Invalid": {val: asn1.ObjectIdentifier{1}, wantErr: new(*oer.EncodeError)},
	})
	testDecode(t, map[string]testCase[asn1.ObjectIdentifier]{
		"NoArcs":            {data: []byte{0x00}, wantErr: new(*oer.SyntaxError)},
		"PaddedArc":         {data: []byte{0x03, 0x2A, 0x80, 0x01}, wantErr: new(*oer.SyntaxError)},
		"Overflow":          {data: []byte{0x0C, 0x2A, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}, wantErr: new(*oer.StructuralError)},
		"TruncatedOverflow": {data: []byte{0x0B, 0x2A, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80}, wantErr: new(*oer.SyntaxError)},
	})
	testDecode(t, map[string]testCase[asn1.RelativeOID]{
		"RelativeNoArcs": {data: []byte{0x00}, wantErr: new(*oer.SyntaxError)},
	})
}

func TestCharString(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[string]{
		"Empty":   {val: "", data: []byte{0x00}},
		"UTF8":    {val: "h\u00e9", data: []byte{0x03, 'h', 0xC3, 0xA9}},
		"Teletex": {val: "\xE4", data: []byte{0x01, 0xE4}, opts: withSchema(asn1.BuiltinTeletexString, asn1.Constraints{})},
	})
	testCodec(t, map[string]testCase[asn1.BMPString]{
		"BMP": {val: "a\u20ac", data: []byte{0x04, 0x00, 'a', 0x20, 0xAC}},
	})
	testCodec(t, map[string]testCase[asn1.UniversalString]{
		"Universal": {val: "\U0001F600", data: []byte{0x04, 0x00, 0x01, 0xF6, 0x00}},
	})
	testDecode(t, map[string]testCase[asn1.UTF8String]{
		"InvalidUTF8": {data: []byte{0x01, 0xFF}, wantErr: new(*oer.SyntaxError)},
	})
	testDecode(t, map[string]testCase[asn1.NumericString]{
		"InvalidNumeric": {data: prefixed("a"), wantErr: new(*oer.SyntaxError)},
	})
	testDecode(t, map[string]testCase[asn1.BMPString]{
		"InvalidBMP": {data: []byte{0x03, 0x00, 'a', 0x00}, wantErr: new(*oer.SyntaxError)},
	})
}

func TestCharString_Constraints(t *testing.T) {
	t.Parallel()
	alphabet := withSchema(asn1.BuiltinIA5String, asn1.Constraints{Alphabet: "ab"})
	testCodec(t, map[string]testCase[string]{
		// Only known-multiplier types have a fixed-size encoding.
		"IA5String":       {val: "12", data: []byte("12"), opts: withSchema(asn1.BuiltinIA5String, sizeRange(2, 2))},
		"VisibleString":   {val: "12", data: []byte("12"), opts: withSchema(asn1.BuiltinVisibleString, sizeRange(2, 2))},
		"PrintableString": {val: "12", data: []byte("12"), opts: withSchema(asn1.BuiltinPrintableString, sizeRange(2, 2))},
		"NumericString":   {val: "12", data: []byte("12"), opts: withSchema(asn1.BuiltinNumericString, sizeRange(2, 2))},
		"BMPString":       {val: "12", data: []byte("\x001\x002"), opts: withSchema(asn1.BuiltinBMPString, sizeRange(2, 2))},
		"UniversalString": {val: "12", data: []byte("\x00\x00\x001\x00\x00\x002"), opts: withSchema(asn1.BuiltinUniversalString, sizeRange(2, 2))},
		"UTF8String":      {val: "12", data: prefixed("12"), opts: withSchema(asn1.BuiltinUTF8String, sizeRange(2, 2))},
		"TeletexString":   {val: "12", data: prefixed("12"), opts: withSchema(asn1.BuiltinTeletexString, sizeRange(2, 2))},
		"VideotexString":  {val: "12", data: prefixed("12"), opts: withSchema(asn1.BuiltinVideotexString, sizeRange(2, 2))},
		"GraphicString":   {val: "12", data: prefixed("12"), opts: withSchema(asn1.BuiltinGraphicString, sizeRange(2, 2))},
		"GeneralString":   {val: "12", data: prefixed("12"), opts: withSchema(asn1.BuiltinGeneralString, sizeRange(2, 2))},

		"VariableSize": {val: "12", data: prefixed("12"), opts: withSchema(asn1.BuiltinIA5String, sizeRange(1, 2))},
		"Alphabet":     {val: "ab", data: prefixed("ab"), opts: alphabet},
	})
	testEncode(t, map[string]testCase[string]{
		"WrongFixedSize": {val: "1", opts: withSchema(asn1.BuiltinIA5String, sizeRange(2, 2)), wantErr: new(*oer.EncodeError)},
	})
	testDecode(t, map[string]testCase[string]{
		"TooLong":       {data: prefixed("123"), opts: withSchema(asn1.BuiltinIA5String, sizeRange(1, 2)), wantErr: new(*oer.StructuralError)},
		"NotInAlphabet": {data: prefixed("c"), opts: alphabet, wantErr: new(*oer.StructuralError)},
		"FixedOverflow": {data: []byte{}, opts: withSchema(asn1.BuiltinBMPString, sizeRange(math.MaxInt, math.MaxInt)), wantErr: new(*oer.SyntaxError)},
	})
}

func TestTime(t *testing.T) {
	t.Parallel()
	utc := time.Date(2019, 8, 29, 15, 12, 3, 0, time.UTC)
	local := time.Date(2019, 8, 29, 15, 12, 3, 0, asn1.LocalTime)

	testCodec(t, map[string]testCase[asn1.Time]{
		"Time":      {val: asn1.Time(utc), data: prefixed("2019-08-29T15:12:03Z")},
		"TimeLocal": {val: asn1.Time(local), data: prefixed("2019-08-29T15:12:03")},
	})
	testCodec(t, map[string]testCase[asn1.UTCTime]{
		"UTCTime": {val: asn1.UTCTime(utc), data: prefixed("190829151203Z")},
	})
	testCodec(t, map[string]testCase[asn1.GeneralizedTime]{
		"GeneralizedTime":      {val: asn1.GeneralizedTime(utc.Add(time.Second / 2)), data: prefixed("20190829151203.5Z")},
		"GeneralizedTimeLocal": {val: asn1.GeneralizedTime(local), data: prefixed("20190829151203")},
	})
	testDecode(t, map[string]testCase[asn1.Time]{
		"InvalidTime": {data: prefixed("2019-13-01"), wantErr: new(*oer.SyntaxError)},
		// BASIC-OER also requires the DER contents octets (Rec. ITU-T X.696, section 29.1.6).
		"NonCanonicalTime": {data: prefixed("2019-08-29T15:12:03,5Z"), wantErr: new(*oer.SyntaxError)},
	})
	testDecode(t, map[string]testCase[asn1.UTCTime]{
		"InvalidUTCTime": {data: prefixed("190829"), wantErr: new(*oer.SyntaxError)},
	})
	testDecode(t, map[string]testCase[asn1.GeneralizedTime]{
		"InvalidGeneralizedTime": {data: prefixed("2019"), wantErr: new(*oer.SyntaxError)},
	})
}

func TestDate(t *testing.T) {
	t.Parallel()
	date := func(year int, month time.Month, day int) asn1.Date {
		return asn1.Date(time.Date(year, month, day, 0, 0, 0, 0, asn1.LocalTime))
	}
	testCodec(t, map[string]testCase[asn1.Date]{
		"MinYear": {val: date(1582, 10, 15), data: []byte{0x02, 0x06, 0x2E, 0x0A, 0x0F}},
		"MaxYear": {val: date(9999, 12, 31), data: []byte{0x02, 0x27, 0x0F, 0x0C, 0x1F}},
		"LeapDay": {val: date(2000, 2, 29), data: []byte{0x02, 0x07, 0xD0, 0x02, 0x1D}},
	})
	testEncode(t, map[string]testCase[asn1.Date]{
		"YearTooSmall": {val: date(1581, 1, 1), wantErr: new(*oer.EncodeError)},
	})
	testDecode(t, map[string]testCase[asn1.Date]{
		"YearNoOctets": {data: []byte{0x00, 0x01, 0x01}, wantErr: new(*oer.SyntaxError)},
		"YearTooSmall": {data: []byte{0x02, 0x06, 0x2D, 0x01, 0x01}, wantErr: new(*oer.SyntaxError)},
		"YearTooLarge": {data: []byte{0x02, 0x27, 0x10, 0x01, 0x01}, wantErr: new(*oer.SyntaxError)},
		"YearOverflow": {data: []byte{0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01}, wantErr: new(*oer.SyntaxError)},
		"Month0":       {data: []byte{0x02, 0x07, 0xE9, 0x00, 0x01}, wantErr: new(*oer.SyntaxError)},
		"Month13":      {data: []byte{0x02, 0x07, 0xE9, 0x0D, 0x01}, wantErr: new(*oer.SyntaxError)},
		"Day0":         {data: []byte{0x02, 0x07, 0xE9, 0x01, 0x00}, wantErr: new(*oer.SyntaxError)},
		"NoLeapDay":    {data: []byte{0x02, 0x07, 0xE9, 0x02, 0x1D}, wantErr: new(*oer.SyntaxError)},
	})
}

func TestTimeOfDay(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.TimeOfDay]{
		"Midnight": {val: asn1.TimeOfDay(time.Date(1, 1, 1, 0, 0, 0, 0, asn1.LocalTime)), data: []byte{0, 0, 0}},
		"Last":     {val: asn1.TimeOfDay(time.Date(1, 1, 1, 23, 59, 59, 0, asn1.LocalTime)), data: []byte{23, 59, 59}},
	})
	testDecode(t, map[string]testCase[asn1.TimeOfDay]{
		"Hour25":   {data: []byte{25, 0, 0}, wantErr: new(*oer.SyntaxError)},
		"Minute60": {data: []byte{12, 60, 0}, wantErr: new(*oer.SyntaxError)},
		"Second61": {data: []byte{12, 0, 61}, wantErr: new(*oer.SyntaxError)},
	})
}

func TestDateTime(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.DateTime]{
		"DateTime": {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 0, asn1.LocalTime)), data: []byte{0x02, 0x07, 0xE3, 8, 29, 15, 12, 3}},
	})
	testDecode(t, map[string]testCase[asn1.DateTime]{
		// The end of a day is the start of the next day.
		"EndOfDay":    {val: asn1.DateTime(time.Date(2019, 8, 30, 0, 0, 0, 0, asn1.LocalTime)), data: []byte{0x02, 0x07, 0xE3, 8, 29, 24, 0, 0}},
		"Hour24":      {data: []byte{0x02, 0x07, 0xE3, 8, 29, 24, 0, 1}, wantErr: new(*oer.SyntaxError)},
		"InvalidDate": {data: []byte{0x02, 0x07, 0xE3, 2, 29, 12, 0, 0}, wantErr: new(*oer.SyntaxError)},
	})
}

func TestDuration(t *testing.T) {
	t.Parallel()
	maxUint64 := bytes.Repeat([]byte{0xFF}, 8)
	testCodec(t, map[string]testCase[asn1.Duration]{
		"Zero":          {val: 0, data: []byte{0x02, 0x01, 0}},
		"Hour":          {val: asn1.Duration(time.Hour), data: []byte{0x08, 0x01, 1}},
		"MinuteSecond":  {val: asn1.Duration(90 * time.Second), data: []byte{0x06, 0x01, 1, 0x01, 30}},
		"Millisecond":   {val: asn1.Duration(2*time.Hour + 15*time.Millisecond), data: []byte{0x0B, 0x01, 2, 0x01, 0, 0x01, 3, 0x01, 15}},
		"OneNanosecond": {val: 1, data: []byte{0x03, 0x01, 0, 0x01, 9, 0x01, 1}},
		"Max": {val: math.MaxInt64, data: []byte{
			0x0F, 0x03, 0x27, 0x17, 0xFF, 0x01, 47, 0x01, 16, 0x01, 9, 0x04, 0x32, 0xF2, 0xD7, 0xFF,
		}},
	})
	testEncode(t, map[string]testCase[asn1.Duration]{
		"Negative": {val: -1, wantErr: new(*oer.EncodeError)},
	})
	testDecode(t, map[string]testCase[asn1.Duration]{
		"HourFraction":   {val: asn1.Duration(30 * time.Minute), data: []byte{0x09, 0x01, 0, 0x01, 1, 0x01, 5}},
		"MinuteFraction": {val: asn1.Duration(75 * time.Second), data: []byte{0x05, 0x01, 1, 0x01, 2, 0x01, 25}},
		// 0.18446744073709551615 hours
		"LongFraction": {val: 664082786653, data: append([]byte{0x09, 0x01, 0, 0x01, 20, 0x08}, maxUint64...)},
		// The time to decode does not depend on the number of digits.
		"ManyDigits": {val: 0, data: []byte{0x03, 0x01, 0, 0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 1}},

		"NoComponents":       {data: []byte{0x00}, wantErr: new(*oer.SyntaxError)},
		"ZeroHours":          {data: []byte{0x0C, 0x01, 0, 0x01, 5}, wantErr: new(*oer.SyntaxError)},
		"FractionOnly":       {data: []byte{0x01, 0x01, 1, 0x01, 5}, wantErr: new(*oer.SyntaxError)},
		"FractionNoDigits":   {data: []byte{0x03, 0x01, 0, 0x01, 0, 0x01, 0}, wantErr: new(*oer.SyntaxError)},
		"FractionOutOfRange": {data: []byte{0x03, 0x01, 0, 0x01, 1, 0x01, 10}, wantErr: new(*oer.SyntaxError)},

		"Days":     {data: []byte{0x10, 0x01, 1}, wantErr: new(*oer.StructuralError)},
		"Overflow": {data: append([]byte{0x02, 0x08}, maxUint64...), wantErr: new(*oer.StructuralError)},
	})
}

// TestPersonnelRecord verifies the example of Rec. ITU-T X.696, Annex A.
func TestPersonnelRecord(t *testing.T) {
	t.Parallel()
	type name struct {
		GivenName  asn1.VisibleString
		Initial    asn1.VisibleString
		FamilyName asn1.VisibleString
	}
	type childInformation struct {
		asn1.Set
		Name        name               `asn1:"application,tag:1"`
		DateOfBirth asn1.VisibleString `asn1:"tag:0"`
	}
	type personnelRecord struct {
		asn1.Set
		Name         name               `asn1:"application,tag:1"`
		Title        asn1.VisibleString `asn1:"tag:0"`
		Number       int                `asn1:"application,tag:2"`
		DateOfHire   asn1.VisibleString `asn1:"tag:1"`
		NameOfSpouse name               `asn1:"tag:2"`
		// The example uses DEFAULT {}, which has the same encoding.
		Children []childInformation `asn1:"tag:3,optional"`
	}

	record := personnelRecord{
		Name:         name{"John", "P", "Smith"},
		Title:        "Director",
		Number:       51,
		DateOfHire:   "19710917",
		NameOfSpouse: name{"Mary", "T", "Smith"},
		Children: []childInformation{
			{Name: name{"Ralph", "T", "Smith"}, DateOfBirth: "19571111"},
			{Name: name{"Susan", "B", "Jones"}, DateOfBirth: "19590717"},
		},
	}
	data, err := hex.DecodeString("" +
		"80044A6F686E015005536D6974680133084469726563746F72083139373130393" +
		"137044D617279015405536D69746801020552616C7068015405536D69746808" +
		"313935373131313105537573616E0142054A6F6E6573083139353930373137")
	if err != nil {
		t.Fatal(err)
	}
	testCodec(t, map[string]testCase[personnelRecord]{
		"Basic":     {val: record, data: data},
		"Canonical": {val: record, data: data, opts: []asn1.Option{oer.Canonical}},
	})
}
