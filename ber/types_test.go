package ber_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

//region [UNIVERSAL 1] BOOLEAN

func TestBoolCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[bool]{
		"True":  {val: true, data: []byte{0x01, 0x01, 0xff}},
		"False": {val: false, data: []byte{0x01, 0x01, 0x00}},
	})
	testUnmarshal(t, map[string]testCase[bool]{
		"AnyTrue": {data: []byte{0x01, 0x01, 0xfa}, val: true},
		"Empty":   {data: []byte{0x01, 0x00}, wantErr: new(*ber.SyntaxError)},
		"TooLong": {data: []byte{0x01, 0x02, 0xff, 0xff}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 2] INTEGER

func TestIntCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[int]{
		"Zero":          {val: 0, data: []byte{0x02, 0x01, 0x00}},
		"Positive":      {val: 723, data: []byte{0x02, 0x02, 0x02, 0xD3}},
		"Negative":      {val: -2, data: []byte{0x02, 0x01, 0xFE}},
		"LargeNegative": {val: -258, data: []byte{0x02, 0x02, 0xFE, 0xFE}},
		"InnerFF80":     {val: 0x01FF80, data: []byte{0x02, 0x03, 0x01, 0xFF, 0x80}},
		"InnerZeros":    {val: 0x010000, data: []byte{0x02, 0x03, 0x01, 0x00, 0x00}},
		"Positive128":   {val: 128, data: []byte{0x02, 0x02, 0x00, 0x80}},
		"Positive255":   {val: 255, data: []byte{0x02, 0x02, 0x00, 0xFF}},
		"MinusOne":      {val: -1, data: []byte{0x02, 0x01, 0xFF}},
		"Negative128":   {val: -128, data: []byte{0x02, 0x01, 0x80}},
		"Negative129":   {val: -129, data: []byte{0x02, 0x02, 0xFF, 0x7F}},
		"MaxInt":        {val: math.MaxInt64, data: []byte{0x02, 0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
		"MinInt":        {val: math.MinInt64, data: []byte{0x02, 0x08, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
	})
	testUnmarshal(t, map[string]testCase[int]{
		"Empty":              {data: []byte{0x02, 0x00}, wantErr: new(*ber.SyntaxError)},
		"NonMinimalPositive": {data: []byte{0x02, 0x02, 0x00, 0x00}, wantErr: new(*ber.SyntaxError)},
		"NonMinimalNegative": {data: []byte{0x02, 0x02, 0xFF, 0xF2}, wantErr: new(*ber.SyntaxError)},
	})
	testCodec(t, map[string]testCase[uint]{
		"Uint":      {val: 827372, data: []byte{0x02, 0x03, 0x0C, 0x9F, 0xEC}},
		"LargeUint": {val: math.MaxUint64 - math.MaxInt, data: []byte{0x02, 0x09, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
	})
	testUnmarshal(t, map[string]testCase[uint16]{
		"TooLargeUint16": {data: []byte{0x02, 0x03, 0x02, 0x15, 0x51}, wantErr: new(*ber.StructuralError)},
		"NonMinimalUint": {data: []byte{0x02, 0x03, 0x00, 0x00, 0x80}, wantErr: new(*ber.SyntaxError)},
		"SignedUint":     {data: []byte{0x02, 0x02, 0xFF, 0x51}, wantErr: new(*ber.StructuralError)},
	})
	testCodec(t, map[string]testCase[uint8]{
		"Uint8Max": {val: math.MaxUint8, data: []byte{0x02, 0x02, 0x00, 0xFF}},
	})
	testCodec(t, map[string]testCase[uint16]{
		"Uint16Max": {val: math.MaxUint16, data: []byte{0x02, 0x03, 0x00, 0xFF, 0xFF}},
	})
}

func TestBigIntCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[*big.Int]{
		"Zero":     {val: big.NewInt(0), data: []byte{0x02, 0x01, 0x00}},
		"Positive": {val: big.NewInt(723), data: []byte{0x02, 0x02, 0x02, 0xD3}},
		"Negative": {val: big.NewInt(-2), data: []byte{0x02, 0x01, 0xFE}},
		"Pos128":   {val: big.NewInt(128), data: []byte{0x02, 0x02, 0x00, 0x80}},
		"MinusOne": {val: big.NewInt(-1), data: []byte{0x02, 0x01, 0xFF}},
		"Neg128":   {val: big.NewInt(-128), data: []byte{0x02, 0x01, 0x80}},
		"Neg129":   {val: big.NewInt(-129), data: []byte{0x02, 0x02, 0xFF, 0x7F}},
		"Neg256":   {val: big.NewInt(-256), data: []byte{0x02, 0x02, 0xFF, 0x00}},
	})
	testUnmarshal(t, map[string]testCase[*big.Int]{
		"Empty":      {data: []byte{0x02, 0x00}, wantErr: new(*ber.SyntaxError)},
		"NonMinimal": {data: []byte{0x02, 0x02, 0x00, 0x00}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 3] BIT STRING

func TestBitStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.BitString]{
		"FullByte": {val: asn1.BitString{Bytes: []byte{0xF1}, BitLength: 8}, data: []byte{0x03, 0x02, 0x00, 0xF1}},
	})
	testMarshal(t, map[string]testCase[asn1.BitString]{
		"HalfByte":       {val: asn1.BitString{Bytes: []byte{0xF1}, BitLength: 4}, data: []byte{0x03, 0x02, 0x04, 0xF0}},
		"PartialByte":    {val: asn1.BitString{Bytes: []byte{0xF1, 0xFF}, BitLength: 9}, data: []byte{0x03, 0x03, 0x07, 0xF1, 0x80}},
		"ExtraBytes":     {val: asn1.BitString{Bytes: []byte{0xF1, 0xFF, 0xFF}, BitLength: 9}, data: []byte{0x03, 0x03, 0x07, 0xF1, 0x80}},
		"Empty":          {val: asn1.BitString{}, data: []byte{0x03, 0x01, 0x00}},
		"LongZeroTail":   {val: asn1.BitString{Bytes: []byte{0x80, 0, 0, 0, 0, 0, 0, 0, 0}, BitLength: 72}, data: []byte{0x03, 0x0A, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}},
		"NegativeLength": {val: asn1.BitString{BitLength: -1}, wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.BitString]{
		"SingleByte":  {data: []byte{0x03, 0x02, 0x00, 0xF1}, val: asn1.BitString{Bytes: []byte{0xF1}, BitLength: 8}},
		"HalfByte":    {data: []byte{0x03, 0x02, 0x04, 0xF1}, val: asn1.BitString{Bytes: []byte{0xF0}, BitLength: 4}},
		"PartialByte": {data: []byte{0x03, 0x03, 0x07, 0xF1, 0x8F}, val: asn1.BitString{Bytes: []byte{0xF1, 0x80}, BitLength: 9}},
		"Constructed": {data: []byte{0x23, 0x08,
			0x03, 0x02, 0x00, 0xF1,
			0x03, 0x02, 0x07, 0x8F}, val: asn1.BitString{Bytes: []byte{0xF1, 0x80}, BitLength: 9}},

		"ZeroLength":     {data: []byte{0x03, 0x00}, wantErr: new(*ber.SyntaxError)},
		"InvalidPadding": {data: []byte{0x03, 0x03, 0x09, 0xFF, 0xFF}, wantErr: new(*ber.SyntaxError)},
		"ConstructedInvalid": {data: []byte{0x23, 0x08,
			0x03, 0x02, 0x02, 0xF1,
			0x03, 0x02, 0x07, 0x8F}, wantErr: new(*ber.SyntaxError)},
	})

	t.Run("Uint", func(t *testing.T) {
		t.Parallel()
		bsOpts := []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinBitString})}
		testCodec(t, map[string]testCase[uint16]{
			"Bits0And8": {val: 1<<0 | 1<<8, data: []byte{0x03, 0x03, 0x00, 0x80, 0x80}, opts: bsOpts},
			"Zero":      {val: 0, data: []byte{0x03, 0x03, 0x00, 0x00, 0x00}, opts: bsOpts},
		})
		testUnmarshal(t, map[string]testCase[uint16]{
			"Empty":         {data: []byte{0x03, 0x01, 0x00}, val: 0, opts: bsOpts},
			"Short":         {data: []byte{0x03, 0x02, 0x05, 0xA0}, val: 0b101, opts: bsOpts},
			"DirtyPadding":  {data: []byte{0x03, 0x02, 0x07, 0xFF}, val: 1, opts: bsOpts},
			"TrailingZeros": {data: []byte{0x03, 0x0B, 0x07, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x7F}, val: 1, opts: bsOpts},
			"Constructed":   {data: []byte{0x23, 0x08, 0x03, 0x02, 0x00, 0x80, 0x03, 0x02, 0x07, 0x80}, val: 1<<0 | 1<<8, opts: bsOpts},
			"OverflowBit16": {data: []byte{0x03, 0x04, 0x07, 0x00, 0x00, 0x80}, wantErr: new(*ber.StructuralError), opts: bsOpts},
			"OverflowBit64": {data: []byte{0x03, 0x0A, 0x07, 0, 0, 0, 0, 0, 0, 0, 0, 0x80}, wantErr: new(*ber.StructuralError), opts: bsOpts},
			"OverflowSeg":   {data: []byte{0x23, 0x10, 0x03, 0x0A, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03, 0x02, 0x00, 0x00}, wantErr: new(*ber.StructuralError), opts: bsOpts},
		})

		// The size constraint applies to the encoded length, including trailing zero bits.
		size := func(lower, upper int) []asn1.Option {
			return append(slices.Clip(bsOpts), asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: lower, Upper: upper}}))
		}
		testCodec(t, map[string]testCase[uint16]{
			"Size": {val: 1, data: []byte{0x03, 0x03, 0x00, 0x80, 0x00}, opts: size(16, 16)},
		})
		testUnmarshal(t, map[string]testCase[uint16]{
			"SizeOver64":  {data: []byte{0x03, 0x0A, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}, val: 1, opts: size(72, 72)},
			"SizeTooLong": {data: []byte{0x03, 0x03, 0x00, 0x80, 0x00}, wantErr: new(*ber.StructuralError), opts: size(1, 8)},
		})

		// Default value interoperability between BitString and uint16 with NamedNumbers.
		named := &asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 2}},
		}
		seq := &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "flags", Schema: named, Default: asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3}},
				{Name: "bs", Schema: named, Default: uint16(0b101)},
			},
		}
		type S struct {
			Flags uint16
			BS    asn1.BitString
		}
		got, err := ber.Marshal(S{Flags: 0b101, BS: asn1.BitString{Bytes: []byte{0xA0, 0x00}, BitLength: 16}}, asn1.WithSchema(seq), ber.DER)
		if err != nil || !bytes.Equal(got, []byte{0x30, 0x00}) {
			t.Fatalf("Marshal(defaults) = (% X, %v), want 30 00", got, err)
		}
		var dst S
		if err := ber.Unmarshal(got, &dst, asn1.WithSchema(seq), ber.DER); err != nil {
			t.Fatalf("Unmarshal(defaults) error = %v", err)
		}
		if dst.Flags != 0b101 || dst.BS.BitLength != 16 || !bytes.Equal(dst.BS.Bytes, []byte{0xA0, 0x00}) {
			t.Errorf("Unmarshal(defaults) = %+v", dst)
		}
	})
}

//endregion

//region [UNIVERSAL 4] OCTET STRING

type binaryValue struct {
	content int16
}

func (v *binaryValue) MarshalBinary() ([]byte, error) {
	return binary.Append(nil, binary.BigEndian, v.content)
}

func (v *binaryValue) UnmarshalBinary(data []byte) error {
	if len(data) < 2 {
		return errTest
	}
	_, err := binary.Decode(data, binary.BigEndian, &v.content)
	return err
}

type binaryAppenderValue struct {
	data []byte
	err  error
}

func (v binaryAppenderValue) AppendBinary(b []byte) ([]byte, error) {
	if v.err != nil {
		return nil, v.err
	}
	return append(b, v.data...), nil
}

func TestBinaryCodec(t *testing.T) {
	t.Parallel()
	testMarshal(t, map[string]testCase[*binaryValue]{
		"Simple":  {val: &binaryValue{5}, data: []byte{0x04, 0x02, 0x00, 0x05}},
		"Simple2": {val: &binaryValue{1024}, data: []byte{0x04, 0x02, 0x04, 0x00}},
	})
	testUnmarshal(t, map[string]testCase[*binaryValue]{
		"Simple":    {data: []byte{0x04, 0x02, 0x00, 0x05}, val: &binaryValue{5}},
		"ShortData": {data: []byte{0x04, 0x01, 0x00}, wantErr: new(*ber.StructuralError)},
		"Constructed": {data: []byte{0x24, 0x06,
			0x04, 0x01, 0x00,
			0x04, 0x01, 0x05}, val: &binaryValue{5}},
	})
	testCodec(t, map[string]testCase[netip.Addr]{
		"IPv4": {val: netip.MustParseAddr("192.0.2.1"), data: []byte{0x04, 0x04, 192, 0, 2, 1}},
	})
	testMarshal(t, map[string]testCase[binaryAppenderValue]{
		"AppendOnly": {val: binaryAppenderValue{data: []byte{0xDE, 0xAD}}, data: []byte{0x04, 0x02, 0xDE, 0xAD}},
		"AppendLarge": {
			val:  binaryAppenderValue{data: bytes.Repeat([]byte{'a'}, 80)},
			data: append([]byte{0x04, 80}, bytes.Repeat([]byte{'a'}, 80)...),
		},
		"AppendError": {val: binaryAppenderValue{err: errTest}, wantErr: new(*ber.EncodeError)},
	})
	if err := ber.Unmarshal([]byte{0x04, 0x01, 0x00}, new(binaryValue)); !errors.Is(err, errTest) {
		t.Errorf("Unmarshal() error = %v, want the error of UnmarshalBinary", err)
	}
	if _, err := ber.Marshal(binaryAppenderValue{err: errTest}); !errors.Is(err, errTest) {
		t.Errorf("Marshal() error = %v, want the error of AppendBinary", err)
	}
}

func TestBytesCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[[]byte]{
		"ByteSlice": {val: []byte{0x01, 0x02}, data: []byte{0x04, 0x02, 0x01, 0x02}},
	})
	testUnmarshal(t, map[string]testCase[[]byte]{
		"Constructed": {data: []byte{0x24, 0x06,
			0x04, 0x01, 0x01,
			0x04, 0x01, 0x02}, val: []byte{0x01, 0x02}},
	})
	testCodec(t, map[string]testCase[[2]byte]{
		"ByteArray": {val: [2]byte{0x01, 0x02}, data: []byte{0x04, 0x02, 0x01, 0x02}},
	})
	testUnmarshal(t, map[string]testCase[[2]byte]{
		"ShortArray": {data: []byte{0x04, 0x03, 0x01, 0x02, 0x03}, wantErr: new(*ber.StructuralError)},
		"ShortData":  {data: []byte{0x04, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
	})
	octetOpt := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinOctetString})
	testCodec(t, map[string]testCase[string]{
		"String":      {val: "\x00\xffa", data: []byte{0x04, 0x03, 0x00, 0xFF, 'a'}, opts: []asn1.Option{octetOpt}},
		"StringEmpty": {val: "", data: []byte{0x04, 0x00}, opts: []asn1.Option{octetOpt}},
	})
	testUnmarshal(t, map[string]testCase[string]{
		"StringConstructed": {data: []byte{0x24, 0x06,
			0x04, 0x01, 'a',
			0x04, 0x01, 'b'}, val: "ab", opts: []asn1.Option{octetOpt}},
	})
}

func TestBytesCodec_NonNilSlice(t *testing.T) {
	t.Parallel()
	tests := map[string][]byte{
		"Longer":  []byte("XXXXX"),
		"Shorter": []byte("X"),
		"Empty":   {},
	}
	for name, b := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := ber.Unmarshal([]byte{0x04, 0x02, 'a', 'b'}, &b); err != nil {
				t.Fatalf("Unmarshal() returned an unexpected error: %s", err)
			}
			if string(b) != "ab" {
				t.Errorf("Unmarshal() = %q, want %q", b, "ab")
			}
		})
	}
}

//endregion

//region [UNIVERSAL 5] NULL

func TestNullCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.Null]{
		"Null": {val: asn1.Null{}, data: []byte{0x05, 0x00}},
	})
	testUnmarshal(t, map[string]testCase[asn1.Null]{
		"ContentBytes": {data: []byte{0x05, 0x01, 0x01}, wantErr: new(*ber.SyntaxError)},
		"Constructed":  {data: []byte{0x25, 0x00}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 6] OBJECT IDENTIFIER

func TestObjectIdentifierCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.ObjectIdentifier]{
		"Regular": {val: asn1.ObjectIdentifier{1, 2, 840, 113549}, data: []byte{0x06, 0x06, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d}},
		"Minimal": {val: asn1.ObjectIdentifier{1, 2}, data: []byte{0x06, 0x01, 0x2a}},
		"MaxArc":  {val: asn1.ObjectIdentifier{1, 39}, data: []byte{0x06, 0x01, 0x4f}},
		"Joint":   {val: asn1.ObjectIdentifier{2, 999}, data: []byte{0x06, 0x02, 0x88, 0x37}},
	})
	testMarshal(t, map[string]testCase[asn1.ObjectIdentifier]{
		"TooShort":  {val: asn1.ObjectIdentifier{1}, wantErr: new(*ber.EncodeError)},
		"TooLarge1": {val: asn1.ObjectIdentifier{3, 2}, wantErr: new(*ber.EncodeError)},
		"TooLarge2": {val: asn1.ObjectIdentifier{1, 42}, wantErr: new(*ber.EncodeError)},
		"TooLarge3": {val: asn1.ObjectIdentifier{1, 40}, wantErr: new(*ber.EncodeError)},
		"TooLarge4": {val: asn1.ObjectIdentifier{2, math.MaxUint - 10}, wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.ObjectIdentifier]{
		"TooShort":          {data: []byte{0x06, 0x00}, wantErr: new(*ber.SyntaxError)},
		"IncompleteInteger": {data: []byte{0x06, 0x02, 0x86, 0xf7}, wantErr: new(*ber.SyntaxError)},
		"NonMinimal":        {data: []byte{0x06, 0x03, 0x2a, 0x80, 0x01}, wantErr: new(*ber.SyntaxError)},
		"Overflow": {data: []byte{0x06, 0x0c, 0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00},
			wantErr: new(*ber.SyntaxError)}, // assumes 64-bit uint
	})
}

func TestObjectIdentifierCodec_TruncatedInput(t *testing.T) {
	t.Parallel()
	// The input ends before the data value, not within the sub-identifier.
	var got asn1.ObjectIdentifier
	err := ber.Unmarshal([]byte{0x06, 0x03, 0x2a, 0x86}, &got)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Unmarshal() error = %v, want %v", err, io.ErrUnexpectedEOF)
	}
	if _, ok := errors.AsType[*ber.SyntaxError](err); ok {
		t.Errorf("Unmarshal() error = %v, want no SyntaxError", err)
	}
}

//endregion

//region [UNIVERSAL 9] REAL

func TestFloatCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[float64]{
		"Regular":           {val: 10, data: []byte{0x09, 0x03, 0x80, 0x01, 0x05}},
		"Fractional":        {val: 0.15625, data: []byte{0x09, 0x03, 0x80, 0xFB, 0x05}},
		"PosZero":           {val: 0, data: []byte{0x09, 0x00}},
		"PosInf":            {val: math.Inf(1), data: []byte{0x09, 0x01, 0x40}},
		"NegInf":            {val: math.Inf(-1), data: []byte{0x09, 0x01, 0x41}},
		"NegZero":           {val: math.Copysign(0, -1), data: []byte{0x09, 0x01, 0x43}},
		"SmallestSubnormal": {val: math.SmallestNonzeroFloat64, data: []byte{0x09, 0x04, 0x81, 0xFB, 0xCE, 0x01}},
		"LargestSubnormal": {val: math.Float64frombits(1<<52 - 1),
			data: []byte{0x09, 0x0A, 0x81, 0xFB, 0xCE, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
	})
	testMarshal(t, map[string]testCase[float64]{
		"NaN": {data: []byte{0x09, 0x01, 0x42}, val: math.NaN()},
	})
	testUnmarshal(t, map[string]testCase[float64]{
		"NonMinimal":        {data: []byte{0x09, 0x03, 0x80, 0x00, 0x0A}, val: 10},
		"DecimalNR1":        {data: append([]byte{0x09, 0x07, 0x01}, []byte("   -57")...), val: -57},
		"DecimalNR1Invalid": {data: append([]byte{0x09, 0x09, 0x01}, []byte("   -57.5")...), wantErr: new(*ber.SyntaxError)},
		"DecimalNR2":        {data: append([]byte{0x09, 0x06, 0x02}, []byte("+57.5")...), val: 57.5},
		"DecimalNR2Invalid": {data: append([]byte{0x09, 0x08, 0x02}, []byte("+57.5e2")...), wantErr: new(*ber.SyntaxError)},
		"DecimalNR3":        {data: append([]byte{0x09, 0x06, 0x03}, []byte("2.5e2")...), val: 2.5e2},
		"DecimalNR3Invalid": {data: append([]byte{0x09, 0x06, 0x03}, []byte("2.5e0")...), wantErr: new(*ber.SyntaxError)},
		"DecimalNR3Zero":    {data: append([]byte{0x09, 0x05, 0x03}, []byte("0e+0")...), wantErr: new(*ber.SyntaxError)},
		"DecimalZero":       {data: append([]byte{0x09, 0x02, 0x01}, []byte("0")...), wantErr: new(*ber.SyntaxError)},
		"DecimalPosZero":    {data: append([]byte{0x09, 0x03, 0x01}, []byte("+0")...), wantErr: new(*ber.SyntaxError)},
		"DecimalNegZero":    {data: append([]byte{0x09, 0x03, 0x01}, []byte("-0")...), wantErr: new(*ber.SyntaxError)},
		"DecimalUnderflow":  {data: append([]byte{0x09, 0x07, 0x03}, []byte("1E-400")...), val: 0},
		"DecimalOverflow":   {data: append([]byte{0x09, 0x07, 0x03}, []byte("1E+400")...), wantErr: new(*ber.StructuralError)},
		"TooShort":          {data: []byte{0x09, 0x01, 0x81}, wantErr: new(*ber.SyntaxError)},
		"LongExponentForm":  {data: []byte{0x09, 0x04, 0x83, 0x01, 0x01, 0x05}, val: 10},
		// base 16, exponent 2^62
		"ExponentOverflow": {data: []byte{0x09, 0x0b, 0xa3, 0x08, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, wantErr: new(*ber.StructuralError)},
		"ExponentSizeZero": {data: []byte{0x09, 0x03, 0x83, 0x00, 0x05}, wantErr: new(*ber.SyntaxError)},
		// 2^-1075 is half of the smallest subnormal number, rounds to even
		"Underflow": {data: []byte{0x09, 0x04, 0x81, 0xFB, 0xCD, 0x01}, val: 0},
		// 3 × 2^-1076 rounds up to the smallest subnormal number
		"UnderflowRoundUp": {data: []byte{0x09, 0x04, 0x81, 0xFB, 0xCC, 0x03}, val: math.SmallestNonzeroFloat64},
		// 3 × 2^-1075 rounds to even
		"SubnormalRoundEven": {data: []byte{0x09, 0x04, 0x81, 0xFB, 0xCD, 0x03}, val: 2 * math.SmallestNonzeroFloat64},
		"Overflow":           {data: []byte{0x09, 0x04, 0x81, 0x04, 0x00, 0x01}, wantErr: new(*ber.StructuralError)},
		// (2^53-1) × 2^971 is the largest float64, 2^53 × 2^971 overflows
		"Max":           {data: []byte{0x09, 0x0A, 0x81, 0x03, 0xCB, 0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, val: math.MaxFloat64},
		"RoundOverflow": {data: []byte{0x09, 0x0A, 0x81, 0x03, 0xCA, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, wantErr: new(*ber.StructuralError)},
		// mantissa 2^64 in 9 octets
		"LongMantissa": {data: []byte{0x09, 0x0B, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, val: 0x1p64},
		// mantissa 2^64+16 needs more than 53 bits
		"LongMantissaRound": {data: []byte{0x09, 0x0B, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10}, val: 0x1p64},
		// mantissa 2^64+2^11 is exactly between two float64 values
		"LongMantissaTie": {data: []byte{0x09, 0x0B, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00}, val: 0x1p64},
		// mantissa 2^64+2^11+1, the last octet makes the value larger than the tie
		"LongMantissaSticky": {data: []byte{0x09, 0x0B, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x01}, val: 0x1p64 + 0x1p12},
		// mantissa 2^53+1 rounds to even, 2^53+3 rounds up
		"RoundEven": {data: []byte{0x09, 0x09, 0x80, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, val: 0x1p53},
		"RoundUp":   {data: []byte{0x09, 0x09, 0x80, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03}, val: 0x1p53 + 4},
	})
	testUnmarshal(t, map[string]testCase[float32]{
		"BinaryOverflow":  {data: []byte{0x09, 0x04, 0x81, 0x01, 0x00, 0x01}, wantErr: new(*ber.StructuralError)},
		"DecimalOverflow": {data: append([]byte{0x09, 0x07, 0x03}, []byte("1E+300")...), wantErr: new(*ber.StructuralError)},
		"Underflow":       {data: append([]byte{0x09, 0x07, 0x03}, []byte("1E-300")...), val: 0},
		// (2^24+1) × 2^30 + 1 is larger than the tie 2^24+1. A float64 cannot
		// hold the value, so rounding through float64 gives 2^24.
		"BinaryRound":  {data: []byte{0x09, 0x09, 0x80, 0xE2, 0x40, 0x00, 0x00, 0x40, 0x00, 0x00, 0x01}, val: 0x1p24 + 2},
		"DecimalRound": {data: append([]byte{0x09, 0x13, 0x02}, []byte("16777217.000000001")...), val: 0x1p24 + 2},
	})
}

func TestFloatCodec_RoundTrip(t *testing.T) {
	t.Parallel()
	n := 100_000
	if testing.Short() {
		n = 1_000
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range n {
		want := math.Float64frombits(r.Uint64())
		if math.IsNaN(want) {
			continue
		}
		data, err := ber.Marshal(want)
		if err != nil {
			t.Fatalf("Marshal(%v) returned an unexpected error: %s", want, err)
		}
		var got float64
		if err = ber.Unmarshal(data, &got); err != nil {
			t.Fatalf("Unmarshal(% x) returned an unexpected error: %s", data, err)
		}
		if math.Float64bits(got) != math.Float64bits(want) {
			t.Fatalf("Unmarshal(Marshal(%v)) = %v", want, got)
		}
	}
}

func TestFloatCodec_Rounding(t *testing.T) {
	t.Parallel()
	n := 100_000
	if testing.Short() {
		n = 1_000
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range n {
		mant := make([]byte, 1+r.IntN(12))
		for i := range mant {
			mant[i] = byte(r.Uint32())
		}
		mant[0] |= 1 // the mantissa must not be zero
		exp := r.IntN(2400) - 1250
		neg := r.IntN(2) == 1

		b := byte(0x80)
		if neg {
			b |= 0x40
		}
		data := []byte{b}
		if exp >= -128 && exp < 128 {
			data = append(data, byte(exp))
		} else {
			data[0] |= 0x01 // two exponent octets
			data = append(data, byte(exp>>8), byte(exp))
		}
		data = append(data, mant...)
		data = append([]byte{0x09, byte(len(data))}, data...)

		x := new(big.Float).SetMantExp(new(big.Float).SetInt(new(big.Int).SetBytes(mant)), exp)
		if neg {
			x.Neg(x)
		}

		want64, _ := x.Float64()
		var got64 float64
		err := ber.Unmarshal(data, &got64)
		if math.IsInf(want64, 0) {
			if _, ok := errors.AsType[*ber.StructuralError](err); !ok {
				t.Fatalf("Unmarshal(% X) into float64 error = %v, want StructuralError", data, err)
			}
		} else if err != nil || math.Float64bits(got64) != math.Float64bits(want64) {
			t.Fatalf("Unmarshal(% X) into float64 = %v, %v, want %v", data, got64, err, want64)
		}

		want32, _ := x.Float32()
		var got32 float32
		err = ber.Unmarshal(data, &got32)
		if math.IsInf(float64(want32), 0) {
			if _, ok := errors.AsType[*ber.StructuralError](err); !ok {
				t.Fatalf("Unmarshal(% X) into float32 error = %v, want StructuralError", data, err)
			}
		} else if err != nil || math.Float32bits(got32) != math.Float32bits(want32) {
			t.Fatalf("Unmarshal(% X) into float32 = %v, %v, want %v", data, got32, err, want32)
		}
	}
}

func TestBigFloatCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[*big.Float]{
		"Regular":    {val: big.NewFloat(10), data: []byte{0x09, 0x03, 0x80, 0x01, 0x05}},
		"Fractional": {val: big.NewFloat(0.15625), data: []byte{0x09, 0x03, 0x80, 0xFB, 0x05}},
		"PosZero":    {val: big.NewFloat(0), data: []byte{0x09, 0x00}},
		"PosInf":     {val: big.NewFloat(math.Inf(1)), data: []byte{0x09, 0x01, 0x40}},
		"NegInf":     {val: big.NewFloat(math.Inf(-1)), data: []byte{0x09, 0x01, 0x41}},
		"NegZero":    {val: big.NewFloat(math.Copysign(0, -1)), data: []byte{0x09, 0x01, 0x43}},
		// The exponent 2^24 needs 4 octets, so the second octet holds their number.
		"LongExponent": {val: new(big.Float).SetMantExp(big.NewFloat(1), 1<<24),
			data: []byte{0x09, 0x07, 0x83, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01}},
	})
	testUnmarshal(t, map[string]testCase[*big.Float]{
		"DecimalNR1":        {data: append([]byte{0x09, 0x07, 0x01}, []byte("   -57")...), val: big.NewFloat(-57)},
		"DecimalNR1Invalid": {data: append([]byte{0x09, 0x09, 0x01}, []byte("   -57.5")...), wantErr: new(*ber.SyntaxError)},
		"DecimalNR2":        {data: append([]byte{0x09, 0x06, 0x02}, []byte("+57.5")...), val: big.NewFloat(57.5)},
		"DecimalNR2Invalid": {data: append([]byte{0x09, 0x08, 0x02}, []byte("+57.5e2")...), wantErr: new(*ber.SyntaxError)},
		"DecimalNR3":        {data: append([]byte{0x09, 0x06, 0x03}, []byte("2.5e2")...), val: big.NewFloat(2.5e2)},
		"DecimalNR3Invalid": {data: append([]byte{0x09, 0x06, 0x03}, []byte("2.5e0")...), wantErr: new(*ber.SyntaxError)},
		"DecimalNR3Zero":    {data: append([]byte{0x09, 0x05, 0x03}, []byte("0e+0")...), wantErr: new(*ber.SyntaxError)},
		"TooShort":          {data: []byte{0x09, 0x01, 0x81}, wantErr: new(*ber.SyntaxError)},
		"NaN":               {data: []byte{0x09, 0x01, 0x42}, wantErr: new(*ber.StructuralError)},
		// exponent 2^32
		"ExponentTooLarge": {data: []byte{0x09, 0x08, 0x83, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01}, wantErr: new(*ber.StructuralError)},
		// base 16, exponent 2^62
		"ExponentOverflow": {data: []byte{0x09, 0x0b, 0xa3, 0x08, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, wantErr: new(*ber.StructuralError)},
		"DecimalOverflow":  {data: append([]byte{0x09, 0x0F, 0x03}, []byte("1E+99999999999")...), wantErr: new(*ber.StructuralError)},
	})
}

//endregion

//region [UNIVERSAL 10] ENUMERATED

// testEnum is a type for testing the ENUMERATED ASN.1 type.
type testEnum int

func (t testEnum) ASN1Validate() error {
	if t <= -10 || t >= 10 {
		return errors.New("enum out of range")
	}
	return nil
}

func TestEnumeratedCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[testEnum]{
		"Zero":     {val: testEnum(0), data: []byte{0x0A, 0x01, 0x00}},
		"Positive": {val: testEnum(5), data: []byte{0x0A, 0x01, 0x05}},
		"Negative": {val: testEnum(-2), data: []byte{0x0A, 0x01, 0xFE}},
	})
	testMarshal(t, map[string]testCase[testEnum]{
		"Invalid": {val: testEnum(-258), wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[testEnum]{
		"Integer": {data: []byte{0x02, 0x01, 0x05}, wantErr: new(*ber.StructuralError)},
		"Invalid": {data: []byte{0x0A, 0x01, 0x0B}, wantErr: new(*ber.StructuralError)},
	})
}

//endregion

//region [UNIVERSAL 12] UTF8String

func TestUTF8StringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.UTF8String]{
		"Simple":        {val: "Hello", data: []byte{0x0C, 0x05, 0x48, 0x65, 0x6C, 0x6C, 0x6F}},
		"MultiByteRune": {val: "Ä", data: []byte{0x0C, 0x02, 0xC3, 0x84}},
	})
	testMarshal(t, map[string]testCase[asn1.UTF8String]{
		"Invalid": {val: "\xc3\x28", wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.UTF8String]{
		"Constructed": {data: []byte{0x2C, 0x09,
			0x04, 0x02, 0x48, 0x65,
			0x04, 0x03, 0x6C, 0x6C, 0x6F}, val: "Hello"},
		"ConstructedSplitCharacter": {data: []byte{0x2C, 0x06,
			0x04, 0x01, 0xC3,
			0x04, 0x01, 0x84}, val: "Ä"},
		"Invalid": {data: []byte{0x0C, 0x02, 0xc3, 0x28}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 13] RELATIVE-OID

func TestRelativeOIDCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.RelativeOID]{
		"Simple": {val: asn1.RelativeOID{8571, 3, 2}, data: []byte{0x0D, 0x04, 0xC2, 0x7B, 0x03, 0x02}},
		"Single": {val: asn1.RelativeOID{5}, data: []byte{0x0D, 0x01, 0x05}},
	})
	testMarshal(t, map[string]testCase[asn1.RelativeOID]{
		"Empty": {val: asn1.RelativeOID{}, wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.RelativeOID]{
		"Empty":             {data: []byte{0x0D, 0x00}, wantErr: new(*ber.SyntaxError)},
		"IncompleteInteger": {data: []byte{0x0D, 0x02, 0x86, 0xf7}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 14] TIME

func TestTimeCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.Time]{
		"Simple":        {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 200000000, time.UTC)), data: timeData("2014-03-12T13:31:42.2Z", 0x0E)},
		"LocalTime":     {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 0, asn1.LocalTime)), data: timeData("2014-03-12T13:31:42", 0x0E)},
		"Offset":        {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 0, time.FixedZone("", -(5*3600+30*60)))), data: timeData("2014-03-12T13:31:42-05:30", 0x0E)},
		"Proleptic":     {val: asn1.Time(time.Date(1000, 1, 2, 3, 4, 5, 0, time.UTC)), data: timeData("1000-01-02T03:04:05Z", 0x0E)},
		"NegativeYear":  {val: asn1.Time(time.Date(-5, 1, 2, 3, 4, 5, 0, time.UTC)), data: timeData("-0005-01-02T03:04:05Z", 0x0E)},
		"LargeYear":     {val: asn1.Time(time.Date(12345, 1, 2, 3, 4, 5, 0, time.UTC)), data: timeData("+12345-01-02T03:04:05Z", 0x0E)},
		"NegativeLarge": {val: asn1.Time(time.Date(-12345, 1, 2, 3, 4, 5, 0, time.UTC)), data: timeData("-12345-01-02T03:04:05Z", 0x0E)},
	})
	testMarshal(t, map[string]testCase[asn1.Time]{
		"TimeLocal":     {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 0, time.Local)), data: timeData("2014-03-12T13:31:42", 0x0E)},
		"SecondsOffset": {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 0, time.FixedZone("", 20))), wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.Time]{
		"Date":           {data: timeData("2014-03-12", 0x0E), val: asn1.Time(time.Date(2014, 3, 12, 0, 0, 0, 0, asn1.LocalTime))},
		"LargeDate":      {data: timeData("+11985-04-12", 0x0E), val: asn1.Time(time.Date(11985, 4, 12, 0, 0, 0, 0, asn1.LocalTime))},
		"OrdinalDate":    {data: timeData("1985-102", 0x0E), val: asn1.Time(time.Date(1985, 4, 12, 0, 0, 0, 0, asn1.LocalTime))},
		"WeekDate":       {data: timeData("1985-W15-5", 0x0E), val: asn1.Time(time.Date(1985, 4, 12, 0, 0, 0, 0, asn1.LocalTime))},
		"WeekDateYear":   {data: timeData("1986-W01-2T10Z", 0x0E), val: asn1.Time(time.Date(1985, 12, 31, 10, 0, 0, 0, time.UTC))},
		"Hours":          {data: timeData("1985-04-12T10Z", 0x0E), val: asn1.Time(time.Date(1985, 4, 12, 10, 0, 0, 0, time.UTC))},
		"HourFraction":   {data: timeData("1985-04-12T10.5Z", 0x0E), val: asn1.Time(time.Date(1985, 4, 12, 10, 30, 0, 0, time.UTC))},
		"MinuteFraction": {data: timeData("1985-04-12T10:30,25Z", 0x0E), val: asn1.Time(time.Date(1985, 4, 12, 10, 30, 15, 0, time.UTC))},
		"OffsetHours":    {data: timeData("1985-04-12T10:30:00+05", 0x0E), val: asn1.Time(time.Date(1985, 4, 12, 10, 30, 0, 0, time.FixedZone("", 5*3600)))},
		"EndOfDay":       {data: timeData("1985-04-12T24:00:00Z", 0x0E), val: asn1.Time(time.Date(1985, 4, 13, 0, 0, 0, 0, time.UTC))},

		"BasicFormat":      {data: timeData("20140312T133142.2+0500", 0x0E), wantErr: new(*ber.SyntaxError)},
		"MixedFormat":      {data: timeData("20140312T13:31:42.2+05:00", 0x0E), wantErr: new(*ber.SyntaxError)},
		"Invalid":          {data: timeData("2014-AB-CD", 0x0E), wantErr: new(*ber.SyntaxError)},
		"InvalidDay":       {data: timeData("2014-02-30", 0x0E), wantErr: new(*ber.SyntaxError)},
		"PlusFourDigits":   {data: timeData("+1985-04-12", 0x0E), wantErr: new(*ber.SyntaxError)},
		"LargeWithoutSign": {data: timeData("11985-04-12", 0x0E), wantErr: new(*ber.SyntaxError)},
		"LargeLeadingZero": {data: timeData("+01985-04-12", 0x0E), wantErr: new(*ber.SyntaxError)},
		"NegativeZero":     {data: timeData("-0000-01-01", 0x0E), wantErr: new(*ber.SyntaxError)},
		"OrdinalTooLarge":  {data: timeData("1985-366", 0x0E), wantErr: new(*ber.SyntaxError)},
		"WeekTooLarge":     {data: timeData("1985-W53-1", 0x0E), wantErr: new(*ber.SyntaxError)},
		"TimeOnly":         {data: timeData("10:30:00", 0x0E), wantErr: new(*ber.SyntaxError)},
		"InvalidHour":      {data: timeData("1985-04-12T25:00Z", 0x0E), wantErr: new(*ber.SyntaxError)},
		"AfterEndOfDay":    {data: timeData("1985-04-12T24:00:01Z", 0x0E), wantErr: new(*ber.SyntaxError)},
		"InvalidOffset":    {data: timeData("1985-04-12T10:30+0500", 0x0E), wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 17] SET

func TestSetCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.SetOf[int]]{
		"Empty": {val: asn1.SetOf[int]{}, data: []byte{0x31, 0x00}},
		"Single": {val: asn1.SetOf[int]{2}, data: []byte{0x31, 0x03,
			0x02, 0x01, 0x02}},
		"Order": {val: asn1.SetOf[int]{4, 2}, data: []byte{0x31, 0x06,
			0x02, 0x01, 0x04,
			0x02, 0x01, 0x02}},
		"Duplicates": {val: asn1.SetOf[int]{2, 2}, data: []byte{0x31, 0x06,
			0x02, 0x01, 0x02,
			0x02, 0x01, 0x02}},
	})
	testMarshal(t, map[string]testCase[asn1.SetOf[int]]{
		"Nil": {val: nil, data: []byte{0x31, 0x00}},
	})
	testUnmarshal(t, map[string]testCase[asn1.SetOf[int]]{
		"SequenceTag": {data: []byte{0x30, 0x03, 0x02, 0x01, 0x02}, wantErr: new(*ber.StructuralError)},
	})
}

//endregion

//region [UNIVERSAL 18] NumericString

func TestNumericStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.NumericString]{
		"Simple": {val: "12345", data: []byte{0x12, 0x05, 0x31, 0x32, 0x33, 0x34, 0x35}},
		"Space":  {val: "123 56", data: []byte{0x12, 0x06, 0x31, 0x32, 0x33, 0x20, 0x35, 0x36}},
	})
	testMarshal(t, map[string]testCase[asn1.NumericString]{
		"Invalid": {val: "Hello", wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.NumericString]{
		"Constructed": {data: []byte{0x32, 0x0A,
			0x04, 0x03, 0x31, 0x32, 0x33,
			0x04, 0x03, 0x34, 0x35, 0x36}, val: "123456"},
		"Invalid": {data: []byte{0x12, 0x02, 0xC2, 0x7B}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 19] PrintableString

func TestPrintableStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.PrintableString]{
		"Simple": {val: "Hello World", data: []byte{0x13, 0x0B, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20, 0x57, 0x6F, 0x72, 0x6C, 0x64}},
		"Mixed":  {val: "123 (ABC)", data: []byte{0x13, 0x09, 0x31, 0x32, 0x33, 0x20, 0x28, 0x41, 0x42, 0x43, 0x29}},
	})
	testMarshal(t, map[string]testCase[asn1.PrintableString]{
		"Invalid": {val: "foo@bar", wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.PrintableString]{
		"Constructed": {data: []byte{0x33, 0x0F,
			0x04, 0x06, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20,
			0x04, 0x05, 0x57, 0x6F, 0x72, 0x6C, 0x64}, val: "Hello World"},
		"Invalid": {data: []byte{0x13, 0x01, 0x40}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 22] IA5String

func TestIA5StringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.IA5String]{
		"Simple":  {val: "Hello World", data: []byte{0x16, 0x0B, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20, 0x57, 0x6F, 0x72, 0x6C, 0x64}},
		"Mixed":   {val: "123 (ABC)", data: []byte{0x16, 0x09, 0x31, 0x32, 0x33, 0x20, 0x28, 0x41, 0x42, 0x43, 0x29}},
		"Special": {val: "foo@bar!", data: []byte{0x16, 0x08, 0x66, 0x6F, 0x6F, 0x40, 0x62, 0x61, 0x72, 0x21}},
	})
	testMarshal(t, map[string]testCase[asn1.IA5String]{
		"Invalid": {val: "Hällo", wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.IA5String]{
		"Constructed": {data: []byte{0x36, 0x0F,
			0x04, 0x06, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20,
			0x04, 0x05, 0x57, 0x6F, 0x72, 0x6C, 0x64}, val: "Hello World"},
		"Invalid": {data: []byte{0x16, 0x01, 0x85}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 23] UTCTime

func TestUTCTimeCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.UTCTime]{
		"Pre2000":  {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.UTC)), data: []byte{0x17, 0x0D, 0x39, 0x36, 0x30, 0x34, 0x31, 0x35, 0x32, 0x30, 0x33, 0x30, 0x30, 0x30, 0x5A}},
		"Post2000": {val: asn1.UTCTime(time.Date(2045, 04, 15, 20, 30, 0, 0, time.UTC)), data: []byte{0x17, 0x0D, 0x34, 0x35, 0x30, 0x34, 0x31, 0x35, 0x32, 0x30, 0x33, 0x30, 0x30, 0x30, 0x5A}},
		"Offset":   {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.FixedZone("", -(5*3600+30*60)))), data: timeData("960415203000-0530", 0x17)},
	})
	testMarshal(t, map[string]testCase[asn1.UTCTime]{
		"SecondsOffset": {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.FixedZone("", 20))), wantErr: new(*ber.EncodeError)},
		"LocalTime":     {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, asn1.LocalTime)), wantErr: new(*ber.EncodeError)},
		"Fraction":      {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 1, time.UTC)), wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.UTCTime]{
		"NoSeconds": {data: append([]byte{0x17, 0x0B}, []byte("9604152030Z")...), val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.UTC))},
		"Constructed": {data: []byte{0x37, 0x0F, // 9604152 + 030Z
			0x04, 0x07, 0x39, 0x36, 0x30, 0x34, 0x31, 0x35, 0x32,
			0x04, 0x04, 0x30, 0x33, 0x30, 0x5A}, val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.UTC))},

		"Invalid":          {data: append([]byte{0x17, 0x09}, []byte("96041030Z")...), wantErr: new(*ber.SyntaxError)},
		"BeginsWithLetter": {data: append([]byte{0x17, 0x0B}, []byte("F205041030Z")...), wantErr: new(*ber.SyntaxError)},
		"LocalTime":        {data: timeData("9604152030", 0x17), wantErr: new(*ber.SyntaxError)},
		"OffsetHours":      {data: timeData("9604152030+05", 0x17), wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 24] GeneralizedTime

func TestGeneralizedTimeCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.GeneralizedTime]{
		"Simple": {val: asn1.GeneralizedTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.UTC)), data: append([]byte{0x18, 0x0F}, []byte("19960415203000Z")...)},
		// Examples from Rec. ITU-T X.680, section 46.3.
		"LocalTime": {val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, asn1.LocalTime)), data: timeData("19851106210627.3", 0x18)},
		"UTC":       {val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.UTC)), data: timeData("19851106210627.3Z", 0x18)},
		"Offset":    {val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.FixedZone("", -5*3600))), data: timeData("19851106210627.3-0500", 0x18)},
	})
	testMarshal(t, map[string]testCase[asn1.GeneralizedTime]{
		"TimeLocal":     {val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.Local)), data: timeData("19851106210627.3", 0x18)},
		"SecondsOffset": {val: asn1.GeneralizedTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.FixedZone("", 20))), wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.GeneralizedTime]{
		"PartialMinutes": {data: append([]byte{0x18, 0x10}, []byte("198511062106.456")...), val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 360000000, asn1.LocalTime))},
		"PartialHours":   {data: append([]byte{0x18, 0x15}, []byte("1985110621.14159-0800")...), val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 8, 29, 724000000, time.FixedZone("", -8*3600)))},
		"OffsetHours":    {data: timeData("19851106210627.3-05", 0x18), val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.FixedZone("", -5*3600)))},
		"OffsetMinutes":  {data: timeData("19851106210627-0530", 0x18), val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 0, time.FixedZone("", -(5*3600+30*60))))},
		"Constructed": {data: []byte{0x38, 0x19,
			0x04, 0x0A, 0x31, 0x39, 0x38, 0x38, 0x30, 0x34, 0x31, 0x35, 0x32, 0x30, // 19880415203000.0-0600
			0x04, 0x0B, 0x33, 0x30, 0x30, 0x30, 0x2E, 0x30, 0x2D, 0x30, 0x36, 0x30, 0x30}, val: asn1.GeneralizedTime(time.Date(1988, 04, 15, 20, 30, 0, 0, time.FixedZone("", -6*60*60)))},

		"EndOfDay":      {data: timeData("19851106240000Z", 0x18), wantErr: new(*ber.SyntaxError)},
		"OddDigits":     {data: timeData("1985110621062Z", 0x18), wantErr: new(*ber.SyntaxError)},
		"InvalidOffset": {data: timeData("19851106210627-05:30", 0x18), wantErr: new(*ber.SyntaxError)},
		"YearZero":      {data: timeData("00000101000000Z", 0x18), wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 26] VisibleString

func TestVisibleStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.VisibleString]{
		"Simple": {val: "FTAM PCI", data: []byte{0x1A, 0x08, 0x46, 0x54, 0x41, 0x4D, 0x20, 0x50, 0x43, 0x49}},
	})
	testMarshal(t, map[string]testCase[asn1.VisibleString]{
		"NonVisible": {val: "Hello\nWorld", wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.VisibleString]{
		"Constructed": {data: []byte{0x3A, 0x0C,
			0x04, 0x05, 0x46, 0x54, 0x41, 0x4D, 0x20,
			0x04, 0x03, 0x50, 0x43, 0x49}, val: "FTAM PCI"},
		"NonVisible": {data: []byte{0x1A, 0x08, 0x46, 0x54, 0x41, 0x4D, 0x09, 0x50, 0x43, 0x49}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 28] UniversalString

func TestUniversalStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.UniversalString]{
		"SingleRune": {val: "\U000102C8", data: []byte{0x1C, 0x04, 0x00, 0x01, 0x02, 0xC8}},
	})
	testUnmarshal(t, map[string]testCase[asn1.UniversalString]{
		"Constructed": {data: []byte{0x3C, 0x0C,
			0x04, 0x04, 0x00, 0x01, 0x02, 0xC8,
			0x04, 0x04, 0x00, 0x01, 0x02, 0xC8}, val: "\U000102C8\U000102C8"},
		"ConstructedSplitCharacter": {data: []byte{0x3C, 0x08,
			0x04, 0x02, 0x00, 0x01,
			0x04, 0x02, 0x02, 0xC8}, val: asn1.UniversalString(rune(0x102C8))},
	})
}

//endregion

//region [UNIVERSAL 30] BMPString

func TestBMPStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.BMPString]{
		"SingleRune": {val: "\u0391", data: []byte{0x1E, 0x02, 0x03, 0x91}},
	})
	testMarshal(t, map[string]testCase[asn1.BMPString]{
		"NonCharacter": {val: "\uFFFE", wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.BMPString]{
		"Constructed": {data: []byte{0x3E, 0x08,
			0x04, 0x02, 0x03, 0x91,
			0x04, 0x02, 0x03, 0x91}, val: "\u0391\u0391"},
		"ConstructedSplitCharacter": {data: []byte{0x3E, 0x06,
			0x04, 0x01, 0x03,
			0x04, 0x01, 0x91}, val: asn1.BMPString(rune(0x0391))},
		"Surrogate":    {data: []byte{0x1E, 0x02, 0xD8, 0x00}, wantErr: new(*ber.SyntaxError)},
		"NonCharacter": {data: []byte{0x1E, 0x02, 0xFF, 0xFE}, wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 31] DATE

func TestDateCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.Date]{
		"Simple": {val: asn1.Date(time.Date(2014, 5, 23, 0, 0, 0, 0, asn1.LocalTime)), data: timeData("20140523", 0x1F, 0x1F)},
	})
	testMarshal(t, map[string]testCase[asn1.Date]{
		"IgnoreLocation": {val: asn1.Date(time.Date(2014, 5, 23, 0, 0, 0, 0, time.FixedZone("", 3600))), data: timeData("20140523", 0x1F, 0x1F)},
		"WithTime":       {val: asn1.Date(time.Date(2014, 5, 23, 5, 2, 1, 5, time.UTC)), wantErr: new(*ber.EncodeError)},
		"Proleptic":      {val: asn1.Date(time.Date(1500, 5, 23, 0, 0, 0, 0, asn1.LocalTime)), wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.Date]{
		"Extended":   {data: timeData("2014-05-23", 0x1F, 0x1F), wantErr: new(*ber.SyntaxError)},
		"Proleptic":  {data: timeData("15000523", 0x1F, 0x1F), wantErr: new(*ber.SyntaxError)},
		"InvalidDay": {data: timeData("20140231", 0x1F, 0x1F), wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 32] TIME-OF-DAY

func TestTimeOfDayCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.TimeOfDay]{
		"Simple": {val: asn1.TimeOfDay(time.Date(1, 1, 1, 15, 12, 3, 0, asn1.LocalTime)), data: timeData("151203", 0x1F, 0x20)},
	})
	testMarshal(t, map[string]testCase[asn1.TimeOfDay]{
		"IgnoreLocation": {val: asn1.TimeOfDay(time.Date(1, 1, 1, 15, 12, 3, 0, time.UTC)), data: timeData("151203", 0x1F, 0x20)},
		"IgnoreDate":     {val: asn1.TimeOfDay(time.Date(2015, 5, 12, 15, 12, 3, 0, asn1.LocalTime)), wantErr: new(*ber.EncodeError)},
		"Fraction":       {val: asn1.TimeOfDay(time.Date(1, 1, 1, 15, 12, 3, 5, asn1.LocalTime)), wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.TimeOfDay]{
		"Extended":       {data: timeData("15:12:03", 0x1F, 0x20), wantErr: new(*ber.SyntaxError)},
		"EndOfDay":       {data: timeData("240000", 0x1F, 0x20), wantErr: new(*ber.SyntaxError)},
		"Fraction":       {data: timeData("151203.5", 0x1F, 0x20), wantErr: new(*ber.SyntaxError)},
		"MinuteFraction": {data: timeData("1512.5", 0x1F, 0x20), wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 33] DATE-TIME

func TestDateTimeCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.DateTime]{
		"Simple": {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 0, asn1.LocalTime)), data: timeData("20190829151203", 0x1F, 0x21)},
	})
	testMarshal(t, map[string]testCase[asn1.DateTime]{
		"IgnoreLocation": {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 0, time.FixedZone("", 3600))), data: timeData("20190829151203", 0x1F, 0x21)},
		"TimeLocal":      {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 0, time.Local)), data: timeData("20190829151203", 0x1F, 0x21)},
		"Fraction":       {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 5, asn1.LocalTime)), wantErr: new(*ber.EncodeError)},
		"Proleptic":      {val: asn1.DateTime(time.Date(1500, 8, 29, 15, 12, 3, 0, asn1.LocalTime)), wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.DateTime]{
		"EndOfDay": {data: timeData("20190829240000", 0x1F, 0x21), val: asn1.DateTime(time.Date(2019, 8, 30, 0, 0, 0, 0, asn1.LocalTime))},

		"Extended":       {data: timeData("2019-08-29T15:12:03", 0x1F, 0x21), wantErr: new(*ber.SyntaxError)},
		"WithT":          {data: timeData("20190829T151203", 0x1F, 0x21), wantErr: new(*ber.SyntaxError)},
		"AfterEndOfDay":  {data: timeData("20190829240001", 0x1F, 0x21), wantErr: new(*ber.SyntaxError)},
		"InvalidMinutes": {data: timeData("20190829156003", 0x1F, 0x21), wantErr: new(*ber.SyntaxError)},
		"MinuteFraction": {data: timeData("201908291512.5", 0x1F, 0x21), wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region [UNIVERSAL 34] DURATION

func TestDurationCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.Duration]{
		"Zero":           {val: asn1.Duration(0), data: timeData("T0S", 0x1F, 0x22)},
		"Hour":           {val: asn1.Duration(time.Hour), data: timeData("T1H", 0x1F, 0x22)},
		"Minute":         {val: asn1.Duration(time.Minute), data: timeData("T1M", 0x1F, 0x22)},
		"Second":         {val: asn1.Duration(time.Second), data: timeData("T1S", 0x1F, 0x22)},
		"Mixed":          {val: asn1.Duration(2*time.Hour + 12*time.Minute + 5*time.Second), data: timeData("T2H12M5S", 0x1F, 0x22)},
		"PartialSeconds": {val: asn1.Duration(2*time.Hour + 15*time.Second + 15*time.Millisecond), data: timeData("T2H15.015S", 0x1F, 0x22)},
		"MaxDuration":    {val: asn1.Duration(math.MaxInt64), data: timeData("T2562047H47M16.854775807S", 0x1F, 0x22)},
	})
	testMarshal(t, map[string]testCase[asn1.Duration]{
		"Negative": {val: asn1.Duration(-time.Hour), wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[asn1.Duration]{
		"UnitOverflow": {data: timeData("T2H62M120S", 0x1F, 0x22), val: asn1.Duration(2*time.Hour + 62*time.Minute + 120*time.Second)},
		"Comma":        {data: timeData("T1,5S", 0x1F, 0x22), val: asn1.Duration(1500 * time.Millisecond)},
		"HourFraction": {data: timeData("T0.5H", 0x1F, 0x22), val: asn1.Duration(30 * time.Minute)},

		// Only the digits below one nanosecond of the total are discarded.
		"LongHourFraction":   {data: timeData("T0.000000000009H", 0x1F, 0x22), val: asn1.Duration(32)},
		"LongMinuteFraction": {data: timeData("T0.00000000009M", 0x1F, 0x22), val: asn1.Duration(5)},

		"WithP":          {data: timeData("PT1H", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"Negative":       {data: timeData("-T1H", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"ComponentSign":  {data: timeData("T2H-32M18S", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"InvalidPartial": {data: timeData("T2H15.015M7S", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"LeadingZero":    {data: timeData("T01H", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"Order":          {data: timeData("T1M1H", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"Repeated":       {data: timeData("T1H1H", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"Days":           {data: timeData("1D", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"Empty":          {data: timeData("T", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
		"Overflow":       {data: timeData("T9999999999H", 0x1F, 0x22), wantErr: new(*ber.StructuralError)},
		"OverflowFrac":   {data: timeData("T9223372036.854775808S", 0x1F, 0x22), wantErr: new(*ber.StructuralError)},
		"FractionDigits": {data: timeData("T1.S", 0x1F, 0x22), wantErr: new(*ber.SyntaxError)},
	})
}

//endregion

//region type Flag

func TestFlag(t *testing.T) {
	t.Parallel()
	type flagData struct {
		A int
		B ber.Flag `asn1:"optional"`
	}
	tests := map[string]struct {
		data []byte
		want ber.Flag
	}{
		"Absent":             {[]byte{0x30, 0x03, 0x02, 0x01, 0x00}, false},
		"Present":            {[]byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}, true},
		"PresentConstructed": {[]byte{0x30, 0x08, 0x02, 0x01, 0x00, 0x30, 0x03, 0x02, 0x01, 0x00}, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var data flagData
			if err := ber.Unmarshal(tc.data, &data); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if data.B != tc.want {
				t.Errorf("Unmarshal() flag = %v, want %v", data.B, tc.want)
			}
		})
	}
}

//endregion

//region type RawValue

func TestRawValue(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[ber.RawValue]{
		"Primitive":        {val: ber.RawValue{0x46, 0x02, 0x01, 0x02}, data: []byte{0x46, 0x02, 0x01, 0x02}},
		"NonMinimalLength": {val: ber.RawValue{0x04, 0x81, 0x02, 0xAB, 0xCD}, data: []byte{0x04, 0x81, 0x02, 0xAB, 0xCD}},
		"Constructed":      {val: ber.RawValue{0x66, 0x03, 0x02, 0x01, 0x02}, data: []byte{0x66, 0x03, 0x02, 0x01, 0x02}},
		"Indefinite": {val: ber.RawValue{0x66, 0x80, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00},
			data: []byte{0x66, 0x80, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00}},
		"Explicit": {val: ber.RawValue{0x02, 0x01, 0x05}, opts: []asn1.Option{asn1.Explicit(asn1.ClassContextSpecific | 1)}, data: []byte{0xA1, 0x03, 0x02, 0x01, 0x05}},
	})
	testMarshal(t, map[string]testCase[ber.RawValue]{
		"Nil":           {val: nil, wantErr: new(*ber.EncodeError)},
		"Truncated":     {val: ber.RawValue{0x04, 0x03, 0x01}, wantErr: new(*ber.EncodeError)},
		"TrailingData":  {val: ber.RawValue{0x04, 0x01, 0x01, 0x00}, wantErr: new(*ber.EncodeError)},
		"InvalidChild":  {val: ber.RawValue{0x66, 0x02, 0x01, 0x02}, wantErr: new(*ber.EncodeError)},
		"EndOfContents": {val: ber.RawValue{0x00, 0x00}, wantErr: new(*ber.EncodeError)},
	})
	testUnmarshal(t, map[string]testCase[ber.RawValue]{
		"InvalidConstructed": {data: []byte{0x66, 0x02, 0x01, 0x02}, wantErr: new(*tlv.SyntaxError)},
	})
	t.Run("ImplicitWithSchema", func(t *testing.T) {
		t.Parallel()
		s := (&asn1.Schema{Builtin: asn1.BuiltinInteger}).With(asn1.Implicit(asn1.ClassContextSpecific | 1))
		want := ber.RawValue{0x81, 0x01, 0x05}
		got, err := ber.Marshal(want, asn1.WithSchema(s))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec ber.RawValue
		if err := ber.Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || !bytes.Equal(dec, want) {
			t.Fatalf("Unmarshal() = (% X, %v), want (% X, nil)", dec, err, want)
		}
		if _, err := ber.Marshal(ber.RawValue{0x02, 0x01, 0x05}, asn1.WithSchema(s)); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal() with mismatched tag error = %v, want EncodeError", err)
		}
		if err := ber.Unmarshal([]byte{0x02, 0x01, 0x05}, &dec, asn1.WithSchema(s)); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal() with mismatched tag error = %v, want StructuralError", err)
		}
	})
}

func TestRawValue_InStruct(t *testing.T) {
	t.Parallel()
	type S struct {
		A ber.RawValue
		B int
	}
	// The length of the SEQUENCE uses the actual size of the RawValue.
	data := []byte{0x30, 0x07, 0x04, 0x81, 0x01, 0xAB, 0x02, 0x01, 0x05}
	want := S{A: ber.RawValue{0x04, 0x81, 0x01, 0xAB}, B: 5}
	got, err := ber.Marshal(want)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("Marshal() = % X, want % X", got, data)
	}
	var s S
	if err := ber.Unmarshal(data, &s); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !reflect.DeepEqual(s, want) {
		t.Errorf("Unmarshal() = %v, want %v", s, want)
	}
}

func TestRawValue_Header(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		v       ber.RawValue
		want    tlv.Header
		n       int
		wantErr bool
	}{
		"Primitive":        {ber.RawValue{0x02, 0x01, 0x05}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, 2, false},
		"NonMinimalLength": {ber.RawValue{0x04, 0x81, 0x01, 0xAB}, tlv.Header{Tag: asn1.TagOctetString, Length: 1}, 3, false},
		"Indefinite":       {ber.RawValue{0x30, 0x80, 0x00, 0x00}, tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, 2, false},
		"OnlyHeader":       {ber.RawValue{0x02, 0x05}, tlv.Header{Tag: asn1.TagInteger, Length: 5}, 2, false},
		"Empty":            {ber.RawValue{}, tlv.Header{}, 0, true},
		"TruncatedHeader":  {ber.RawValue{0x02}, tlv.Header{}, 0, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, n, err := tc.v.Header()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Header() error = %v, wantErr %v", err, tc.wantErr)
			}
			if h != tc.want || n != tc.n {
				t.Errorf("Header() = %v, %d, want %v, %d", h, n, tc.want, tc.n)
			}
		})
	}
}

func TestRawValue_IsValid(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		v    ber.RawValue
		want bool
	}{
		"Primitive":     {ber.RawValue{0x02, 0x01, 0x05}, true},
		"Indefinite":    {ber.RawValue{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00}, true},
		"Empty":         {ber.RawValue{}, false},
		"Truncated":     {ber.RawValue{0x02, 0x02, 0x05}, false},
		"TrailingData":  {ber.RawValue{0x02, 0x01, 0x05, 0x00}, false},
		"MissingEOC":    {ber.RawValue{0x30, 0x80, 0x02, 0x01, 0x05}, false},
		"EndOfContents": {ber.RawValue{0x00, 0x00}, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.v.IsValid(); got != tc.want {
				t.Errorf("IsValid() = %v, want %v", got, tc.want)
			}
		})
	}
}

//endregion
