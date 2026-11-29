// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/big"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
	"codello.dev/asn1/tlv"
)

// testCase represents an encoding or decoding test case. For encoding cases
// marshaling val should result in data. For decoding cases decoding data into
// the type of val should result in val.
type testCase[T any] struct {
	val     T
	data    []byte
	params  string
	wantErr error
}

// testCodec runs the tests specified as arguments. Common tests are tested for
// both marshaling and unmarshalling. The marshal and unmarshal tests are only
// run for the respective direction.
func testCodec[T any](t *testing.T, common map[string]testCase[T], marshal map[string]testCase[T], unmarshal map[string]testCase[T]) {
	t.Helper()
	t.Run("Marshal", func(t *testing.T) {
		t.Parallel()
		t.Helper()
		testMarshal[T](t, common)
		testMarshal[T](t, marshal)
	})
	t.Run("Unmarshal", func(t *testing.T) {
		t.Parallel()
		t.Helper()
		testUnmarshal[T](t, common)
		testUnmarshal[T](t, unmarshal)
	})
}

// testMarshal marshals val into BER and validates that the resulting data
// matches the expectations. If tc.wantErr is nil marshaling is expected to
// generate an error of the type of tc.wantErr.
func testMarshal[T any](t *testing.T, tests map[string]testCase[T]) {
	t.Helper()
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			t.Helper()
			got, err := Marshal(tc.val, paramsOptions(tc.params)...)
			if tc.wantErr != nil {
				errTarget := reflect.New(reflect.TypeOf(tc.wantErr))
				if !errors.As(err, errTarget.Interface()) {
					t.Errorf("Marshal() error = %v, wantErr = %v", err, tc.wantErr)
				}
				return
			} else if err != nil {
				t.Errorf("Marshal() error = %v, wantErr = nil", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Errorf("Marshal() = % X, want % X", got, tc.data)
			}
		})
	}
}

// paramsOptions returns the options that correspond to the struct tag params.
func paramsOptions(params string) []asn1.Option {
	p, err := internal.ParseFieldParameters(params)
	if err != nil {
		panic(err)
	}
	var opts []asn1.Option
	if p.Tag != 0 && p.Explicit {
		opts = append(opts, asn1.Explicit(p.Tag))
	} else if p.Tag != 0 {
		opts = append(opts, asn1.Implicit(p.Tag))
	}
	if p.Nullable {
		opts = append(opts, asn1.Nullable())
	}
	return opts
}

// testUnmarshal unmarshalls the provided data into type T. The result is then
// asserted against tc.val. If tc.wantErr is non-nil the unmarshalling process
// is expected to return an error of the same type as tc.wantErr.
func testUnmarshal[T any](t *testing.T, tests map[string]testCase[T]) {
	t.Helper()
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			t.Helper()
			targetValue := reflect.New(reflect.TypeFor[T]())
			err := Unmarshal(tc.data, targetValue.Interface(), paramsOptions(tc.params)...)
			got := targetValue.Elem().Interface()
			if tc.wantErr != nil {
				errTarget := reflect.New(reflect.TypeOf(tc.wantErr))
				if !errors.As(err, errTarget.Interface()) {
					t.Errorf("BerDecode() error = %q, wantErr = %q", err, tc.wantErr)
				}
				return
			} else if err != nil {
				t.Fatalf("BerDecode() error = %q, wantErr = nil", err)
			}
			// special case for *big.Int because reflect.DeepEqual reports false negatives
			var want any = tc.val
			if i1, ok := want.(*big.Int); ok {
				if i2, ok := got.(*big.Int); ok {
					if i1.Cmp(i2) == 0 {
						return
					}
				}
			} else if f1, ok := want.(*big.Float); ok {
				if f2, ok := got.(*big.Float); ok {
					if f1.Cmp(f2) == 0 {
						return
					}
				}
			}
			if !reflect.DeepEqual(got, tc.val) {
				t.Errorf("BerDecode() = %v, want %v", got, tc.val)
			}
		})
	}
}

// testError is an error type used for testing error cases.
type testError struct{}

func (e *testError) Error() string {
	return "test error"
}

//region [UNIVERSAL 1] BOOLEAN

func TestBoolCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[bool]{
		// Marshal & Unmarshal
		"True":  {val: true, data: []byte{0x01, 0x01, 0xff}},
		"False": {val: false, data: []byte{0x01, 0x01, 0x00}},
	}, nil, map[string]testCase[bool]{
		// Unmarshal
		"AnyTrue": {data: []byte{0x01, 0x01, 0xfa}, val: true},
		"Empty":   {data: []byte{0x01, 0x00}, wantErr: &SyntaxError{}},
		"TooLong": {data: []byte{0x01, 0x02, 0xff}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 2] INTEGER

func TestIntCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[int]{
		// Marshal & Unmarshal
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
	}, nil, map[string]testCase[int]{
		// Unmarshal
		"Empty":              {data: []byte{0x02, 0x00}, wantErr: &SyntaxError{}},
		"NonMinimalPositive": {data: []byte{0x02, 0x02, 0x00, 0x00}, wantErr: &SyntaxError{}},
		"NonMinimalNegative": {data: []byte{0x02, 0x02, 0xFF, 0xF2}, wantErr: &SyntaxError{}},
	})
	testCodec(t, map[string]testCase[uint]{
		// Marshal & Unmarshal
		"Uint":      {val: 827372, data: []byte{0x02, 0x03, 0x0C, 0x9F, 0xEC}},
		"LargeUint": {val: math.MaxUint64 - math.MaxInt, data: []byte{0x02, 0x09, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
	}, nil, nil)
	testCodec(t, nil, nil, map[string]testCase[uint16]{
		// Unmarshal
		"TooLargeUint16": {data: []byte{0x02, 0x03, 0x02, 0x15, 0x51}, wantErr: &StructuralError{}},
		"NonMinimalUint": {data: []byte{0x02, 0x03, 0x00, 0x00, 0x80}, wantErr: &SyntaxError{}},
		"SignedUint":     {data: []byte{0x02, 0x02, 0xFF, 0x51}, wantErr: &StructuralError{}},
	})
	testCodec(t, map[string]testCase[uint8]{
		// Marshal & Unmarshal
		"Uint8Max": {val: math.MaxUint8, data: []byte{0x02, 0x02, 0x00, 0xFF}},
	}, nil, nil)
	testCodec(t, map[string]testCase[uint16]{
		// Marshal & Unmarshal
		"Uint16Max": {val: math.MaxUint16, data: []byte{0x02, 0x03, 0x00, 0xFF, 0xFF}},
	}, nil, nil)
}

func TestBigIntCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[*big.Int]{
		// Marshal & Unmarshal
		"Zero":     {val: big.NewInt(0), data: []byte{0x02, 0x01, 0x00}},
		"Positive": {val: big.NewInt(723), data: []byte{0x02, 0x02, 0x02, 0xD3}},
		"Negative": {val: big.NewInt(-2), data: []byte{0x02, 0x01, 0xFE}},
		"Pos128":   {val: big.NewInt(128), data: []byte{0x02, 0x02, 0x00, 0x80}},
		"MinusOne": {val: big.NewInt(-1), data: []byte{0x02, 0x01, 0xFF}},
		"Neg128":   {val: big.NewInt(-128), data: []byte{0x02, 0x01, 0x80}},
		"Neg129":   {val: big.NewInt(-129), data: []byte{0x02, 0x02, 0xFF, 0x7F}},
		"Neg256":   {val: big.NewInt(-256), data: []byte{0x02, 0x02, 0xFF, 0x00}},
	}, nil, map[string]testCase[*big.Int]{
		// Unmarshal
		"Empty":      {data: []byte{0x02, 0x00}, wantErr: &SyntaxError{}},
		"NonMinimal": {data: []byte{0x02, 0x02, 0x00, 0x00}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 3] BIT STRING

func TestBitStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.BitString]{
		// Marshal & Unmarshal
		"FullByte": {val: asn1.BitString{Bytes: []byte{0xF1}, BitLength: 8}, data: []byte{0x03, 0x02, 0x00, 0xF1}},
	}, map[string]testCase[asn1.BitString]{
		// Marshal
		"HalfByte":       {val: asn1.BitString{Bytes: []byte{0xF1}, BitLength: 4}, data: []byte{0x03, 0x02, 0x04, 0xF0}},
		"PartialByte":    {val: asn1.BitString{Bytes: []byte{0xF1, 0xFF}, BitLength: 9}, data: []byte{0x03, 0x03, 0x07, 0xF1, 0x80}},
		"ExtraBytes":     {val: asn1.BitString{Bytes: []byte{0xF1, 0xFF, 0xFF}, BitLength: 9}, data: []byte{0x03, 0x03, 0x07, 0xF1, 0x80}},
		"Empty":          {val: asn1.BitString{}, data: []byte{0x03, 0x01, 0x00}},
		"NegativeLength": {val: asn1.BitString{BitLength: -1}, wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.BitString]{
		// Unmarshal
		"SingleByte":  {data: []byte{0x03, 0x02, 0x00, 0xF1}, val: asn1.BitString{Bytes: []byte{0xF1}, BitLength: 8}},
		"HalfByte":    {data: []byte{0x03, 0x02, 0x04, 0xF1}, val: asn1.BitString{Bytes: []byte{0xF0}, BitLength: 4}},
		"PartialByte": {data: []byte{0x03, 0x03, 0x07, 0xF1, 0x8F}, val: asn1.BitString{Bytes: []byte{0xF1, 0x80}, BitLength: 9}},
		"Constructed": {data: []byte{0x23, 0x08,
			0x03, 0x02, 0x00, 0xF1,
			0x03, 0x02, 0x07, 0x8F}, val: asn1.BitString{Bytes: []byte{0xF1, 0x80}, BitLength: 9}},

		"ZeroLength":     {data: []byte{0x03, 0x00}, wantErr: &SyntaxError{}},
		"InvalidPadding": {data: []byte{0x03, 0x03, 0x09, 0xFF, 0xFF}, wantErr: &SyntaxError{}},
		"ConstructedInvalid": {data: []byte{0x23, 0x08,
			0x03, 0x02, 0x02, 0xF1,
			0x03, 0x02, 0x07, 0x8F}, wantErr: &SyntaxError{}},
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
		return &testError{}
	}
	_, err := binary.Decode(data, binary.BigEndian, &v.content)
	return err
}

func TestBinaryCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, nil, map[string]testCase[*binaryValue]{
		// Marshal
		"Simple":  {val: &binaryValue{5}, data: []byte{0x04, 0x02, 0x00, 0x05}},
		"Simple2": {val: &binaryValue{1024}, data: []byte{0x04, 0x02, 0x04, 0x00}},
	}, map[string]testCase[*binaryValue]{
		// Unmarshal
		"Simple":    {data: []byte{0x04, 0x02, 0x00, 0x05}, val: &binaryValue{5}},
		"ShortData": {data: []byte{0x04, 0x01, 0x00}, wantErr: &testError{}},
		"Constructed": {data: []byte{0x24, 0x06,
			0x04, 0x01, 0x00,
			0x04, 0x01, 0x05}, val: &binaryValue{5}},
	})
}

func TestBytesCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[[]byte]{
		// Marshal & Unmarshal
		"ByteSlice": {val: []byte{0x01, 0x02}, data: []byte{0x04, 0x02, 0x01, 0x02}},
	}, nil, map[string]testCase[[]byte]{
		// Unmarshal
		"Constructed": {data: []byte{0x24, 0x06,
			0x04, 0x01, 0x01,
			0x04, 0x01, 0x02}, val: []byte{0x01, 0x02}},
	})
	testCodec(t, map[string]testCase[[2]byte]{
		// Marshal & Unmarshal
		"ByteArray": {val: [2]byte{0x01, 0x02}, data: []byte{0x04, 0x02, 0x01, 0x02}},
	}, nil, map[string]testCase[[2]byte]{
		// Unmarshal
		"ShortArray": {data: []byte{0x04, 0x03, 0x01, 0x02, 0x03}, wantErr: &StructuralError{}},
		"ShortData":  {data: []byte{0x04, 0x01, 0x01}, wantErr: &StructuralError{}},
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
			if err := Unmarshal([]byte{0x04, 0x02, 'a', 'b'}, &b); err != nil {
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
	testCodec(t, nil, map[string]testCase[any]{
		// Marshal
		"AnyPointer":       {val: (*any)(nil), params: "nullable", data: []byte{0x05, 0x00}},
		"IntPointer":       {val: (*int)(nil), params: "nullable", data: []byte{0x05, 0x00}},
		"InterfacePointer": {val: (*Marshaler)(nil), params: "nullable", data: []byte{0x05, 0x00}},
		"Null":             {val: new(asn1.Null), data: []byte{0x05, 0x00}},
	}, nil)
	// Unmarshal
	testCodec(t, nil, nil, map[string]testCase[*any]{
		"AnyPointer":   {data: []byte{0x05, 0x00}, val: nil, params: "nullable"},
		"ContentBytes": {data: []byte{0x05, 0x01, 0x01}, params: "nullable", wantErr: &SyntaxError{}},
	})
	testCodec(t, nil, nil, map[string]testCase[*int]{"IntPointer": {data: []byte{0x05, 0x00}, val: nil, params: "nullable"}})
	testCodec(t, nil, nil, map[string]testCase[*Unmarshaler]{"InterfacePointer": {data: []byte{0x05, 0x00}, val: nil, params: "nullable"}})
	testCodec(t, nil, nil, map[string]testCase[asn1.Null]{
		"Null":        {data: []byte{0x05, 0x00}, val: asn1.Null{}},
		"Constructed": {data: []byte{0x25, 0x00}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 6] OBJECT IDENTIFIER

func TestObjectIdentifierCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.ObjectIdentifier]{
		// Marshal & Unmarshal
		"Regular": {val: asn1.ObjectIdentifier{1, 2, 840, 113549}, data: []byte{0x06, 0x06, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d}},
		"Minimal": {val: asn1.ObjectIdentifier{1, 2}, data: []byte{0x06, 0x01, 0x2a}},
		"MaxArc":  {val: asn1.ObjectIdentifier{1, 39}, data: []byte{0x06, 0x01, 0x4f}},
		"Joint":   {val: asn1.ObjectIdentifier{2, 999}, data: []byte{0x06, 0x02, 0x88, 0x37}},
	}, map[string]testCase[asn1.ObjectIdentifier]{
		// Marshal
		"TooShort":  {val: asn1.ObjectIdentifier{1}, wantErr: &EncodeError{}},
		"TooLarge1": {val: asn1.ObjectIdentifier{3, 2}, wantErr: &EncodeError{}},
		"TooLarge2": {val: asn1.ObjectIdentifier{1, 42}, wantErr: &EncodeError{}},
		"TooLarge3": {val: asn1.ObjectIdentifier{1, 40}, wantErr: &EncodeError{}},
		"TooLarge4": {val: asn1.ObjectIdentifier{2, math.MaxUint - 10}, wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.ObjectIdentifier]{
		// Unmarshal
		"TooShort":          {data: []byte{0x06, 0x00}, wantErr: &SyntaxError{}},
		"IncompleteInteger": {data: []byte{0x06, 0x02, 0x86, 0xf7}, wantErr: &SyntaxError{}},
		"NonMinimal":        {data: []byte{0x06, 0x03, 0x2a, 0x80, 0x01}, wantErr: &SyntaxError{}},
		"Overflow": {data: []byte{0x06, 0x0c, 0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00},
			wantErr: &SyntaxError{}}, // assumes 64-bit uint
	})
}

func TestObjectIdentifierCodec_TruncatedInput(t *testing.T) {
	t.Parallel()
	// The input ends before the data value, not within the sub-identifier.
	var got asn1.ObjectIdentifier
	err := Unmarshal([]byte{0x06, 0x03, 0x2a, 0x86}, &got)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Unmarshal() error = %v, want %v", err, io.ErrUnexpectedEOF)
	}
	if _, ok := errors.AsType[*SyntaxError](err); ok {
		t.Errorf("Unmarshal() error = %v, want no SyntaxError", err)
	}
}

//endregion

//region [UNIVERSAL 9] REAL

func TestFloatCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[float64]{
		// Marshal & Unmarshal
		"Regular":           {val: 10, data: []byte{0x09, 0x03, 0x80, 0x01, 0x05}},
		"Fractional":        {val: 0.15625, data: []byte{0x09, 0x03, 0x80, 0xFB, 0x05}},
		"PosZero":           {val: 0, data: []byte{0x09, 0x00}},
		"PosInf":            {val: math.Inf(1), data: []byte{0x09, 0x01, 0x40}},
		"NegInf":            {val: math.Inf(-1), data: []byte{0x09, 0x01, 0x41}},
		"NegZero":           {val: math.Copysign(0, -1), data: []byte{0x09, 0x01, 0x43}},
		"SmallestSubnormal": {val: math.SmallestNonzeroFloat64, data: []byte{0x09, 0x04, 0x81, 0xFB, 0xCE, 0x01}},
		"LargestSubnormal": {val: math.Float64frombits(1<<52 - 1),
			data: []byte{0x09, 0x0A, 0x81, 0xFB, 0xCE, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
	}, map[string]testCase[float64]{
		// Marshal
		"NaN": {data: []byte{0x09, 0x01, 0x42}, val: math.NaN()},
		// NaN also holds for unmarshalling, but testing is annoying because NaN != NaN.
	}, map[string]testCase[float64]{
		// Unmarshal
		"NonMinimal":        {data: []byte{0x09, 0x03, 0x80, 0x00, 0x0A}, val: 10},
		"DecimalNR1":        {data: append([]byte{0x09, 0x07, 0x01}, []byte("   -57")...), val: -57},
		"DecimalNR1Invalid": {data: append([]byte{0x09, 0x09, 0x01}, []byte("   -57.5")...), wantErr: &SyntaxError{}},
		"DecimalNR2":        {data: append([]byte{0x09, 0x06, 0x02}, []byte("+57.5")...), val: 57.5},
		"DecimalNR2Invalid": {data: append([]byte{0x09, 0x08, 0x02}, []byte("+57.5e2")...), wantErr: &SyntaxError{}},
		"DecimalNR3":        {data: append([]byte{0x09, 0x06, 0x03}, []byte("2.5e2")...), val: 2.5e2},
		"DecimalNR3Invalid": {data: append([]byte{0x09, 0x06, 0x03}, []byte("2.5e0")...), wantErr: &SyntaxError{}},
		"DecimalNR3Zero":    {data: append([]byte{0x09, 0x05, 0x03}, []byte("0e+0")...), wantErr: &SyntaxError{}},
		"DecimalZero":       {data: append([]byte{0x09, 0x02, 0x01}, []byte("0")...), wantErr: &SyntaxError{}},
		"DecimalPosZero":    {data: append([]byte{0x09, 0x03, 0x01}, []byte("+0")...), wantErr: &SyntaxError{}},
		"DecimalNegZero":    {data: append([]byte{0x09, 0x03, 0x01}, []byte("-0")...), wantErr: &SyntaxError{}},
		"DecimalUnderflow":  {data: append([]byte{0x09, 0x07, 0x03}, []byte("1E-400")...), val: 0},
		"DecimalOverflow":   {data: append([]byte{0x09, 0x07, 0x03}, []byte("1E+400")...), wantErr: &StructuralError{}},
		"TooShort":          {data: []byte{0x09, 0x01, 0x81}, wantErr: &SyntaxError{}},
		"LongExponentForm":  {data: []byte{0x09, 0x04, 0x83, 0x01, 0x01, 0x05}, val: 10},
		// base 16, exponent 2^62
		"ExponentOverflow": {data: []byte{0x09, 0x0b, 0xa3, 0x08, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, wantErr: &StructuralError{}},
		"ExponentSizeZero": {data: []byte{0x09, 0x03, 0x83, 0x00, 0x05}, wantErr: &SyntaxError{}},
		// 2^-1075 is half of the smallest subnormal number, rounds to even
		"Underflow": {data: []byte{0x09, 0x04, 0x81, 0xFB, 0xCD, 0x01}, val: 0},
		// 3 × 2^-1076 rounds up to the smallest subnormal number
		"UnderflowRoundUp": {data: []byte{0x09, 0x04, 0x81, 0xFB, 0xCC, 0x03}, val: math.SmallestNonzeroFloat64},
		// 3 × 2^-1075 rounds to even
		"SubnormalRoundEven": {data: []byte{0x09, 0x04, 0x81, 0xFB, 0xCD, 0x03}, val: 2 * math.SmallestNonzeroFloat64},
		"Overflow":           {data: []byte{0x09, 0x04, 0x81, 0x04, 0x00, 0x01}, wantErr: &StructuralError{}},
		// (2^53-1) × 2^971 is the largest float64, 2^53 × 2^971 overflows
		"Max":           {data: []byte{0x09, 0x0A, 0x81, 0x03, 0xCB, 0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, val: math.MaxFloat64},
		"RoundOverflow": {data: []byte{0x09, 0x0A, 0x81, 0x03, 0xCA, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, wantErr: &StructuralError{}},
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
	testCodec(t, nil, nil, map[string]testCase[float32]{
		// Unmarshal
		"BinaryOverflow":  {data: []byte{0x09, 0x04, 0x81, 0x01, 0x00, 0x01}, wantErr: &StructuralError{}},
		"DecimalOverflow": {data: append([]byte{0x09, 0x07, 0x03}, []byte("1E+300")...), wantErr: &StructuralError{}},
		"Underflow":       {data: append([]byte{0x09, 0x07, 0x03}, []byte("1E-300")...), val: 0},
		// (2^24+1) × 2^30 + 1 is larger than the tie 2^24+1. A float64 cannot
		// hold the value, so rounding through float64 gives 2^24.
		"BinaryRound":  {data: []byte{0x09, 0x09, 0x80, 0xE2, 0x40, 0x00, 0x00, 0x40, 0x00, 0x00, 0x01}, val: 0x1p24 + 2},
		"DecimalRound": {data: append([]byte{0x09, 0x13, 0x02}, []byte("16777217.000000001")...), val: 0x1p24 + 2},
	})
}

func TestFloatCodec_RoundTrip(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 2))
	for range 100_000 {
		want := math.Float64frombits(r.Uint64())
		if math.IsNaN(want) {
			continue
		}
		data, err := Marshal(want)
		if err != nil {
			t.Fatalf("Marshal(%v) returned an unexpected error: %s", want, err)
		}
		var got float64
		if err = Unmarshal(data, &got); err != nil {
			t.Fatalf("Unmarshal(% x) returned an unexpected error: %s", data, err)
		}
		if math.Float64bits(got) != math.Float64bits(want) {
			t.Fatalf("Unmarshal(Marshal(%v)) = %v", want, got)
		}
	}
}

func TestFloatCodec_Rounding(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 2))
	for range 100_000 {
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
		err := Unmarshal(data, &got64)
		if math.IsInf(want64, 0) {
			if _, ok := errors.AsType[*StructuralError](err); !ok {
				t.Fatalf("Unmarshal(% X) into float64 error = %v, want StructuralError", data, err)
			}
		} else if err != nil || math.Float64bits(got64) != math.Float64bits(want64) {
			t.Fatalf("Unmarshal(% X) into float64 = %v, %v, want %v", data, got64, err, want64)
		}

		want32, _ := x.Float32()
		var got32 float32
		err = Unmarshal(data, &got32)
		if math.IsInf(float64(want32), 0) {
			if _, ok := errors.AsType[*StructuralError](err); !ok {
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
		// Marshal & Unmarshal
		"Regular":    {val: big.NewFloat(10), data: []byte{0x09, 0x03, 0x80, 0x01, 0x05}},
		"Fractional": {val: big.NewFloat(0.15625), data: []byte{0x09, 0x03, 0x80, 0xFB, 0x05}},
		"PosZero":    {val: big.NewFloat(0), data: []byte{0x09, 0x00}},
		"PosInf":     {val: big.NewFloat(math.Inf(1)), data: []byte{0x09, 0x01, 0x40}},
		"NegInf":     {val: big.NewFloat(math.Inf(-1)), data: []byte{0x09, 0x01, 0x41}},
		"NegZero":    {val: big.NewFloat(math.Copysign(0, -1)), data: []byte{0x09, 0x01, 0x43}},
		// The exponent 2^24 needs 4 octets, so the second octet holds their number.
		"LongExponent": {val: new(big.Float).SetMantExp(big.NewFloat(1), 1<<24),
			data: []byte{0x09, 0x07, 0x83, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01}},
	}, map[string]testCase[*big.Float]{}, map[string]testCase[*big.Float]{
		"DecimalNR1":        {data: append([]byte{0x09, 0x07, 0x01}, []byte("   -57")...), val: big.NewFloat(-57)},
		"DecimalNR1Invalid": {data: append([]byte{0x09, 0x09, 0x01}, []byte("   -57.5")...), wantErr: &SyntaxError{}},
		"DecimalNR2":        {data: append([]byte{0x09, 0x06, 0x02}, []byte("+57.5")...), val: big.NewFloat(57.5)},
		"DecimalNR2Invalid": {data: append([]byte{0x09, 0x08, 0x02}, []byte("+57.5e2")...), wantErr: &SyntaxError{}},
		"DecimalNR3":        {data: append([]byte{0x09, 0x06, 0x03}, []byte("2.5e2")...), val: big.NewFloat(2.5e2)},
		"DecimalNR3Invalid": {data: append([]byte{0x09, 0x06, 0x03}, []byte("2.5e0")...), wantErr: &SyntaxError{}},
		"DecimalNR3Zero":    {data: append([]byte{0x09, 0x05, 0x03}, []byte("0e+0")...), wantErr: &SyntaxError{}},
		"TooShort":          {data: []byte{0x09, 0x01, 0x81}, wantErr: &SyntaxError{}},
		"NaN":               {data: []byte{0x09, 0x01, 0x42}, wantErr: &StructuralError{}},
		// exponent 2^32
		"ExponentTooLarge": {data: []byte{0x09, 0x08, 0x83, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01}, wantErr: &StructuralError{}},
		// base 16, exponent 2^62
		"ExponentOverflow": {data: []byte{0x09, 0x0b, 0xa3, 0x08, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, wantErr: &StructuralError{}},
		"DecimalOverflow":  {data: append([]byte{0x09, 0x0F, 0x03}, []byte("1E+99999999999")...), wantErr: &StructuralError{}},
	})
}

//endregion

//region [UNIVERSAL 10] ENUMERATED

// testEnum is a type for testing the ENUMERATED ASN.1 type.
type testEnum int

func (t testEnum) IsValid() bool {
	return t > -10 && t < 10
}

func TestEnumeratedCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[testEnum]{
		// Marshal & Unmarshal
		"Zero":     {val: testEnum(0), data: []byte{0x0A, 0x01, 0x00}},
		"Positive": {val: testEnum(5), data: []byte{0x0A, 0x01, 0x05}},
		"Negative": {val: testEnum(-2), data: []byte{0x0A, 0x01, 0xFE}},
	}, map[string]testCase[testEnum]{
		// Marshal
		"Invalid": {val: testEnum(-258), wantErr: &EncodeError{}},
	}, map[string]testCase[testEnum]{
		"Integer": {data: []byte{0x02, 0x01, 0x05}, wantErr: &StructuralError{}},
		"Invalid": {data: []byte{0x0A, 0x01, 0x0B}, wantErr: &StructuralError{}},
	})
}

//endregion

//region [UNIVERSAL 12] UTF8String

func TestUTF8StringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.UTF8String]{
		// Marshal & Unmarshal
		"Simple":        {val: "Hello", data: []byte{0x0C, 0x05, 0x48, 0x65, 0x6C, 0x6C, 0x6F}},
		"MultiByteRune": {val: "Ä", data: []byte{0x0C, 0x02, 0xC3, 0x84}},
	}, map[string]testCase[asn1.UTF8String]{
		// Marshal
		"Invalid": {val: "\xc3\x28", wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.UTF8String]{
		// Unmarshal
		"Constructed": {data: []byte{0x2C, 0x09,
			0x04, 0x02, 0x48, 0x65,
			0x04, 0x03, 0x6C, 0x6C, 0x6F}, val: "Hello"},
		"ConstructedSplitCharacter": {data: []byte{0x2C, 0x06,
			0x04, 0x01, 0xC3,
			0x04, 0x01, 0x84}, val: "Ä"},
		"Invalid": {data: []byte{0x0C, 0x02, 0xc3, 0x28}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 13] RELATIVE-OID

func TestRelativeOIDCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.RelativeOID]{
		// Marshal & Unmarshal
		"Simple": {val: asn1.RelativeOID{8571, 3, 2}, data: []byte{0x0D, 0x04, 0xC2, 0x7B, 0x03, 0x02}},
		"Single": {val: asn1.RelativeOID{5}, data: []byte{0x0D, 0x01, 0x05}},
	}, map[string]testCase[asn1.RelativeOID]{
		// Marshal
		"Empty": {val: asn1.RelativeOID{}, wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.RelativeOID]{
		// Unmarshal
		"Empty":             {data: []byte{0x0D, 0x00}, wantErr: &SyntaxError{}},
		"IncompleteInteger": {data: []byte{0x0D, 0x02, 0x86, 0xf7}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 14] TIME

// timeData returns a primitive data value with the header bytes h and the
// contents s.
func timeData(s string, h ...byte) []byte {
	return append(append(h, byte(len(s))), s...)
}

func TestTimeCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.Time]{
		// Marshal & Unmarshal
		"Simple":        {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 200000000, time.UTC)), data: timeData("2014-03-12T13:31:42.2Z", 0x0E)},
		"LocalTime":     {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 0, asn1.LocalTime)), data: timeData("2014-03-12T13:31:42", 0x0E)},
		"Offset":        {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 0, time.FixedZone("", -(5*3600+30*60)))), data: timeData("2014-03-12T13:31:42-05:30", 0x0E)},
		"Proleptic":     {val: asn1.Time(time.Date(1000, 1, 2, 3, 4, 5, 0, time.UTC)), data: timeData("1000-01-02T03:04:05Z", 0x0E)},
		"NegativeYear":  {val: asn1.Time(time.Date(-5, 1, 2, 3, 4, 5, 0, time.UTC)), data: timeData("-0005-01-02T03:04:05Z", 0x0E)},
		"LargeYear":     {val: asn1.Time(time.Date(12345, 1, 2, 3, 4, 5, 0, time.UTC)), data: timeData("+12345-01-02T03:04:05Z", 0x0E)},
		"NegativeLarge": {val: asn1.Time(time.Date(-12345, 1, 2, 3, 4, 5, 0, time.UTC)), data: timeData("-12345-01-02T03:04:05Z", 0x0E)},
	}, map[string]testCase[asn1.Time]{
		// Marshal
		"TimeLocal":     {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 0, time.Local)), data: timeData("2014-03-12T13:31:42", 0x0E)},
		"SecondsOffset": {val: asn1.Time(time.Date(2014, 3, 12, 13, 31, 42, 0, time.FixedZone("", 20))), wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.Time]{
		// Unmarshal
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

		"BasicFormat":      {data: timeData("20140312T133142.2+0500", 0x0E), wantErr: &SyntaxError{}},
		"MixedFormat":      {data: timeData("20140312T13:31:42.2+05:00", 0x0E), wantErr: &SyntaxError{}},
		"Invalid":          {data: timeData("2014-AB-CD", 0x0E), wantErr: &SyntaxError{}},
		"InvalidDay":       {data: timeData("2014-02-30", 0x0E), wantErr: &SyntaxError{}},
		"PlusFourDigits":   {data: timeData("+1985-04-12", 0x0E), wantErr: &SyntaxError{}},
		"LargeWithoutSign": {data: timeData("11985-04-12", 0x0E), wantErr: &SyntaxError{}},
		"LargeLeadingZero": {data: timeData("+01985-04-12", 0x0E), wantErr: &SyntaxError{}},
		"NegativeZero":     {data: timeData("-0000-01-01", 0x0E), wantErr: &SyntaxError{}},
		"OrdinalTooLarge":  {data: timeData("1985-366", 0x0E), wantErr: &SyntaxError{}},
		"WeekTooLarge":     {data: timeData("1985-W53-1", 0x0E), wantErr: &SyntaxError{}},
		"TimeOnly":         {data: timeData("10:30:00", 0x0E), wantErr: &SyntaxError{}},
		"InvalidHour":      {data: timeData("1985-04-12T25:00Z", 0x0E), wantErr: &SyntaxError{}},
		"AfterEndOfDay":    {data: timeData("1985-04-12T24:00:01Z", 0x0E), wantErr: &SyntaxError{}},
		"InvalidOffset":    {data: timeData("1985-04-12T10:30+0500", 0x0E), wantErr: &SyntaxError{}},
	})
}

func TestMakeTime_DaylightSavingTime(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	// The clocks moved from 02:00 to 03:00 on this day.
	got, ok := makeTime(2026, 3, 29, 3*time.Hour+30*time.Minute, loc)
	if want := time.Date(2026, 3, 29, 3, 30, 0, 0, loc); !ok || !got.Equal(want) {
		t.Errorf("makeTime() = %v, %v, want %v, true", got, ok, want)
	}
}

//endregion

//region [UNIVERSAL 17] SET

func TestSetCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.SetOf[int]]{
		// Marshal & Unmarshal
		"Empty": {val: asn1.SetOf[int]{}, data: []byte{0x31, 0x00}},
		"Single": {val: asn1.SetOf[int]{2}, data: []byte{0x31, 0x03,
			0x02, 0x01, 0x02}},
		"Order": {val: asn1.SetOf[int]{4, 2}, data: []byte{0x31, 0x06,
			0x02, 0x01, 0x04,
			0x02, 0x01, 0x02}},
		"Duplicates": {val: asn1.SetOf[int]{2, 2}, data: []byte{0x31, 0x06,
			0x02, 0x01, 0x02,
			0x02, 0x01, 0x02}},
	}, map[string]testCase[asn1.SetOf[int]]{
		// Marshal
		"Nil": {val: nil, data: []byte{0x31, 0x00}},
	}, map[string]testCase[asn1.SetOf[int]]{
		// Unmarshal
		"SequenceTag": {data: []byte{0x30, 0x03, 0x02, 0x01, 0x02}, wantErr: &StructuralError{}},
	})
}

//endregion

//region [UNIVERSAL 18] NumericString

func TestNumericStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.NumericString]{
		// Marshal & Unmarshal
		"Simple": {val: "12345", data: []byte{0x12, 0x05, 0x31, 0x32, 0x33, 0x34, 0x35}},
		"Space":  {val: "123 56", data: []byte{0x12, 0x06, 0x31, 0x32, 0x33, 0x20, 0x35, 0x36}},
	}, map[string]testCase[asn1.NumericString]{
		// Marshal
		"Invalid": {val: "Hello", wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.NumericString]{
		// Unmarshal
		"Constructed": {data: []byte{0x32, 0x0A,
			0x04, 0x03, 0x31, 0x32, 0x33,
			0x04, 0x03, 0x34, 0x35, 0x36}, val: "123456"},
		"Invalid": {data: []byte{0x12, 0x02, 0xC2, 0x7B}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 19] PrintableString

func TestPrintableStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.PrintableString]{
		// Marshal & Unmarshal
		"Simple": {val: "Hello World", data: []byte{0x13, 0x0B, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20, 0x57, 0x6F, 0x72, 0x6C, 0x64}},
		"Mixed":  {val: "123 (ABC)", data: []byte{0x13, 0x09, 0x31, 0x32, 0x33, 0x20, 0x28, 0x41, 0x42, 0x43, 0x29}},
	}, map[string]testCase[asn1.PrintableString]{
		// Marshal
		"Invalid": {val: "foo@bar", wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.PrintableString]{
		// Unmarshal
		"Constructed": {data: []byte{0x33, 0x0F,
			0x04, 0x06, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20,
			0x04, 0x05, 0x57, 0x6F, 0x72, 0x6C, 0x64}, val: "Hello World"},
		"Invalid": {data: []byte{0x13, 0x01, 0x40}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 22] IA5String

func TestIA5StringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.IA5String]{
		// Marshal & Unmarshal
		"Simple":  {val: "Hello World", data: []byte{0x16, 0x0B, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20, 0x57, 0x6F, 0x72, 0x6C, 0x64}},
		"Mixed":   {val: "123 (ABC)", data: []byte{0x16, 0x09, 0x31, 0x32, 0x33, 0x20, 0x28, 0x41, 0x42, 0x43, 0x29}},
		"Special": {val: "foo@bar!", data: []byte{0x16, 0x08, 0x66, 0x6F, 0x6F, 0x40, 0x62, 0x61, 0x72, 0x21}},
	}, map[string]testCase[asn1.IA5String]{
		// Marshal
		"Invalid": {val: "Hällo", wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.IA5String]{
		// Unmarshal
		"Constructed": {data: []byte{0x36, 0x0F,
			0x04, 0x06, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20,
			0x04, 0x05, 0x57, 0x6F, 0x72, 0x6C, 0x64}, val: "Hello World"},
		"Invalid": {data: []byte{0x16, 0x01, 0x85}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 23] UTCTime

func TestUTCTimeCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.UTCTime]{
		// Marshal & Unmarshal
		"Pre2000":  {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.UTC)), data: []byte{0x17, 0x0D, 0x39, 0x36, 0x30, 0x34, 0x31, 0x35, 0x32, 0x30, 0x33, 0x30, 0x30, 0x30, 0x5A}},
		"Post2000": {val: asn1.UTCTime(time.Date(2045, 04, 15, 20, 30, 0, 0, time.UTC)), data: []byte{0x17, 0x0D, 0x34, 0x35, 0x30, 0x34, 0x31, 0x35, 0x32, 0x30, 0x33, 0x30, 0x30, 0x30, 0x5A}},
		"Offset":   {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.FixedZone("", -(5*3600+30*60)))), data: timeData("960415203000-0530", 0x17)},
	}, map[string]testCase[asn1.UTCTime]{
		// Marshal
		"SecondsOffset": {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.FixedZone("", 20))), wantErr: &EncodeError{}},
		"LocalTime":     {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, asn1.LocalTime)), wantErr: &EncodeError{}},
		"Fraction":      {val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 1, time.UTC)), wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.UTCTime]{
		// Unmarshal
		"NoSeconds": {data: append([]byte{0x17, 0x0B}, []byte("9604152030Z")...), val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.UTC))},
		"Constructed": {data: []byte{0x37, 0x0F, // 9604152 + 030Z
			0x04, 0x07, 0x39, 0x36, 0x30, 0x34, 0x31, 0x35, 0x32,
			0x04, 0x04, 0x30, 0x33, 0x30, 0x5A}, val: asn1.UTCTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.UTC))},

		"Invalid":          {data: append([]byte{0x17, 0x09}, []byte("96041030Z")...), wantErr: &SyntaxError{}},
		"BeginsWithLetter": {data: append([]byte{0x17, 0x0B}, []byte("F205041030Z")...), wantErr: &SyntaxError{}},
		"LocalTime":        {data: timeData("9604152030", 0x17), wantErr: &SyntaxError{}},
		"OffsetHours":      {data: timeData("9604152030+05", 0x17), wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 24] GeneralizedTime

func TestGeneralizedTimeCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.GeneralizedTime]{
		// Marshal & Unmarshal
		"Simple": {val: asn1.GeneralizedTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.UTC)), data: append([]byte{0x18, 0x0F}, []byte("19960415203000Z")...)},
		// Examples from Rec. ITU-T X.680, 46.3.
		"LocalTime": {val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, asn1.LocalTime)), data: timeData("19851106210627.3", 0x18)},
		"UTC":       {val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.UTC)), data: timeData("19851106210627.3Z", 0x18)},
		"Offset":    {val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.FixedZone("", -5*3600))), data: timeData("19851106210627.3-0500", 0x18)},
	}, map[string]testCase[asn1.GeneralizedTime]{
		// Marshal
		"TimeLocal":     {val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.Local)), data: timeData("19851106210627.3", 0x18)},
		"SecondsOffset": {val: asn1.GeneralizedTime(time.Date(1996, 04, 15, 20, 30, 0, 0, time.FixedZone("", 20))), wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.GeneralizedTime]{
		// Unmarshal
		"PartialMinutes": {data: append([]byte{0x18, 0x10}, []byte("198511062106.456")...), val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 360000000, asn1.LocalTime))},
		"PartialHours":   {data: append([]byte{0x18, 0x15}, []byte("1985110621.14159-0800")...), val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 8, 29, 724000000, time.FixedZone("", -8*3600)))},
		"OffsetHours":    {data: timeData("19851106210627.3-05", 0x18), val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.FixedZone("", -5*3600)))},
		"OffsetMinutes":  {data: timeData("19851106210627-0530", 0x18), val: asn1.GeneralizedTime(time.Date(1985, 11, 06, 21, 06, 27, 0, time.FixedZone("", -(5*3600+30*60))))},
		"Constructed": {data: []byte{0x38, 0x19,
			0x04, 0x0A, 0x31, 0x39, 0x38, 0x38, 0x30, 0x34, 0x31, 0x35, 0x32, 0x30, // 19880415203000.0-0600
			0x04, 0x0B, 0x33, 0x30, 0x30, 0x30, 0x2E, 0x30, 0x2D, 0x30, 0x36, 0x30, 0x30}, val: asn1.GeneralizedTime(time.Date(1988, 04, 15, 20, 30, 0, 0, time.FixedZone("", -6*60*60)))},

		"EndOfDay":      {data: timeData("19851106240000Z", 0x18), wantErr: &SyntaxError{}},
		"OddDigits":     {data: timeData("1985110621062Z", 0x18), wantErr: &SyntaxError{}},
		"InvalidOffset": {data: timeData("19851106210627-05:30", 0x18), wantErr: &SyntaxError{}},
		"YearZero":      {data: timeData("00000101000000Z", 0x18), wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 26] VisibleString

func TestVisibleStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.VisibleString]{
		// Marshal & Unmarshal
		"Simple": {val: "FTAM PCI", data: []byte{0x1A, 0x08, 0x46, 0x54, 0x41, 0x4D, 0x20, 0x50, 0x43, 0x49}},
	}, map[string]testCase[asn1.VisibleString]{
		// Marshal
		"NonVisible": {val: "Hello\nWorld", wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.VisibleString]{
		// Unmarshal
		"Constructed": {data: []byte{0x3A, 0x0C,
			0x04, 0x05, 0x46, 0x54, 0x41, 0x4D, 0x20,
			0x04, 0x03, 0x50, 0x43, 0x49}, val: "FTAM PCI"},
		"NonVisible": {data: []byte{0x1A, 0x08, 0x46, 0x54, 0x41, 0x4D, 0x09, 0x50, 0x43, 0x49}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 28] UniversalString

func TestUniversalStringCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.UniversalString]{
		// Marshal & Unmarshal
		"SingleRune": {val: "\U000102C8", data: []byte{0x1C, 0x04, 0x00, 0x01, 0x02, 0xC8}},
	}, nil, map[string]testCase[asn1.UniversalString]{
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
		// Marshal & Unmarshal
		"SingleRune": {val: "\u0391", data: []byte{0x1E, 0x02, 0x03, 0x91}},
	}, map[string]testCase[asn1.BMPString]{
		// Marshal
		"NonCharacter": {val: "\uFFFE", wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.BMPString]{
		// Unmarshal
		"Constructed": {data: []byte{0x3E, 0x08,
			0x04, 0x02, 0x03, 0x91,
			0x04, 0x02, 0x03, 0x91}, val: "\u0391\u0391"},
		"ConstructedSplitCharacter": {data: []byte{0x3E, 0x06,
			0x04, 0x01, 0x03,
			0x04, 0x01, 0x91}, val: asn1.BMPString(rune(0x0391))},
		"Surrogate":    {data: []byte{0x1E, 0x02, 0xD8, 0x00}, wantErr: &SyntaxError{}},
		"NonCharacter": {data: []byte{0x1E, 0x02, 0xFF, 0xFE}, wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 31] DATE

func TestDateCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.Date]{
		// Marshal & Unmarshal
		"Simple": {val: asn1.Date(time.Date(2014, 5, 23, 0, 0, 0, 0, asn1.LocalTime)), data: timeData("20140523", 0x1F, 0x1F)},
	}, map[string]testCase[asn1.Date]{
		// Marshal
		"IgnoreLocation": {val: asn1.Date(time.Date(2014, 5, 23, 0, 0, 0, 0, time.FixedZone("", 3600))), data: timeData("20140523", 0x1F, 0x1F)},
		"WithTime":       {val: asn1.Date(time.Date(2014, 5, 23, 5, 2, 1, 5, time.UTC)), wantErr: &EncodeError{}},
		"Proleptic":      {val: asn1.Date(time.Date(1500, 5, 23, 0, 0, 0, 0, asn1.LocalTime)), wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.Date]{
		// Unmarshal
		"Extended":   {data: timeData("2014-05-23", 0x1F, 0x1F), wantErr: &SyntaxError{}},
		"Proleptic":  {data: timeData("15000523", 0x1F, 0x1F), wantErr: &SyntaxError{}},
		"InvalidDay": {data: timeData("20140231", 0x1F, 0x1F), wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 32] TIME-OF-DAY

func TestTimeOfDayCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.TimeOfDay]{
		// Marshal & Unmarshal
		"Simple": {val: asn1.TimeOfDay(time.Date(1, 1, 1, 15, 12, 3, 0, asn1.LocalTime)), data: timeData("151203", 0x1F, 0x20)},
	}, map[string]testCase[asn1.TimeOfDay]{
		// Marshal
		"IgnoreLocation": {val: asn1.TimeOfDay(time.Date(1, 1, 1, 15, 12, 3, 0, time.UTC)), data: timeData("151203", 0x1F, 0x20)},
		"IgnoreDate":     {val: asn1.TimeOfDay(time.Date(2015, 5, 12, 15, 12, 3, 0, asn1.LocalTime)), wantErr: &EncodeError{}},
		"Fraction":       {val: asn1.TimeOfDay(time.Date(1, 1, 1, 15, 12, 3, 5, asn1.LocalTime)), wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.TimeOfDay]{
		// Unmarshal
		"Extended":       {data: timeData("15:12:03", 0x1F, 0x20), wantErr: &SyntaxError{}},
		"EndOfDay":       {data: timeData("240000", 0x1F, 0x20), wantErr: &SyntaxError{}},
		"Fraction":       {data: timeData("151203.5", 0x1F, 0x20), wantErr: &SyntaxError{}},
		"MinuteFraction": {data: timeData("1512.5", 0x1F, 0x20), wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 33] DATE-TIME

func TestDateTimeCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.DateTime]{
		// Marshal & Unmarshal
		"Simple": {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 0, asn1.LocalTime)), data: timeData("20190829151203", 0x1F, 0x21)},
	}, map[string]testCase[asn1.DateTime]{
		// Marshal
		"IgnoreLocation": {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 0, time.FixedZone("", 3600))), data: timeData("20190829151203", 0x1F, 0x21)},
		"TimeLocal":      {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 0, time.Local)), data: timeData("20190829151203", 0x1F, 0x21)},
		"Fraction":       {val: asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 5, asn1.LocalTime)), wantErr: &EncodeError{}},
		"Proleptic":      {val: asn1.DateTime(time.Date(1500, 8, 29, 15, 12, 3, 0, asn1.LocalTime)), wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.DateTime]{
		// Unmarshal
		"EndOfDay": {data: timeData("20190829240000", 0x1F, 0x21), val: asn1.DateTime(time.Date(2019, 8, 30, 0, 0, 0, 0, asn1.LocalTime))},

		"Extended":       {data: timeData("2019-08-29T15:12:03", 0x1F, 0x21), wantErr: &SyntaxError{}},
		"WithT":          {data: timeData("20190829T151203", 0x1F, 0x21), wantErr: &SyntaxError{}},
		"AfterEndOfDay":  {data: timeData("20190829240001", 0x1F, 0x21), wantErr: &SyntaxError{}},
		"InvalidMinutes": {data: timeData("20190829156003", 0x1F, 0x21), wantErr: &SyntaxError{}},
		"MinuteFraction": {data: timeData("201908291512.5", 0x1F, 0x21), wantErr: &SyntaxError{}},
	})
}

//endregion

//region [UNIVERSAL 34] DURATION

func TestDurationCodec(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[asn1.Duration]{
		// Marshal & Unmarshal
		"Zero":           {val: asn1.Duration(0), data: timeData("T0S", 0x1F, 0x22)},
		"Hour":           {val: asn1.Duration(time.Hour), data: timeData("T1H", 0x1F, 0x22)},
		"Minute":         {val: asn1.Duration(time.Minute), data: timeData("T1M", 0x1F, 0x22)},
		"Second":         {val: asn1.Duration(time.Second), data: timeData("T1S", 0x1F, 0x22)},
		"Mixed":          {val: asn1.Duration(2*time.Hour + 12*time.Minute + 5*time.Second), data: timeData("T2H12M5S", 0x1F, 0x22)},
		"PartialSeconds": {val: asn1.Duration(2*time.Hour + 15*time.Second + 15*time.Millisecond), data: timeData("T2H15.015S", 0x1F, 0x22)},
		"MaxDuration":    {val: asn1.Duration(math.MaxInt64), data: timeData("T2562047H47M16.854775807S", 0x1F, 0x22)},
	}, map[string]testCase[asn1.Duration]{
		// Marshal
		"Negative": {val: asn1.Duration(-time.Hour), wantErr: &EncodeError{}},
	}, map[string]testCase[asn1.Duration]{
		// Unmarshal
		"UnitOverflow": {data: timeData("T2H62M120S", 0x1F, 0x22), val: asn1.Duration(2*time.Hour + 62*time.Minute + 120*time.Second)},
		"Comma":        {data: timeData("T1,5S", 0x1F, 0x22), val: asn1.Duration(1500 * time.Millisecond)},
		"HourFraction": {data: timeData("T0.5H", 0x1F, 0x22), val: asn1.Duration(30 * time.Minute)},

		"WithP":          {data: timeData("PT1H", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"Negative":       {data: timeData("-T1H", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"ComponentSign":  {data: timeData("T2H-32M18S", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"InvalidPartial": {data: timeData("T2H15.015M7S", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"LeadingZero":    {data: timeData("T01H", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"Order":          {data: timeData("T1M1H", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"Repeated":       {data: timeData("T1H1H", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"Days":           {data: timeData("1D", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"Empty":          {data: timeData("T", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"Overflow":       {data: timeData("T9999999999H", 0x1F, 0x22), wantErr: &SyntaxError{}},
		"FractionDigits": {data: timeData("T1.S", 0x1F, 0x22), wantErr: &SyntaxError{}},
	})
}

//endregion

//region type Flag

func TestFlag(t *testing.T) {
	t.Parallel()
	type flagData struct {
		A int
		B Flag `asn1:"optional"`
	}
	t.Run("Absent", func(t *testing.T) {
		t.Parallel()
		var data flagData
		err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x00}, &data)
		if err != nil {
			t.Fatalf("BerDecode() error = %v, wantErr %v", err, nil)
		}
		if data.B != false {
			t.Errorf("BerDecode() = %v, want %v", data.B, false)
		}
	})
	t.Run("Present", func(t *testing.T) {
		t.Parallel()
		var data flagData
		err := Unmarshal([]byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}, &data)
		if err != nil {
			t.Fatalf("BerDecode() error = %v, wantErr %v", err, nil)
		}
		if data.B != true {
			t.Errorf("BerDecode() = %v, want %v", data.B, true)
		}
	})
	t.Run("PresentConstructed", func(t *testing.T) {
		t.Parallel()
		var data flagData
		err := Unmarshal([]byte{0x30, 0x08, 0x02, 0x01, 0x00, 0x30, 0x03, 0x02, 0x01, 0x00}, &data)
		if err != nil {
			t.Fatalf("BerDecode() error = %v, wantErr %v", err, nil)
		}
		if data.B != true {
			t.Errorf("BerDecode() = %v, want %v", data.B, true)
		}
	})
}

//endregion

//region type RawValue

func TestRawValue(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[RawValue]{
		"Primitive":        {val: RawValue{0x46, 0x02, 0x01, 0x02}, data: []byte{0x46, 0x02, 0x01, 0x02}},
		"NonMinimalLength": {val: RawValue{0x04, 0x81, 0x02, 0xAB, 0xCD}, data: []byte{0x04, 0x81, 0x02, 0xAB, 0xCD}},
		"Constructed":      {val: RawValue{0x66, 0x03, 0x02, 0x01, 0x02}, data: []byte{0x66, 0x03, 0x02, 0x01, 0x02}},
		"Indefinite": {val: RawValue{0x66, 0x80, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00},
			data: []byte{0x66, 0x80, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00}},
		"Implicit": {val: RawValue{0x81, 0x01, 0x05}, params: "tag:1", data: []byte{0x81, 0x01, 0x05}},
		"Explicit": {val: RawValue{0x02, 0x01, 0x05}, params: "tag:1,explicit", data: []byte{0xA1, 0x03, 0x02, 0x01, 0x05}},
	}, map[string]testCase[RawValue]{
		"Nil":              {val: nil, wantErr: &EncodeError{}},
		"Truncated":        {val: RawValue{0x04, 0x03, 0x01}, wantErr: &EncodeError{}},
		"TrailingData":     {val: RawValue{0x04, 0x01, 0x01, 0x00}, wantErr: &EncodeError{}},
		"InvalidChild":     {val: RawValue{0x66, 0x02, 0x01, 0x02}, wantErr: &EncodeError{}},
		"EndOfContents":    {val: RawValue{0x00, 0x00}, wantErr: &EncodeError{}},
		"ImplicitMismatch": {val: RawValue{0x02, 0x01, 0x05}, params: "tag:1", wantErr: &EncodeError{}},
	}, map[string]testCase[RawValue]{
		"InvalidConstructed": {data: []byte{0x66, 0x02, 0x01, 0x02}, wantErr: &tlv.SyntaxError{}},
	})
}

func TestRawValue_InStruct(t *testing.T) {
	t.Parallel()
	type S struct {
		A RawValue
		B int
	}
	// The length of the SEQUENCE uses the actual size of the RawValue.
	data := []byte{0x30, 0x07, 0x04, 0x81, 0x01, 0xAB, 0x02, 0x01, 0x05}
	want := S{A: RawValue{0x04, 0x81, 0x01, 0xAB}, B: 5}
	got, err := Marshal(want)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("Marshal() = % X, want % X", got, data)
	}
	var s S
	if err := Unmarshal(data, &s); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !reflect.DeepEqual(s, want) {
		t.Errorf("Unmarshal() = %v, want %v", s, want)
	}
}

func TestRawValue_Header(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		v       RawValue
		want    tlv.Header
		n       int
		wantErr bool
	}{
		"Primitive":        {RawValue{0x02, 0x01, 0x05}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, 2, false},
		"NonMinimalLength": {RawValue{0x04, 0x81, 0x01, 0xAB}, tlv.Header{Tag: asn1.TagOctetString, Length: 1}, 3, false},
		"Indefinite":       {RawValue{0x30, 0x80, 0x00, 0x00}, tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, 2, false},
		"OnlyHeader":       {RawValue{0x02, 0x05}, tlv.Header{Tag: asn1.TagInteger, Length: 5}, 2, false},
		"Empty":            {RawValue{}, tlv.Header{}, 0, true},
		"TruncatedHeader":  {RawValue{0x02}, tlv.Header{}, 0, true},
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
		v    RawValue
		want bool
	}{
		"Primitive":     {RawValue{0x02, 0x01, 0x05}, true},
		"Indefinite":    {RawValue{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00}, true},
		"Empty":         {RawValue{}, false},
		"Truncated":     {RawValue{0x02, 0x02, 0x05}, false},
		"TrailingData":  {RawValue{0x02, 0x01, 0x05, 0x00}, false},
		"MissingEOC":    {RawValue{0x30, 0x80, 0x02, 0x01, 0x05}, false},
		"EndOfContents": {RawValue{0x00, 0x00}, false},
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

func TestMarshal_Map(t *testing.T) {
	t.Parallel()
	if _, err := Marshal(map[int]struct{}{1: {}}); !errors.As(err, new(*UnsupportedTypeError)) {
		t.Errorf("Marshal() error = %v, want UnsupportedTypeError", err)
	}
}

// setOf is a defined type with the underlying type of an asn1.SetOf.
type setOf asn1.SetOf[int]

func TestMarshal_DefinedSetOf(t *testing.T) {
	t.Parallel()
	// Only asn1.SetOf is a SET OF. A defined type is a SEQUENCE OF.
	got, err := Marshal(setOf{1})
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	if want := []byte{0x30, 0x03, 0x02, 0x01, 0x01}; !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
}
