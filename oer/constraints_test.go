package oer_test

import (
	"bytes"
	"errors"
	"io"
	"math"
	"math/big"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func intSchema(c *asn1.Constraints) asn1.Option {
	return asn1.WithSchema(&asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: c,
	})
}

func TestIntegerConstraints(t *testing.T) {
	t.Parallel()

	t.Run("FixedUnsignedWidths", func(t *testing.T) {
		t.Parallel()
		// 1-byte unsigned: 0..255
		optU8 := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}})
		roundTripCheck(t, uint8(0), []byte{0x00}, optU8)
		roundTripCheck(t, uint8(255), []byte{0xFF}, optU8)
		roundTripCheck(t, int64(200), []byte{0xC8}, optU8)

		// 2-byte unsigned: 0..256 and 0..65535
		optU16Min := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 256}})
		roundTripCheck(t, uint16(256), []byte{0x01, 0x00}, optU16Min)
		optU16Max := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: math.MaxUint16}})
		roundTripCheck(t, uint16(math.MaxUint16), []byte{0xFF, 0xFF}, optU16Max)

		// 4-byte unsigned: 0..65536 and 0..MaxUint32
		optU32Min := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 65536}})
		roundTripCheck(t, uint32(65536), []byte{0x00, 0x01, 0x00, 0x00}, optU32Min)
		optU32Max := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: math.MaxUint32}})
		roundTripCheck(t, uint32(math.MaxUint32), []byte{0xFF, 0xFF, 0xFF, 0xFF}, optU32Max)

		// 8-byte unsigned: 0..MaxUint32+1 and 0..MaxUint64
		optU64Min := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: uint64(math.MaxUint32) + 1}})
		roundTripCheck(t, uint64(math.MaxUint32)+1, []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, optU64Min)
		optU64Max := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: uint64(math.MaxUint64)}})
		roundTripCheck(t, uint64(math.MaxUint64), []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, optU64Max)
	})

	t.Run("FixedSignedWidths", func(t *testing.T) {
		t.Parallel()
		// 1-byte signed: -128..127
		optI8 := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: -128, Upper: 127}})
		roundTripCheck(t, int8(-128), []byte{0x80}, optI8)
		roundTripCheck(t, int8(127), []byte{0x7F}, optI8)
		roundTripCheck(t, int8(-1), []byte{0xFF}, optI8)

		// 2-byte signed: -129..127, -128..128, MinInt16..MaxInt16
		optI16A := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: -129, Upper: 127}})
		roundTripCheck(t, int16(-129), []byte{0xFF, 0x7F}, optI16A)
		optI16B := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: -128, Upper: 128}})
		roundTripCheck(t, int16(128), []byte{0x00, 0x80}, optI16B)
		optI16Full := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: math.MinInt16, Upper: math.MaxInt16}})
		roundTripCheck(t, int16(math.MinInt16), []byte{0x80, 0x00}, optI16Full)

		// 4-byte signed: MinInt32..MaxInt32
		optI32 := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: math.MinInt32, Upper: math.MaxInt32}})
		roundTripCheck(t, int32(math.MinInt32), []byte{0x80, 0x00, 0x00, 0x00}, optI32)
		roundTripCheck(t, int32(math.MaxInt32), []byte{0x7F, 0xFF, 0xFF, 0xFF}, optI32)

		// 8-byte signed: MinInt64..MaxInt64
		optI64 := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: math.MinInt64, Upper: math.MaxInt64}})
		roundTripCheck(t, int64(math.MinInt64), []byte{0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, optI64)
		roundTripCheck(t, int64(math.MaxInt64), []byte{0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, optI64)
	})

	t.Run("VariableUnsigned", func(t *testing.T) {
		t.Parallel()
		// 0..MAX uses variable-size unsigned: 128 -> 01 80 (not 02 00 80), 0 -> 01 00.
		optNonNeg := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0}})
		roundTripCheck(t, uint64(0), []byte{0x01, 0x00}, optNonNeg, oer.Canonical)
		roundTripCheck(t, uint64(128), []byte{0x01, 0x80}, optNonNeg, oer.Canonical)
		roundTripCheck(t, uint64(255), []byte{0x01, 0xFF}, optNonNeg, oer.Canonical)
		roundTripCheck(t, uint64(256), []byte{0x02, 0x01, 0x00}, optNonNeg, oer.Canonical)
		roundTripCheck(t, uint64(math.MaxUint64), []byte{0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, optNonNeg, oer.Canonical)

		// 0..2^64 exceeds uint64 -> variable-size unsigned.
		twoPow64 := new(big.Int).Lsh(big.NewInt(1), 64)
		optBigUpper := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: twoPow64}})
		got, err := oer.Marshal(twoPow64, optBigUpper)
		if err != nil {
			t.Fatalf("Marshal(2^64) error = %v", err)
		}
		want := []byte{0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		if !bytes.Equal(got, want) {
			t.Fatalf("Marshal(2^64) = % X, want % X", got, want)
		}
		var dst big.Int
		if err := oer.Unmarshal(want, &dst, optBigUpper, oer.Canonical); err != nil {
			t.Fatalf("Unmarshal(2^64) error = %v", err)
		}
		if dst.Cmp(twoPow64) != 0 {
			t.Errorf("Unmarshal(2^64) = %s, want %s", &dst, twoPow64)
		}

		// BASIC-OER non-minimal variable unsigned vs COER rejection.
		var u uint64
		if err := oer.Unmarshal([]byte{0x03, 0x00, 0x00, 0x80}, &u, optNonNeg); err != nil {
			t.Fatalf("BASIC Unmarshal(padded var uint) error = %v", err)
		}
		if u != 128 {
			t.Errorf("Unmarshal() = %d, want 128", u)
		}
		var se *oer.SyntaxError
		if err := oer.Unmarshal([]byte{0x03, 0x00, 0x00, 0x80}, &u, optNonNeg, oer.RequireMinimalIntegers(true)); !errors.As(err, &se) {
			t.Errorf("COER Unmarshal(padded var uint) error = %v, want *oer.SyntaxError", err)
		}
		if err := oer.Unmarshal([]byte{0x00}, &u, optNonNeg); !errors.As(err, &se) {
			t.Errorf("Unmarshal(empty var uint) error = %v, want *oer.SyntaxError", err)
		}
	})

	t.Run("VariableSignedUpperOnlyAndBigBounds", func(t *testing.T) {
		t.Parallel()
		// MIN..100 -> lower is nil -> variable-size signed.
		optUpperOnly := intSchema(&asn1.Constraints{Value: asn1.Bounds{Upper: 100}})
		roundTripCheck(t, int64(50), []byte{0x01, 0x32}, optUpperOnly)
		roundTripCheck(t, int64(-1), []byte{0x01, 0xFF}, optUpperOnly)

		// (MinInt64-1)..MaxInt64 -> does not fit int64 -> variable-size signed.
		minMinusOne := new(big.Int).Sub(big.NewInt(math.MinInt64), big.NewInt(1))
		optBeyondI64 := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: minMinusOne, Upper: math.MaxInt64}})
		roundTripCheck(t, int64(5), []byte{0x01, 0x05}, optBeyondI64)
	})

	t.Run("BoundsEnforcedWithinFixedWidth", func(t *testing.T) {
		t.Parallel()
		opt := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 100}})
		roundTripCheck(t, uint8(50), []byte{0x32}, opt)

		var ee *oer.EncodeError
		if _, err := oer.Marshal(uint8(101), opt); !errors.As(err, &ee) {
			t.Errorf("Marshal(101) error = %v, want *oer.EncodeError", err)
		}
		var got uint8
		var ste *oer.StructuralError
		if err := oer.Unmarshal([]byte{0x65}, &got, opt); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(101) error = %v, want *oer.StructuralError", err)
		}
	})

	t.Run("ExtensibleAndSerialConstraints", func(t *testing.T) {
		t.Parallel()
		// Extensible value constraint is ignored for wire layout (Rec. ITU-T
		// X.696, section 10.4, Note 2).
		extOpt := intSchema(&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}, Extensible: true})
		roundTripCheck(t, int64(5), []byte{0x01, 0x05}, extOpt)
		roundTripCheck(t, int64(128), []byte{0x02, 0x00, 0x80}, extOpt)
		roundTripCheck(t, int64(300), []byte{0x02, 0x01, 0x2C}, extOpt)

		// Enclosing non-extensible serial constraint restores fixed width via EffectiveValue.
		merged, err := (asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}}).Merge(
			asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}, Extensible: true},
		)
		if err != nil {
			t.Fatalf("Merge() error = %v", err)
		}
		serialOpt := intSchema(&merged)
		roundTripCheck(t, uint8(50), []byte{0x32}, serialOpt)
		roundTripCheck(t, uint8(200), []byte{0xC8}, serialOpt)
	})
}

func TestBitStringConstraints(t *testing.T) {
	t.Parallel()

	t.Run("FixedSizeUnnamed", func(t *testing.T) {
		t.Parallel()
		// SIZE(0): 0 bytes.
		opt0 := asn1.WithSchema(&asn1.Schema{
			Builtin:     asn1.BuiltinBitString,
			Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 0}},
		})
		roundTripCheck(t, asn1.BitString{}, []byte{}, opt0)

		// SIZE(5): 1 byte, no length, no unused-bits byte, 3 trailing unused bits must be 0.
		opt5 := asn1.WithSchema(&asn1.Schema{
			Builtin:     asn1.BuiltinBitString,
			Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 5, Upper: 5}},
		})
		roundTripCheck(t, asn1.BitString{Bytes: []byte{0xA8}, BitLength: 5}, []byte{0xA8}, opt5, oer.Canonical)

		var bs asn1.BitString
		var se *oer.SyntaxError
		if err := oer.Unmarshal([]byte{0xA9}, &bs, opt5); !errors.As(err, &se) {
			t.Errorf("Unmarshal(fixed SIZE(5) non-zero unused bit) error = %v, want *oer.SyntaxError", err)
		}

		// SIZE(10): 2 bytes.
		opt10 := asn1.WithSchema(&asn1.Schema{
			Builtin:     asn1.BuiltinBitString,
			Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 10, Upper: 10}},
		})
		roundTripCheck(t, asn1.BitString{Bytes: []byte{0xFF, 0xC0}, BitLength: 10}, []byte{0xFF, 0xC0}, opt10)
	})

	t.Run("FixedSizeNamedNumbers", func(t *testing.T) {
		t.Parallel()
		named := []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 9}}

		// uint16 with fixed SIZE(10): 2 bytes, bottom 6 bits 0.
		opt10 := asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: named,
			Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 10, Upper: 10}},
		})
		roundTripCheck(t, uint16(0b10_0000_0001), []byte{0x80, 0x40}, opt10, oer.Canonical)

		// uint16 with fixed SIZE(20): 3 bytes, padded with zero byte.
		opt20 := asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: named,
			Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 20, Upper: 20}},
		})
		roundTripCheck(t, uint16(0b10_0000_0001), []byte{0x80, 0x40, 0x00}, opt20, oer.Canonical)

		// Fixed SIZE(0) with NamedNumbers allows uint8(0) -> 0 bytes.
		opt0 := asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: named,
			Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 0}},
		})
		roundTripCheck(t, uint8(0), []byte{}, opt0, oer.Canonical)

		// Fixed SIZE(8) with NamedNumbers under COER: all-zero 0x00 must be
		// accepted (section 31.6 is variable-length only).
		opt8 := asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: named,
			Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 8, Upper: 8}},
		})
		roundTripCheck(t, uint8(0), []byte{0x00}, opt8, oer.Canonical)
	})

	t.Run("VariableSizeUnnamedPreservesBitLenForUint", func(t *testing.T) {
		t.Parallel()
		opt := asn1.WithSchema(&asn1.Schema{
			Builtin:     asn1.BuiltinBitString,
			Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 4, Upper: 8}},
		})
		// 4 zero bits decoded into uint8 must pass SIZE(4..8) (bitLen=4, even though bits.Len64(0)==0).
		var u uint8
		if err := oer.Unmarshal([]byte{0x02, 0x04, 0x00}, &u, opt); err != nil {
			t.Fatalf("Unmarshal(4 zero bits into uint8) error = %v", err)
		}
		if u != 0 {
			t.Errorf("Unmarshal() = %d, want 0", u)
		}
		// 3 bits into uint8 must fail SIZE(4..8) with StructuralError.
		var ste *oer.StructuralError
		if err := oer.Unmarshal([]byte{0x02, 0x05, 0x80}, &u, opt); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(3 bits into SIZE(4..8)) error = %v, want *oer.StructuralError", err)
		}
		// 9 bits into uint8 must fail SIZE(4..8) with StructuralError.
		if err := oer.Unmarshal([]byte{0x03, 0x07, 0x80, 0x00}, &u, opt); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(9 bits into SIZE(4..8)) error = %v, want *oer.StructuralError", err)
		}
	})

	t.Run("VariableSizeNamedNumbersBasicVsCanonical", func(t *testing.T) {
		t.Parallel()
		named := []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 4}}
		optRange := asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: named,
			Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 4, Upper: 8}},
		})

		// BASIC-OER: pads short BitString up to minSize=4.
		got, err := oer.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 2}, optRange)
		if err != nil {
			t.Fatalf("BASIC Marshal(short named) error = %v", err)
		}
		if !bytes.Equal(got, []byte{0x02, 0x04, 0x80}) {
			t.Errorf("BASIC Marshal(short named) = % X, want 02 04 80", got)
		}

		// Padding does not encode set bits after BitLength.
		optLong := asn1.WithSchema(&asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: named,
			Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 80, Upper: 96}},
		})
		got, err = oer.Marshal(asn1.BitString{Bytes: []byte{0x80, 0, 0, 0, 0, 0, 0, 0, 0xBF}, BitLength: 66}, optLong, oer.Canonical)
		if err != nil {
			t.Fatalf("COER Marshal(long named) error = %v", err)
		}
		if want := []byte{0x0B, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x80, 0}; !bytes.Equal(got, want) {
			t.Errorf("COER Marshal(long named) = % X, want % X", got, want)
		}

		// BASIC-OER: trims uint16 (16 bits > maxSize=8) down to fit [4, 8].
		got, err = oer.Marshal(uint16(1), optRange)
		if err != nil {
			t.Fatalf("BASIC Marshal(uint16 named) error = %v", err)
		}
		if !bytes.Equal(got, []byte{0x02, 0x00, 0x80}) {
			t.Errorf("BASIC Marshal(uint16 named) = % X, want 02 00 80", got)
		}

		// COER: trims trailing zeros down to minSize=4.
		got, err = oer.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 7}, optRange, oer.Canonical)
		if err != nil {
			t.Fatalf("COER Marshal(trailing zeros) error = %v", err)
		}
		if !bytes.Equal(got, []byte{0x02, 0x04, 0x80}) {
			t.Errorf("COER Marshal(trailing zeros) = % X, want 02 04 80", got)
		}

		// COER decode: 4 all-zero bits OK (bitLen == minSize); 5 bits ending in 1 OK;
		// 5 bits ending in 0 rejected; 3 bits (< minSize) rejected.
		var u uint8
		if err := oer.Unmarshal([]byte{0x02, 0x04, 0x00}, &u, optRange, oer.Canonical); err != nil {
			t.Fatalf("COER Unmarshal(4 zero bits) error = %v", err)
		}
		if err := oer.Unmarshal([]byte{0x02, 0x03, 0x08}, &u, optRange, oer.Canonical); err != nil {
			t.Fatalf("COER Unmarshal(5 bits ending in 1) error = %v", err)
		}
		if u != 1<<4 {
			t.Errorf("COER Unmarshal(5 bits ending in 1) = %#x, want %#x", u, 1<<4)
		}
		var se *oer.SyntaxError
		if err := oer.Unmarshal([]byte{0x02, 0x03, 0x80}, &u, optRange, oer.Canonical); !errors.As(err, &se) {
			t.Errorf("COER Unmarshal(5 bits ending in 0) error = %v, want *oer.SyntaxError", err)
		}
		if err := oer.Unmarshal([]byte{0x02, 0x05, 0x80}, &u, optRange, oer.Canonical); !errors.As(err, &se) {
			t.Errorf("COER Unmarshal(3 bits < minSize) error = %v, want *oer.SyntaxError", err)
		}
		if err := oer.Unmarshal([]byte{0x01, 0x00}, &u, optRange, oer.Canonical); !errors.As(err, &se) {
			t.Errorf("COER Unmarshal(0 bits < minSize) error = %v, want *oer.SyntaxError", err)
		}

		// Unconstrained NamedNumbers (minSize=0): COER trims all zeros to 01 00 and rejects trailing zeros.
		optNamed := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinBitString, NamedNumbers: named})
		got, err = oer.Marshal(uint8(0), optNamed, oer.Canonical)
		if err != nil {
			t.Fatalf("COER Marshal(0 named) error = %v", err)
		}
		if !bytes.Equal(got, []byte{0x01, 0x00}) {
			t.Errorf("COER Marshal(0 named) = % X, want 01 00", got)
		}
		if err := oer.Unmarshal([]byte{0x02, 0x07, 0x00}, &u, optNamed, oer.Canonical); !errors.As(err, &se) {
			t.Errorf("COER Unmarshal(1 zero bit named) error = %v, want *oer.SyntaxError", err)
		}
	})
}

func TestRealConstraints(t *testing.T) {
	t.Parallel()
	realSchema := func(base, mantissa, minExp, maxExp int) asn1.Option {
		c := &asn1.Constraints{Base: base, Exponent: asn1.Bounds{Lower: minExp, Upper: maxExp}}
		if mantissa > 0 {
			c.Mantissa = asn1.Bounds{Lower: -mantissa, Upper: mantissa}
		}
		return asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinReal, Constraints: c})
	}
	binary32 := []byte{0x3F, 0xC0, 0x00, 0x00}
	binary64 := []byte{0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	der := []byte{0x03, 0x80, 0xFF, 0x03}

	t.Run("Format", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			opt  asn1.Option
			want []byte
		}{
			"SpecExample32":       {realSchema(2, 99999, -20, 20), binary32},
			"SpecExample64":       {realSchema(2, 999999999999, -20, 20), binary64},
			"Binary32Limits":      {realSchema(2, 1<<24-1, -149, 104), binary32},
			"Binary32Mantissa":    {realSchema(2, 1<<24, -149, 104), binary64},
			"Binary32MinExponent": {realSchema(2, 1<<24-1, -150, 104), binary64},
			"Binary32MaxExponent": {realSchema(2, 1<<24-1, -149, 105), binary64},
			"Binary64Limits":      {realSchema(2, 1<<53-1, -1074, 971), binary64},
			"Binary64Mantissa":    {realSchema(2, 1<<53, -1074, 971), der},
			"Binary64MinExponent": {realSchema(2, 1<<53-1, -1075, 971), der},
			"Binary64MaxExponent": {realSchema(2, 1<<53-1, -1074, 972), der},
			"AnyBase":             {realSchema(0, 99999, -20, 20), der},
			"AnyMantissa":         {realSchema(2, 0, -20, 20), der},
			"Base10":              {realSchema(10, 99999, -20, 20), []byte("\x07\x0315.E-1")},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				roundTripCheck(t, 1.5, tc.want, tc.opt)
				roundTripCheck(t, float32(1.5), tc.want, tc.opt, oer.Canonical)

				if got, err := oer.Marshal(big.NewFloat(1.5), tc.opt); err != nil || !bytes.Equal(got, tc.want) {
					t.Errorf("Marshal(big.Float) = (% X, %v), want % X", got, err, tc.want)
				}
				// The precision of the destination does not limit the result.
				got := new(big.Float).SetPrec(1)
				if err := oer.Unmarshal(tc.want, got, tc.opt); err != nil || got.Cmp(big.NewFloat(1.5)) != 0 {
					t.Errorf("Unmarshal() into big.Float = (%v, %v), want 1.5", got, err)
				}
			})
		}
	})

	t.Run("SpecialValues", func(t *testing.T) {
		t.Parallel()
		single, double := realSchema(2, 1<<24-1, -149, 104), realSchema(2, 1<<53-1, -1074, 971)
		roundTripCheck(t, 0.0, []byte{0x00, 0x00, 0x00, 0x00}, single)
		roundTripCheck(t, math.Copysign(0, -1), []byte{0x80, 0x00, 0x00, 0x00}, single)
		roundTripCheck(t, math.Inf(1), []byte{0x7F, 0x80, 0x00, 0x00}, single)
		roundTripCheck(t, math.Inf(-1), []byte{0xFF, 0xF0, 0, 0, 0, 0, 0, 0}, double)
		roundTripCheck(t, float32(math.SmallestNonzeroFloat32), []byte{0x00, 0x00, 0x00, 0x01}, single)
		roundTripCheck(t, math.MaxFloat64, []byte{0x7F, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, double)

		nan := []byte{0x7F, 0xF8, 0, 0, 0, 0, 0, 0}
		if got, err := oer.Marshal(math.NaN(), double); err != nil || !bytes.Equal(got, nan) {
			t.Errorf("Marshal(NaN) = (% X, %v), want % X", got, err, nan)
		}
		var f float64
		if err := oer.Unmarshal(nan, &f, double); err != nil || !math.IsNaN(f) {
			t.Errorf("Unmarshal(NaN) = (%v, %v), want NaN", f, err)
		}
		if err := oer.Unmarshal(nan, new(big.Float), double); !errors.As(err, new(*oer.StructuralError)) {
			t.Errorf("Unmarshal(NaN) into big.Float error = %v, want *oer.StructuralError", err)
		}
	})

	t.Run("Errors", func(t *testing.T) {
		t.Parallel()
		single, double := realSchema(2, 1<<24-1, -149, 104), realSchema(2, 1<<53-1, -1074, 971)
		if _, err := oer.Marshal(0.1, single); !errors.As(err, new(*oer.EncodeError)) {
			t.Errorf("Marshal(inexact value) error = %v, want *oer.EncodeError", err)
		}
		var f32 float32
		data := []byte{0x7F, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
		if err := oer.Unmarshal(data, &f32, double); !errors.As(err, new(*oer.StructuralError)) {
			t.Errorf("Unmarshal(MaxFloat64) into float32 error = %v, want *oer.StructuralError", err)
		}
		var f64 float64
		if err := oer.Unmarshal(binary32, &f64, realSchema(2, 2, -20, 20)); !errors.As(err, new(*oer.StructuralError)) {
			t.Errorf("Unmarshal(mantissa out of bounds) error = %v, want *oer.StructuralError", err)
		}
		if err := oer.Unmarshal(der, &f64, realSchema(10, 99999, -20, 20)); !errors.As(err, new(*oer.StructuralError)) {
			t.Errorf("Unmarshal(wrong base) error = %v, want *oer.StructuralError", err)
		}
		if err := oer.Unmarshal(binary32[:3], &f64, single); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("Unmarshal(truncated) error = %v, want io.ErrUnexpectedEOF", err)
		}
	})
}

func TestCharStringConstraints(t *testing.T) {
	t.Parallel()
	schema := func(builtin asn1.Builtin, lower, upper int) asn1.Option {
		return asn1.WithSchema(&asn1.Schema{
			Builtin:     builtin,
			Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: lower, Upper: upper}},
		})
	}

	// Only known-multiplier types have a fixed-size encoding.
	tests := map[string]struct {
		builtin asn1.Builtin
		want    []byte
	}{
		"IA5String":       {asn1.BuiltinIA5String, []byte{'1', '2'}},
		"VisibleString":   {asn1.BuiltinVisibleString, []byte{'1', '2'}},
		"PrintableString": {asn1.BuiltinPrintableString, []byte{'1', '2'}},
		"NumericString":   {asn1.BuiltinNumericString, []byte{'1', '2'}},
		"BMPString":       {asn1.BuiltinBMPString, []byte{0, '1', 0, '2'}},
		"UniversalString": {asn1.BuiltinUniversalString, []byte{0, 0, 0, '1', 0, 0, 0, '2'}},
		"UTF8String":      {asn1.BuiltinUTF8String, []byte{2, '1', '2'}},
		"TeletexString":   {asn1.BuiltinTeletexString, []byte{2, '1', '2'}},
		"VideotexString":  {asn1.BuiltinVideotexString, []byte{2, '1', '2'}},
		"GraphicString":   {asn1.BuiltinGraphicString, []byte{2, '1', '2'}},
		"GeneralString":   {asn1.BuiltinGeneralString, []byte{2, '1', '2'}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			roundTripCheck(t, "12", tc.want, schema(tc.builtin, 2, 2))
			if _, err := oer.Marshal("1", schema(tc.builtin, 2, 2)); !errors.As(err, new(*oer.EncodeError)) {
				t.Errorf("Marshal(short string) error = %v, want *oer.EncodeError", err)
			}
		})
	}

	roundTripCheck(t, "", []byte{}, schema(asn1.BuiltinIA5String, 0, 0))
	roundTripCheck(t, "12", []byte{2, '1', '2'}, schema(asn1.BuiltinIA5String, 1, 2))

	var s string
	if err := oer.Unmarshal([]byte{3, '1', '2', '3'}, &s, schema(asn1.BuiltinIA5String, 1, 2)); !errors.As(err, new(*oer.StructuralError)) {
		t.Errorf("Unmarshal(long string) error = %v, want *oer.StructuralError", err)
	}
	if err := oer.Unmarshal([]byte{'1'}, &s, schema(asn1.BuiltinIA5String, 2, 2)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Unmarshal(truncated) error = %v, want io.ErrUnexpectedEOF", err)
	}

	alphabet := asn1.WithSchema(&asn1.Schema{
		Builtin:     asn1.BuiltinIA5String,
		Constraints: &asn1.Constraints{Alphabet: "ab"},
	})
	roundTripCheck(t, "ab", []byte{2, 'a', 'b'}, alphabet)
	if err := oer.Unmarshal([]byte{1, 'c'}, &s, alphabet); !errors.As(err, new(*oer.StructuralError)) {
		t.Errorf("Unmarshal(character not in alphabet) error = %v, want *oer.StructuralError", err)
	}
}
