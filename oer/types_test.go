package oer_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/big"
	"reflect"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func bigInt(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("invalid big.Int: " + s)
	}
	return v
}

func TestInteger(t *testing.T) {
	t.Parallel()

	t.Run("Int64RoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  int64
			want []byte
		}{
			"Zero":       {0, []byte{0x01, 0x00}},
			"One":        {1, []byte{0x01, 0x01}},
			"MaxInt8":    {127, []byte{0x01, 0x7F}},
			"128":        {128, []byte{0x02, 0x00, 0x80}},
			"255":        {255, []byte{0x02, 0x00, 0xFF}},
			"256":        {256, []byte{0x02, 0x01, 0x00}},
			"MinusOne":   {-1, []byte{0x01, 0xFF}},
			"MinInt8":    {-128, []byte{0x01, 0x80}},
			"Minus129":   {-129, []byte{0x02, 0xFF, 0x7F}},
			"Minus256":   {-256, []byte{0x02, 0xFF, 0x00}},
			"Minus257":   {-257, []byte{0x02, 0xFE, 0xFF}},
			"MaxInt64":   {math.MaxInt64, []byte{0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
			"MinInt64":   {math.MinInt64, []byte{0x08, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
			"PersonnelN": {51, []byte{0x01, 0x33}},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				roundTripCheck(t, tc.val, tc.want)
				roundTripCheck(t, tc.val, tc.want, oer.Canonical)
			})
		}
	})

	t.Run("Uint64RoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  uint64
			want []byte
		}{
			"Zero":       {0, []byte{0x01, 0x00}},
			"MaxInt64":   {math.MaxInt64, []byte{0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
			"HighBit":    {1 << 63, []byte{0x09, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
			"MaxUint64":  {math.MaxUint64, []byte{0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
			"Uint128Val": {128, []byte{0x02, 0x00, 0x80}},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				roundTripCheck(t, tc.val, tc.want)
				roundTripCheck(t, tc.val, tc.want, oer.Canonical)
			})
		}
	})

	t.Run("BigIntRoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  *big.Int
			want []byte
		}{
			"Zero":           {big.NewInt(0), []byte{0x01, 0x00}},
			"MinusOne":       {big.NewInt(-1), []byte{0x01, 0xFF}},
			"Minus128":       {big.NewInt(-128), []byte{0x01, 0x80}},
			"Minus129":       {big.NewInt(-129), []byte{0x02, 0xFF, 0x7F}},
			"128":            {big.NewInt(128), []byte{0x02, 0x00, 0x80}},
			"2Pow64":         {bigInt("18446744073709551616"), []byte{0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
			"Minus2Pow63Sub": {bigInt("-9223372036854775809"), []byte{0x09, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
			"BigPos":         {new(big.Int).Lsh(big.NewInt(1), 71), []byte{0x0A, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
			"BigPosPad":      {new(big.Int).Lsh(big.NewInt(1), 72), []byte{0x0A, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
			"BigNeg":         {new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 72)), []byte{0x0A, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := oer.Marshal(tc.val)
				if err != nil {
					t.Fatalf("Marshal() error = %v", err)
				}
				if !bytes.Equal(got, tc.want) {
					t.Fatalf("Marshal() = % X, want % X", got, tc.want)
				}
				var dst big.Int
				if err := oer.Unmarshal(tc.want, &dst, oer.Canonical); err != nil {
					t.Fatalf("Unmarshal(Canonical) error = %v", err)
				}
				if dst.Cmp(tc.val) != 0 {
					t.Errorf("Unmarshal() = %s, want %s", &dst, tc.val)
				}
			})
		}
	})

	t.Run("BasicNonMinimalVsCanonical", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			data []byte
			want int64
		}{
			"PaddedZero":     {[]byte{0x02, 0x00, 0x00}, 0},
			"PaddedPos":      {[]byte{0x03, 0x00, 0x00, 0x05}, 5},
			"PaddedPos7F":    {[]byte{0x02, 0x00, 0x7F}, 127},
			"PaddedNegOne":   {[]byte{0x03, 0xFF, 0xFF, 0xFF}, -1},
			"PaddedMinInt8":  {[]byte{0x02, 0xFF, 0x80}, -128},
			"PaddedMinInt64": {[]byte{0x0A, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, math.MinInt64},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var got int64
				if err := oer.Unmarshal(tc.data, &got); err != nil {
					t.Fatalf("BASIC Unmarshal() error = %v", err)
				}
				if got != tc.want {
					t.Errorf("BASIC Unmarshal() = %d, want %d", got, tc.want)
				}
				var se *oer.SyntaxError
				if err := oer.Unmarshal(tc.data, &got, oer.RequireMinimalIntegers(true)); !errors.As(err, &se) {
					t.Errorf("COER Unmarshal() error = %v, want *oer.SyntaxError", err)
				}
			})
		}

		// BASIC-OER padded 10-byte uint64 (1<<63) strips leading zeros before overflow check.
		paddedHighBit := []byte{0x0A, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		var u uint64
		if err := oer.Unmarshal(paddedHighBit, &u); err != nil {
			t.Fatalf("BASIC Unmarshal(padded uint64) error = %v", err)
		}
		if u != 1<<63 {
			t.Errorf("BASIC Unmarshal(padded uint64) = %d, want %d", u, uint64(1<<63))
		}
		var se *oer.SyntaxError
		if err := oer.Unmarshal(paddedHighBit, &u, oer.RequireMinimalIntegers(true)); !errors.As(err, &se) {
			t.Errorf("COER Unmarshal(padded uint64) error = %v, want *oer.SyntaxError", err)
		}

		// BASIC-OER padded big.Int (>8 bytes) vs COER rejection.
		var bi big.Int
		if err := oer.Unmarshal(paddedHighBit, &bi); err != nil {
			t.Fatalf("BASIC Unmarshal(padded big.Int) error = %v", err)
		}
		if bi.Uint64() != 1<<63 {
			t.Errorf("BASIC Unmarshal(padded big.Int) = %s, want %d", &bi, uint64(1<<63))
		}
		if err := oer.Unmarshal(paddedHighBit, &bi, oer.RequireMinimalIntegers(true)); !errors.As(err, &se) {
			t.Errorf("COER Unmarshal(padded big.Int) error = %v, want *oer.SyntaxError", err)
		}
	})

	t.Run("DecodeErrors", func(t *testing.T) {
		t.Parallel()
		t.Run("Empty", func(t *testing.T) {
			t.Parallel()
			var got int64
			var se *oer.SyntaxError
			if err := oer.Unmarshal([]byte{0x00}, &got); !errors.As(err, &se) {
				t.Errorf("Unmarshal(empty int) error = %v, want *oer.SyntaxError", err)
			}
		})
		t.Run("Truncated", func(t *testing.T) {
			t.Parallel()
			var got int64
			if err := oer.Unmarshal([]byte{0x02, 0x01}, &got); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("Unmarshal(truncated int) error = %v, want io.ErrUnexpectedEOF", err)
			}
		})
		t.Run("OverflowInt8", func(t *testing.T) {
			t.Parallel()
			var got int8
			var ste *oer.StructuralError
			if err := oer.Unmarshal([]byte{0x02, 0x00, 0x80}, &got); !errors.As(err, &ste) {
				t.Errorf("Unmarshal(128 into int8) error = %v, want *oer.StructuralError", err)
			}
		})
		t.Run("OverflowInt64Neg", func(t *testing.T) {
			t.Parallel()
			var got int64
			var ste *oer.StructuralError
			// -2^63 - 1
			data := []byte{0x09, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
			if err := oer.Unmarshal(data, &got); !errors.As(err, &ste) {
				t.Errorf("Unmarshal(-2^63-1 into int64) error = %v, want *oer.StructuralError", err)
			}
		})
		t.Run("OverflowInt64Pos", func(t *testing.T) {
			t.Parallel()
			var got int64
			var ste *oer.StructuralError
			data := []byte{0x09, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
			if err := oer.Unmarshal(data, &got); !errors.As(err, &ste) {
				t.Errorf("Unmarshal(2^63 into int64) error = %v, want *oer.StructuralError", err)
			}
		})
		t.Run("NegativeIntoUint64", func(t *testing.T) {
			t.Parallel()
			var got uint64
			var ste *oer.StructuralError
			if err := oer.Unmarshal([]byte{0x01, 0xFF}, &got); !errors.As(err, &ste) {
				t.Errorf("Unmarshal(-1 into uint64) error = %v, want *oer.StructuralError", err)
			}
		})
		t.Run("OverflowUint64", func(t *testing.T) {
			t.Parallel()
			var got uint64
			var ste *oer.StructuralError
			data := []byte{0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
			if err := oer.Unmarshal(data, &got); !errors.As(err, &ste) {
				t.Errorf("Unmarshal(2^64 into uint64) error = %v, want *oer.StructuralError", err)
			}
		})
	})
}

func TestEnumerated(t *testing.T) {
	t.Parallel()
	enumOpt := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinEnumerated})

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  int64
			want []byte
		}{
			"Zero":     {0, []byte{0x00}},
			"One":      {1, []byte{0x01}},
			"MaxShort": {127, []byte{0x7F}},
			"MinLong":  {128, []byte{0x82, 0x00, 0x80}},
			"255":      {255, []byte{0x82, 0x00, 0xFF}},
			"256":      {256, []byte{0x82, 0x01, 0x00}},
			"MinusOne": {-1, []byte{0x81, 0xFF}},
			"MinInt8":  {-128, []byte{0x81, 0x80}},
			"Minus129": {-129, []byte{0x82, 0xFF, 0x7F}},
			"Minus256": {-256, []byte{0x82, 0xFF, 0x00}},
			"MaxInt64": {math.MaxInt64, []byte{0x88, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
			"MinInt64": {math.MinInt64, []byte{0x88, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				roundTripCheck(t, tc.val, tc.want, enumOpt)
				roundTripCheck(t, tc.val, tc.want, enumOpt, oer.Canonical)
			})
		}

		// Uint64 high bit and big.Int ENUMERATED.
		roundTripCheck(t, uint64(1<<63), []byte{0x89, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, enumOpt, oer.Canonical)
		roundTripCheck(t, uint64(5), []byte{0x05}, enumOpt, oer.Canonical)
	})

	t.Run("BasicNonMinimalVsCanonical", func(t *testing.T) {
		t.Parallel()
		// 0xFF (127 subsequent octets) is valid in BASIC-OER per Rec. ITU-T
		// X.696, section 11.4.
		long127 := make([]byte, 128)
		long127[0] = 0xFF
		long127[127] = 0x07

		tests := map[string]struct {
			data []byte
			want int64
		}{
			"LongFormZero":  {[]byte{0x81, 0x00}, 0},
			"LongForm5":     {[]byte{0x81, 0x05}, 5},
			"LongForm127":   {[]byte{0x81, 0x7F}, 127},
			"PaddedPos":     {[]byte{0x82, 0x00, 0x05}, 5},
			"PaddedNeg":     {[]byte{0x82, 0xFF, 0xFF}, -1},
			"PaddedMinInt8": {[]byte{0x82, 0xFF, 0x80}, -128},
			"Length127":     {long127, 7},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var got int64
				if err := oer.Unmarshal(tc.data, &got, enumOpt); err != nil {
					t.Fatalf("BASIC Unmarshal() error = %v", err)
				}
				if got != tc.want {
					t.Errorf("BASIC Unmarshal() = %d, want %d", got, tc.want)
				}
				var se *oer.SyntaxError
				if err := oer.Unmarshal(tc.data, &got, enumOpt, oer.RequireMinimalIntegers(true)); !errors.As(err, &se) {
					t.Errorf("COER Unmarshal() error = %v, want *oer.SyntaxError", err)
				}
			})
		}
	})

	t.Run("InvalidAndClosed", func(t *testing.T) {
		t.Parallel()
		var got int64
		var se *oer.SyntaxError
		if err := oer.Unmarshal([]byte{0x80}, &got, enumOpt); !errors.As(err, &se) {
			t.Errorf("Unmarshal(0x80) error = %v, want *oer.SyntaxError", err)
		}

		closedOpt := asn1.WithSchema(&asn1.Schema{
			Builtin: asn1.BuiltinEnumerated,
			NamedNumbers: []asn1.NamedNumber{
				{Name: "a", Value: 0},
				{Name: "b", Value: 2},
			},
		})
		roundTripCheck(t, int64(2), []byte{0x02}, closedOpt)

		var ee *oer.EncodeError
		if _, err := oer.Marshal(int64(1), closedOpt); !errors.As(err, &ee) {
			t.Errorf("Marshal(undefined enum) error = %v, want *oer.EncodeError", err)
		}
		var ste *oer.StructuralError
		if err := oer.Unmarshal([]byte{0x01}, &got, closedOpt); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(undefined enum) error = %v, want *oer.StructuralError", err)
		}

		// Extensible ENUMERATED accepts unknown values with identical wire format.
		extOpt := asn1.WithSchema(&asn1.Schema{
			Builtin:    asn1.BuiltinEnumerated,
			Extensible: true,
			NamedNumbers: []asn1.NamedNumber{
				{Name: "a", Value: 0},
			},
		})
		roundTripCheck(t, int64(99), []byte{0x63}, extOpt)
	})
}

func TestBitString(t *testing.T) {
	t.Parallel()

	t.Run("VariableRoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  asn1.BitString
			want []byte
		}{
			"Empty":  {asn1.BitString{}, []byte{0x01, 0x00}},
			"OneBit": {asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}, []byte{0x02, 0x07, 0x80}},
			"Five":   {asn1.BitString{Bytes: []byte{0xA8}, BitLength: 5}, []byte{0x02, 0x03, 0xA8}},
			"Eight":  {asn1.BitString{Bytes: []byte{0xFF}, BitLength: 8}, []byte{0x02, 0x00, 0xFF}},
			"Twelve": {asn1.BitString{Bytes: []byte{0xA0, 0xF0}, BitLength: 12}, []byte{0x03, 0x04, 0xA0, 0xF0}},
			"Seventy": {
				asn1.BitString{Bytes: []byte{1, 2, 3, 4, 5, 6, 7, 8, 0xFC}, BitLength: 70},
				[]byte{0x0A, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 0xFC},
			},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				roundTripCheck(t, tc.val, tc.want)
				roundTripCheck(t, tc.val, tc.want, oer.Canonical)
			})
		}

		// Encode masks dirty unused bits in source slice.
		dirty := asn1.BitString{Bytes: []byte{0xAF}, BitLength: 5}
		got, err := oer.Marshal(dirty)
		if err != nil {
			t.Fatalf("Marshal(dirty unused bits) error = %v", err)
		}
		if !bytes.Equal(got, []byte{0x02, 0x03, 0xA8}) {
			t.Errorf("Marshal(dirty) = % X, want 02 03 A8", got)
		}
	})

	t.Run("UintFastPath", func(t *testing.T) {
		t.Parallel()
		bsOpt := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinBitString})
		// uint8 bit 0 -> MSB 0x80, bit 7 -> LSB 0x01.
		roundTripCheck(t, uint8(0b1000_0001), []byte{0x02, 0x00, 0x81}, bsOpt)
		roundTripCheck(t, uint16(0x0001), []byte{0x03, 0x00, 0x80, 0x00}, bsOpt)

		// Wire >64 bits with zero high bits fits in uint64; non-zero high bit fails.
		var u uint64
		if err := oer.Unmarshal([]byte{0x0A, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x00}, &u, bsOpt); err != nil {
			t.Fatalf("Unmarshal(>64 bits, high zero) error = %v", err)
		}
		if u != 1 {
			t.Errorf("Unmarshal(>64 bits, high zero) = %#x, want 1", u)
		}
		var ste *oer.StructuralError
		if err := oer.Unmarshal([]byte{0x0A, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x80}, &u, bsOpt); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(>64 bits, high set) error = %v, want *oer.StructuralError", err)
		}

		// Overflow into uint8.
		var u8 uint8
		if err := oer.Unmarshal([]byte{0x03, 0x00, 0x00, 0x80}, &u8, bsOpt); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(bit 8 into uint8) error = %v, want *oer.StructuralError", err)
		}
	})

	t.Run("InputIsolation", func(t *testing.T) {
		t.Parallel()
		in := []byte{0x03, 0x00, 0xAA, 0xBB}
		var bs asn1.BitString
		if err := oer.Unmarshal(in, &bs); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		in[2] = 0x00
		if !bytes.Equal(bs.Bytes, []byte{0xAA, 0xBB}) {
			t.Errorf("decoded BitString aliased input slice: % X", bs.Bytes)
		}
	})

	t.Run("InvalidSyntax", func(t *testing.T) {
		t.Parallel()
		tests := map[string][]byte{
			"EmptyLength":     {0x00},
			"UnusedWithEmpty": {0x01, 0x01},
			"UnusedGT7":       {0x02, 0x08, 0x00},
			"NonZeroUnused":   {0x02, 0x03, 0xA9},
		}
		for name, data := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var bs asn1.BitString
				var se *oer.SyntaxError
				if err := oer.Unmarshal(data, &bs); !errors.As(err, &se) {
					t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", data, err)
				}
			})
		}
	})
}

func TestObjectIdentifier(t *testing.T) {
	t.Parallel()

	roundTripCheck(t, asn1.ObjectIdentifier{1, 2, 840, 113549}, []byte{0x06, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D})
	roundTripCheck(t, asn1.ObjectIdentifier{2, 999, 3}, []byte{0x03, 0x88, 0x37, 0x03}, oer.Canonical)
	roundTripCheck(t, asn1.RelativeOID{8571, 3, 2}, []byte{0x04, 0xC2, 0x7B, 0x03, 0x02}, oer.Canonical)

	if _, err := oer.Marshal(asn1.ObjectIdentifier{2, math.MaxUint}); !errors.As(err, new(*oer.EncodeError)) {
		t.Errorf("Marshal(large second arc) error = %v, want *oer.EncodeError", err)
	}

	invalid := map[string][]byte{
		"Empty":        {0x00},
		"TruncatedArc": {0x02, 0x2A, 0x86},
		"PaddedArc":    {0x03, 0x2A, 0x80, 0x01},
	}
	for name, data := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var oid asn1.ObjectIdentifier
			if err := oer.Unmarshal(data, &oid); err == nil {
				t.Errorf("Unmarshal(% X) into ObjectIdentifier succeeded, want error", data)
			}
			var rel asn1.RelativeOID
			if err := oer.Unmarshal(data, &rel); err == nil {
				t.Errorf("Unmarshal(% X) into RelativeOID succeeded, want error", data)
			}
		})
	}
}

func TestReal(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  float64
			want []byte
		}{
			"Zero":         {0, []byte{0x00}},
			"NegativeZero": {math.Copysign(0, -1), []byte{0x01, 0x43}},
			"Inf":          {math.Inf(1), []byte{0x01, 0x40}},
			"NegativeInf":  {math.Inf(-1), []byte{0x01, 0x41}},
			"One":          {1, []byte{0x03, 0x80, 0x00, 0x01}},
			"Fraction":     {-1.5, []byte{0x03, 0xC0, 0xFF, 0x03}},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				roundTripCheck(t, tc.val, tc.want)
				roundTripCheck(t, float32(tc.val), tc.want, oer.Canonical)

				var got big.Float
				if err := oer.Unmarshal(tc.want, &got); err != nil {
					t.Fatalf("Unmarshal() into big.Float error = %v", err)
				}
				if f, _ := got.Float64(); f != tc.val || math.Signbit(f) != math.Signbit(tc.val) {
					t.Errorf("Unmarshal() into big.Float = %v, want %v", f, tc.val)
				}
				if data, err := oer.Marshal(&got); err != nil || !bytes.Equal(data, tc.want) {
					t.Errorf("Marshal(big.Float) = (% X, %v), want % X", data, err, tc.want)
				}
			})
		}
	})

	t.Run("NaN", func(t *testing.T) {
		t.Parallel()
		want := []byte{0x01, 0x42}
		if got, err := oer.Marshal(math.NaN()); err != nil || !bytes.Equal(got, want) {
			t.Errorf("Marshal(NaN) = (% X, %v), want % X", got, err, want)
		}
		var f float64
		if err := oer.Unmarshal(want, &f); err != nil || !math.IsNaN(f) {
			t.Errorf("Unmarshal(NaN) = (%v, %v), want NaN", f, err)
		}
		if err := oer.Unmarshal(want, new(big.Float)); !errors.As(err, new(*oer.StructuralError)) {
			t.Errorf("Unmarshal(NaN) into big.Float error = %v, want *oer.StructuralError", err)
		}
	})

	t.Run("DecodeErrors", func(t *testing.T) {
		t.Parallel()
		var f float32
		// 2^128
		if err := oer.Unmarshal([]byte{0x04, 0x81, 0x00, 0x80, 0x01}, &f); !errors.As(err, new(*oer.StructuralError)) {
			t.Errorf("Unmarshal(2^128) into float32 error = %v, want *oer.StructuralError", err)
		}
		invalid := map[string][]byte{
			"EvenMantissa":    {0x03, 0x80, 0x00, 0x02},
			"TrailingSpecial": {0x02, 0x40, 0x00},
			"DecimalNR1":      {0x02, 0x01, '1'},
		}
		for name, data := range invalid {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var f float64
				if err := oer.Unmarshal(data, &f); !errors.As(err, new(*oer.SyntaxError)) {
					t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", data, err)
				}
			})
		}
	})
}

func TestCharString(t *testing.T) {
	t.Parallel()

	roundTripCheck(t, "", []byte{0x00})
	roundTripCheck(t, "h\u00e9", []byte{0x03, 'h', 0xC3, 0xA9}, oer.Canonical)
	roundTripCheck(t, asn1.NumericString("1 2"), []byte{0x03, '1', ' ', '2'})
	roundTripCheck(t, asn1.PrintableString("Ab"), []byte{0x02, 'A', 'b'})
	roundTripCheck(t, asn1.IA5String("a@b"), []byte{0x03, 'a', '@', 'b'})
	roundTripCheck(t, asn1.VisibleString("a~"), []byte{0x02, 'a', '~'})
	roundTripCheck(t, asn1.BMPString("a\u20ac"), []byte{0x04, 0x00, 'a', 0x20, 0xAC}, oer.Canonical)
	roundTripCheck(t, asn1.UniversalString("a\U0001F600"), []byte{0x08, 0, 0, 0, 'a', 0x00, 0x01, 0xF6, 0x00}, oer.Canonical)
	roundTripCheck(t, "\xE4", []byte{0x01, 0xE4}, asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinTeletexString}))

	// The length determinant counts octets, not characters.
	long := asn1.BMPString(bytes.Repeat([]byte("a"), 64))
	roundTripCheck(t, long, append([]byte{0x81, 0x80}, bytes.Repeat([]byte{0x00, 'a'}, 64)...), oer.Canonical)

	invalid := map[string]struct {
		dst  any
		data []byte
	}{
		"UTF8":              {new(asn1.UTF8String), []byte{0x01, 0xFF}},
		"Numeric":           {new(asn1.NumericString), []byte{0x01, 'a'}},
		"Visible":           {new(asn1.VisibleString), []byte{0x01, '\n'}},
		"BMPOddLength":      {new(asn1.BMPString), []byte{0x03, 0x00, 'a', 0x00}},
		"BMPSurrogate":      {new(asn1.BMPString), []byte{0x02, 0xD8, 0x00}},
		"UniversalLength":   {new(asn1.UniversalString), []byte{0x02, 0x00, 'a'}},
		"UniversalTooLarge": {new(asn1.UniversalString), []byte{0x04, 0x00, 0x11, 0x00, 0x00}},
	}
	for name, tc := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := oer.Unmarshal(tc.data, tc.dst); !errors.As(err, new(*oer.SyntaxError)) {
				t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", tc.data, err)
			}
		})
	}
}

func TestTime(t *testing.T) {
	t.Parallel()
	contents := func(s string) []byte { return append([]byte{byte(len(s))}, s...) }
	utc := time.Date(2019, 8, 29, 15, 12, 3, 0, time.UTC)
	local := time.Date(2019, 8, 29, 15, 12, 3, 0, asn1.LocalTime)
	cest := utc.In(time.FixedZone("", 2*60*60))

	roundTripCheck(t, asn1.Time(utc), contents("2019-08-29T15:12:03Z"), oer.Canonical)
	roundTripCheck(t, asn1.Time(local), contents("2019-08-29T15:12:03"), oer.Canonical)
	roundTripCheck(t, asn1.UTCTime(utc), contents("190829151203Z"), oer.Canonical)
	roundTripCheck(t, asn1.GeneralizedTime(utc.Add(time.Second/2)), contents("20190829151203.5Z"), oer.Canonical)
	roundTripCheck(t, asn1.GeneralizedTime(local), contents("20190829151203"))

	t.Run("CanonicalTimes", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val              any
			basic, canonical string
		}{
			"UTCTime":         {asn1.UTCTime(cest), "190829171203+0200", "190829151203Z"},
			"GeneralizedTime": {asn1.GeneralizedTime(cest), "20190829171203+0200", "20190829151203Z"},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if got, err := oer.Marshal(tc.val); err != nil || !bytes.Equal(got, contents(tc.basic)) {
					t.Errorf("Marshal() = (%q, %v), want %q", got, err, tc.basic)
				}
				if got, err := oer.Marshal(tc.val, oer.Canonical); err != nil || !bytes.Equal(got, contents(tc.canonical)) {
					t.Errorf("Marshal(Canonical) = (%q, %v), want %q", got, err, tc.canonical)
				}
				dst := reflect.New(reflect.TypeOf(tc.val))
				if err := oer.Unmarshal(contents(tc.basic), dst.Interface()); err != nil {
					t.Errorf("Unmarshal() error = %v", err)
				}
				if err := oer.Unmarshal(contents(tc.basic), dst.Interface(), oer.Canonical); !errors.As(err, new(*oer.SyntaxError)) {
					t.Errorf("Unmarshal(Canonical) error = %v, want *oer.SyntaxError", err)
				}
			})
		}

		if _, err := oer.Marshal(asn1.GeneralizedTime(local), oer.Canonical); !errors.As(err, new(*oer.EncodeError)) {
			t.Errorf("Marshal(local time, Canonical) error = %v, want *oer.EncodeError", err)
		}
	})

	t.Run("Invalid", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			dst any
			s   string
		}{
			"Time":             {new(asn1.Time), "2019-13-01"},
			"TimeNotDER":       {new(asn1.Time), "2019-08-29T15:12:03,5Z"},
			"UTCTime":          {new(asn1.UTCTime), "190829"},
			"GeneralizedTime":  {new(asn1.GeneralizedTime), "2019"},
			"GeneralizedEmpty": {new(asn1.GeneralizedTime), ""},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if err := oer.Unmarshal(contents(tc.s), tc.dst); !errors.As(err, new(*oer.SyntaxError)) {
					t.Errorf("Unmarshal(%q) error = %v, want *oer.SyntaxError", tc.s, err)
				}
			})
		}
	})
}

func TestDate(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  asn1.Date
			want []byte
		}{
			"Normal":  {asn1.Date(time.Date(2025, 1, 15, 0, 0, 0, 0, asn1.LocalTime)), []byte{0x02, 0x07, 0xE9, 0x01, 0x0F}},
			"MinYear": {asn1.Date(time.Date(1582, 10, 15, 0, 0, 0, 0, asn1.LocalTime)), []byte{0x02, 0x06, 0x2E, 0x0A, 0x0F}},
			"MaxYear": {asn1.Date(time.Date(9999, 12, 31, 0, 0, 0, 0, asn1.LocalTime)), []byte{0x02, 0x27, 0x0F, 0x0C, 0x1F}},
			"LeapDay": {asn1.Date(time.Date(2000, 2, 29, 0, 0, 0, 0, asn1.LocalTime)), []byte{0x02, 0x07, 0xD0, 0x02, 0x1D}},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				roundTripCheck(t, tc.val, tc.want)
				roundTripCheck(t, tc.val, tc.want, oer.Canonical)
			})
		}
	})

	t.Run("NonMinimalYear", func(t *testing.T) {
		t.Parallel()
		padded := []byte{0x03, 0x00, 0x07, 0xE9, 0x01, 0x0F}
		var d asn1.Date
		if err := oer.Unmarshal(padded, &d); err != nil {
			t.Fatalf("BASIC Unmarshal() error = %v", err)
		}
		want := asn1.Date(time.Date(2025, 1, 15, 0, 0, 0, 0, asn1.LocalTime))
		if !reflect.DeepEqual(d, want) {
			t.Errorf("Unmarshal() = %v, want %v", d, want)
		}
		var se *oer.SyntaxError
		if err := oer.Unmarshal(padded, &d, oer.Canonical); !errors.As(err, &se) {
			t.Errorf("COER Unmarshal(padded year) error = %v, want *oer.SyntaxError", err)
		}
	})

	t.Run("Invalid", func(t *testing.T) {
		t.Parallel()
		tests := map[string][]byte{
			"EmptyYear":    {0x00, 0x01, 0x01},
			"Year1581":     {0x02, 0x06, 0x2D, 0x01, 0x01},
			"Year10000":    {0x02, 0x27, 0x10, 0x01, 0x01},
			"NegativeYear": {0x01, 0xFF, 0x01, 0x01},
			"Month0":       {0x02, 0x07, 0xE9, 0x00, 0x01},
			"Month13":      {0x02, 0x07, 0xE9, 0x0D, 0x01},
			"Day0":         {0x02, 0x07, 0xE9, 0x01, 0x00},
			"NonLeapFeb29": {0x02, 0x07, 0xE9, 0x02, 0x1D},
			"April31":      {0x02, 0x07, 0xE9, 0x04, 0x1F},
		}
		for name, data := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var d asn1.Date
				var se *oer.SyntaxError
				if err := oer.Unmarshal(data, &d); !errors.As(err, &se) {
					t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", data, err)
				}
			})
		}

		var d asn1.Date
		var ste *oer.StructuralError
		hugeYear := []byte{0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01}
		if err := oer.Unmarshal(hugeYear, &d); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(huge year) error = %v, want *oer.StructuralError", err)
		}

		var ee *oer.EncodeError
		if _, err := oer.Marshal(asn1.Date(time.Date(1500, 5, 23, 0, 0, 0, 0, asn1.LocalTime))); !errors.As(err, &ee) {
			t.Errorf("Marshal(proleptic date) error = %v, want *oer.EncodeError", err)
		}
	})
}

func TestTimeOfDay(t *testing.T) {
	t.Parallel()

	roundTripCheck(t, asn1.TimeOfDay(time.Date(1, 1, 1, 0, 0, 0, 0, asn1.LocalTime)), []byte{0x00, 0x00, 0x00})
	roundTripCheck(t, asn1.TimeOfDay(time.Date(1, 1, 1, 15, 12, 3, 0, asn1.LocalTime)), []byte{0x0F, 0x0C, 0x03}, oer.Canonical)
	roundTripCheck(t, asn1.TimeOfDay(time.Date(1, 1, 1, 23, 59, 59, 0, asn1.LocalTime)), []byte{0x17, 0x3B, 0x3B})

	invalid := map[string][]byte{
		"EndOfDay":     {24, 0, 0},
		"Hour25":       {25, 0, 0},
		"Minute60":     {12, 60, 0},
		"LeapSecond60": {23, 59, 60},
		"Second61":     {12, 0, 61},
	}
	for name, data := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var tod asn1.TimeOfDay
			var se *oer.SyntaxError
			if err := oer.Unmarshal(data, &tod); !errors.As(err, &se) {
				t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", data, err)
			}
		})
	}
}

func TestDateTime(t *testing.T) {
	t.Parallel()

	roundTripCheck(t, asn1.DateTime(time.Date(2019, 8, 29, 15, 12, 3, 0, asn1.LocalTime)), []byte{0x02, 0x07, 0xE3, 0x08, 0x1D, 0x0F, 0x0C, 0x03}, oer.Canonical)

	// 24:00:00 maps to 00:00:00 of the next day.
	var dt asn1.DateTime
	if err := oer.Unmarshal([]byte{0x02, 0x07, 0xE3, 0x08, 0x1D, 0x18, 0x00, 0x00}, &dt); err != nil {
		t.Fatalf("Unmarshal(24:00:00) error = %v", err)
	}
	wantNext := asn1.DateTime(time.Date(2019, 8, 30, 0, 0, 0, 0, asn1.LocalTime))
	if !reflect.DeepEqual(dt, wantNext) {
		t.Errorf("Unmarshal(24:00:00) = %v, want %v", dt, wantNext)
	}

	// 9999-12-31T24:00:00 rolls into year 10000 -> rejected by DateTime.IsValid as StructuralError.
	var ste *oer.StructuralError
	if err := oer.Unmarshal([]byte{0x02, 0x27, 0x0F, 0x0C, 0x1F, 0x18, 0x00, 0x00}, &dt); !errors.As(err, &ste) {
		t.Errorf("Unmarshal(9999-12-31T24:00:00) error = %v, want *oer.StructuralError", err)
	}

	invalid := map[string][]byte{
		"AfterEndOfDay": {0x02, 0x07, 0xE3, 0x08, 0x1D, 24, 0, 1},
		"24WithMin":     {0x02, 0x07, 0xE3, 0x08, 0x1D, 24, 1, 0},
		"LeapSecond60":  {0x02, 0x07, 0xE3, 0x08, 0x1D, 23, 59, 60},
		"Year1581":      {0x02, 0x06, 0x2D, 0x08, 0x1D, 12, 0, 0},
		"InvalidDate":   {0x02, 0x07, 0xE3, 0x02, 0x1D, 12, 0, 0},
	}
	for name, data := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got asn1.DateTime
			var se *oer.SyntaxError
			if err := oer.Unmarshal(data, &got); !errors.As(err, &se) {
				t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", data, err)
			}
		})
	}
}

func TestDuration(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  asn1.Duration
			want []byte
		}{
			"Zero":        {0, []byte{0x02, 0x01, 0x00}},
			"30s":         {asn1.Duration(30 * time.Second), []byte{0x02, 0x01, 0x1E}},
			"1m":          {asn1.Duration(time.Minute), []byte{0x04, 0x01, 0x01}},
			"1h":          {asn1.Duration(time.Hour), []byte{0x08, 0x01, 0x01}},
			"1m30s":       {asn1.Duration(90 * time.Second), []byte{0x06, 0x01, 0x01, 0x01, 0x1E}},
			"500ms":       {asn1.Duration(500 * time.Millisecond), []byte{0x03, 0x01, 0x00, 0x01, 0x01, 0x01, 0x05}},
			"1m0.5s":      {asn1.Duration(time.Minute + 500*time.Millisecond), []byte{0x07, 0x01, 0x01, 0x01, 0x00, 0x01, 0x01, 0x01, 0x05}},
			"1h0.5s":      {asn1.Duration(time.Hour + 500*time.Millisecond), []byte{0x0B, 0x01, 0x01, 0x01, 0x00, 0x01, 0x01, 0x01, 0x05}},
			"2h15s15ms":   {asn1.Duration(2*time.Hour + 15*time.Second + 15*time.Millisecond), []byte{0x0B, 0x01, 0x02, 0x01, 0x0F, 0x01, 0x03, 0x01, 0x0F}},
			"1ns":         {asn1.Duration(time.Nanosecond), []byte{0x03, 0x01, 0x00, 0x01, 0x09, 0x01, 0x01}},
			"MaxDuration": {asn1.Duration(math.MaxInt64), []byte{0x0F, 0x03, 0x27, 0x17, 0xFF, 0x01, 0x2F, 0x01, 0x10, 0x01, 0x09, 0x04, 0x32, 0xF2, 0xD7, 0xFF}},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				roundTripCheck(t, tc.val, tc.want)
				roundTripCheck(t, tc.val, tc.want, oer.Canonical)
			})
		}

		var ee *oer.EncodeError
		if _, err := oer.Marshal(asn1.Duration(-time.Second)); !errors.As(err, &ee) {
			t.Errorf("Marshal(negative duration) error = %v, want *oer.EncodeError", err)
		}
	})

	t.Run("DecodeFractionalAndLargeDigits", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			data []byte
			want asn1.Duration
		}{
			// 0.5H = 30m
			"HalfHour": {[]byte{0x09, 0x01, 0x00, 0x01, 0x01, 0x01, 0x05}, asn1.Duration(30 * time.Minute)},
			// 1.25M = 1m15s
			"QuarterMinute": {[]byte{0x05, 0x01, 0x01, 0x01, 0x02, 0x01, 0x19}, asn1.Duration(75 * time.Second)},
			// 0.50S = 500ms
			"TrailingFracZero": {[]byte{0x03, 0x01, 0x00, 0x01, 0x02, 0x01, 0x32}, asn1.Duration(500 * time.Millisecond)},
			// 0H alone = 0
			"ZeroHoursAlone": {[]byte{0x08, 0x01, 0x00}, 0},
			// 0M alone = 0
			"ZeroMinutesAlone": {[]byte{0x04, 0x01, 0x00}, 0},
			// 0.123456789999S (0x1CBE991DEF) -> sub-nanosecond digits truncated -> 123456789ns
			"SubNanosecondTrunc": {[]byte{0x03, 0x01, 0x00, 0x01, 12, 0x05, 0x1C, 0xBE, 0x99, 0x1D, 0xEF}, asn1.Duration(123456789)},
			// numDigits = math.MaxInt64, fracVal = 1 -> < 1 ns -> 0 (must not compute 10^numDigits)
			"HugeNumDigitsMaxInt64": {[]byte{0x03, 0x01, 0x00, 0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x01}, 0},
			// fracVal = 0 with numDigits = 3
			"ZeroFracVal": {[]byte{0x03, 0x01, 0x01, 0x01, 0x03, 0x01, 0x00}, asn1.Duration(time.Second)},
			// MaxUint64 fracVal with numDigits=20 on hours -> floor(0.18446744073709551615 * 3600s) = 664082786653ns
			"MaxUint64HourFrac": {[]byte{0x09, 0x01, 0x00, 0x01, 20, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, asn1.Duration(664082786653)},
			// MaxUint64 fracVal with numDigits=31 on hours -> floor(18446744073709551615 * 3.6e12 / 10^31) = 6ns
			"MaxUint64HourShift20": {[]byte{0x09, 0x01, 0x00, 0x01, 31, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, asn1.Duration(6)},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var got asn1.Duration
				if err := oer.Unmarshal(tc.data, &got); err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				if got != tc.want {
					t.Errorf("Unmarshal() = %v, want %v", got, tc.want)
				}
			})
		}
	})

	t.Run("DecodeErrors", func(t *testing.T) {
		t.Parallel()
		syntaxCases := map[string][]byte{
			"EmptyBitmap":        {0x00},
			"FractionOnly":       {0x01, 0x01, 0x01, 0x01, 0x05},
			"WeeksWithHours":     {0x28, 0x01, 0x01, 0x01, 0x01},
			"ZeroHoursWithMin":   {0x0C, 0x01, 0x00, 0x01, 0x05},
			"ZeroHoursWithSec":   {0x0A, 0x01, 0x00, 0x01, 0x05},
			"ZeroMinWithSec":     {0x06, 0x01, 0x00, 0x01, 0x05},
			"ZeroFracDigits":     {0x03, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00},
			"FracExceedsDigits":  {0x03, 0x01, 0x00, 0x01, 0x01, 0x01, 0x0A},
			"FracExceedsDigits2": {0x03, 0x01, 0x00, 0x01, 0x02, 0x01, 0x64},
		}
		for name, data := range syntaxCases {
			t.Run("Syntax/"+name, func(t *testing.T) {
				t.Parallel()
				var got asn1.Duration
				var se *oer.SyntaxError
				if err := oer.Unmarshal(data, &got); !errors.As(err, &se) {
					t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", data, err)
				}
			})
		}

		structCases := map[string][]byte{
			"Years":         {0x80, 0x01, 0x01},
			"Months":        {0x40, 0x01, 0x01},
			"Weeks":         {0x20, 0x01, 0x01},
			"Days":          {0x10, 0x01, 0x01},
			"HoursOverflow": {0x08, 0x04, 0xFF, 0xFF, 0xFF, 0xFF},
			"HugeNumDigits": {0x03, 0x01, 0x00, 0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01},
			"HugeFracVal":   {0x03, 0x01, 0x00, 0x01, 0x19, 0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0},
			"SecOverflow":   {0x02, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		}
		for name, data := range structCases {
			t.Run("Structural/"+name, func(t *testing.T) {
				t.Parallel()
				var got asn1.Duration
				var ste *oer.StructuralError
				if err := oer.Unmarshal(data, &got); !errors.As(err, &ste) {
					t.Errorf("Unmarshal(% X) error = %v, want *oer.StructuralError", data, err)
				}
			})
		}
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
	want, err := hex.DecodeString("" +
		"80044A6F686E015005536D6974680133084469726563746F72083139373130393" +
		"137044D617279015405536D69746801020552616C7068015405536D69746808" +
		"313935373131313105537573616E0142054A6F6E6573083139353930373137")
	if err != nil {
		t.Fatal(err)
	}
	roundTripCheck(t, record, want)
	roundTripCheck(t, record, want, oer.Canonical)
}
