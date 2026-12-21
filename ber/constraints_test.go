// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"errors"
	"iter"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func mustMarshalBER(t *testing.T, v any, opts ...asn1.Option) []byte {
	t.Helper()
	b, err := ber.Marshal(v, opts...)
	if err != nil {
		t.Fatalf("Marshal(%T) error = %v", v, err)
	}
	return b
}

func TestConstraints_Integer(t *testing.T) {
	t.Parallel()

	t.Run("Signed", func(t *testing.T) {
		t.Parallel()
		opt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: -70, Upper: -22}})}
		testCodec(t, map[string]testCase[int]{
			"InRange": {val: -50, data: []byte{0x02, 0x01, 0xCE}, opts: opt},
		}, map[string]testCase[int]{
			"BelowMin": {val: -71, opts: opt, wantErr: &ber.EncodeError{}},
			"AboveMax": {val: -21, opts: opt, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[int]{
			"BelowMin": {data: []byte{0x02, 0x01, 0xB9}, opts: opt, wantErr: &ber.StructuralError{}},
			"AboveMax": {data: []byte{0x02, 0x01, 0xEB}, opts: opt, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("Uint64", func(t *testing.T) {
		t.Parallel()
		opt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: uint64(10), Upper: uint64(math.MaxUint64)}})}
		maxData := []byte{0x02, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
		testCodec(t, map[string]testCase[uint64]{
			"MaxUint64": {val: math.MaxUint64, data: maxData, opts: opt},
		}, map[string]testCase[uint64]{
			"BelowMin": {val: 9, opts: opt, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[uint64]{
			"BelowMin": {data: []byte{0x02, 0x01, 0x09}, opts: opt, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("BigInt", func(t *testing.T) {
		t.Parallel()
		lo := new(big.Int).Lsh(big.NewInt(1), 80)
		hi := new(big.Int).Lsh(big.NewInt(1), 90)
		opt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: lo, Upper: hi}})}
		okVal := new(big.Int).Lsh(big.NewInt(1), 85)
		overVal := new(big.Int).Add(hi, big.NewInt(1))

		testCodec(t, map[string]testCase[*big.Int]{
			"InRange": {val: okVal, data: mustMarshalBER(t, okVal), opts: opt},
		}, map[string]testCase[*big.Int]{
			"AboveMax": {val: overVal, opts: opt, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[*big.Int]{
			"AboveMax": {data: mustMarshalBER(t, overVal), opts: opt, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("ExtensibleHardBounds", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{
			asn1.WithSchema(&asn1.Schema{
				Builtin:     asn1.BuiltinInteger,
				Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}},
			}),
			asn1.WithConstraints(asn1.Constraints{
				Extensible: true,
				Value:      asn1.Bounds{Lower: 0, Upper: 10},
			}),
		}
		testCodec(t, map[string]testCase[int]{
			"ExtensionWithinHard": {val: 200, data: []byte{0x02, 0x02, 0x00, 0xC8}, opts: opts},
		}, map[string]testCase[int]{
			"AboveHard": {val: 256, opts: opts, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[int]{
			"AboveHard": {data: []byte{0x02, 0x02, 0x01, 0x00}, opts: opts, wantErr: &ber.StructuralError{}},
		})
	})
}

func TestConstraints_OctetAndBitString(t *testing.T) {
	t.Parallel()
	sizeOpt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 4}})}

	t.Run("OctetStringBytes", func(t *testing.T) {
		t.Parallel()
		testCodec(t, map[string]testCase[[]byte]{
			"InRange": {val: []byte{1, 2, 3}, data: []byte{0x04, 0x03, 0x01, 0x02, 0x03}, opts: sizeOpt},
		}, map[string]testCase[[]byte]{
			"TooShort": {val: []byte{1}, opts: sizeOpt, wantErr: &ber.EncodeError{}},
			"TooLong":  {val: []byte{1, 2, 3, 4, 5}, opts: sizeOpt, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[[]byte]{
			"TooShort": {data: []byte{0x04, 0x01, 0x01}, opts: sizeOpt, wantErr: &ber.StructuralError{}},
			"TooLong":  {data: []byte{0x04, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05}, opts: sizeOpt, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("OctetStringGoString", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{
			asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinOctetString}),
			asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 4}}),
		}
		testCodec(t, map[string]testCase[string]{
			"InRange": {val: "ab", data: []byte{0x04, 0x02, 'a', 'b'}, opts: opts},
		}, map[string]testCase[string]{
			"TooShort": {val: "a", opts: opts, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[string]{
			"TooShort": {data: []byte{0x04, 0x01, 'a'}, opts: opts, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("OctetStringArray", func(t *testing.T) {
		t.Parallel()
		testCodec(t, map[string]testCase[[3]byte]{
			"Exact": {val: [3]byte{7, 8, 9}, data: []byte{0x04, 0x03, 0x07, 0x08, 0x09}},
		}, nil, map[string]testCase[[3]byte]{
			"TooShort": {data: []byte{0x04, 0x02, 0x01, 0x02}, wantErr: &ber.StructuralError{}},
			"TooLong":  {data: []byte{0x04, 0x04, 0x01, 0x02, 0x03, 0x04}, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("OctetStringBinaryAppender", func(t *testing.T) {
		t.Parallel()
		ip4 := netip.MustParseAddr("192.0.2.1")
		ip6 := netip.MustParseAddr("2001:db8::1")
		testCodec(t, map[string]testCase[netip.Addr]{
			"IPv4": {val: ip4, data: []byte{0x04, 0x04, 192, 0, 2, 1}, opts: sizeOpt},
		}, map[string]testCase[netip.Addr]{
			"IPv6TooLong": {val: ip6, opts: sizeOpt, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[netip.Addr]{
			"IPv6TooLong": {data: mustMarshalBER(t, ip6), opts: sizeOpt, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("BitStringPlain", func(t *testing.T) {
		t.Parallel()
		opt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 5, Upper: 8}})}
		testCodec(t, map[string]testCase[asn1.BitString]{
			"InRange": {val: asn1.BitString{Bytes: []byte{0xA0}, BitLength: 5}, data: []byte{0x03, 0x02, 0x03, 0xA0}, opts: opt},
		}, map[string]testCase[asn1.BitString]{
			"TooShort": {val: asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}, opts: opt, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[asn1.BitString]{
			"TooShort": {data: []byte{0x03, 0x02, 0x07, 0x80}, opts: opt, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("BitStringNamedBitsDER", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{
			asn1.WithSchema(&asn1.Schema{
				Builtin:      asn1.BuiltinBitString,
				NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 7}},
				Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 5, Upper: 8}},
			}),
			ber.DER,
		}
		testCodec(t, map[string]testCase[asn1.BitString]{
			// DER trims trailing zero bits below the lower bound for named-bit BIT STRINGs.
			"TrimmedBelowLower": {
				val:  asn1.BitString{Bytes: []byte{0x80}, BitLength: 1},
				data: []byte{0x03, 0x02, 0x07, 0x80},
				opts: opts,
			},
		}, map[string]testCase[asn1.BitString]{
			"BitAboveUpper": {
				val:     asn1.BitString{Bytes: []byte{0x00, 0x80}, BitLength: 9},
				opts:    opts,
				wantErr: &ber.EncodeError{},
			},
		}, map[string]testCase[asn1.BitString]{
			"BitAboveUpper": {
				data:    []byte{0x03, 0x03, 0x07, 0x00, 0x80},
				opts:    opts,
				wantErr: &ber.StructuralError{},
			},
		})
	})
}

func TestConstraints_CharStrings(t *testing.T) {
	t.Parallel()

	t.Run("UTF8SizeAndAlphabet", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{asn1.WithConstraints(asn1.Constraints{
			Size:     asn1.Bounds{Lower: 2, Upper: 3},
			Alphabet: "abcÄÖ",
		})}
		testCodec(t, map[string]testCase[asn1.UTF8String]{
			// "ÄÖ" is 2 runes, 4 UTF-8 bytes.
			"TwoUnicodeRunes": {val: "ÄÖ", data: append([]byte{0x0C, 0x04}, "ÄÖ"...), opts: opts},
			"ThreeMixedRunes": {val: "aÄc", data: append([]byte{0x0C, 0x04}, "aÄc"...), opts: opts},
		}, map[string]testCase[asn1.UTF8String]{
			"TooShort":        {val: "Ä", opts: opts, wantErr: &ber.EncodeError{}},
			"TooLong":         {val: "ÄÖab", opts: opts, wantErr: &ber.EncodeError{}},
			"DisallowedASCII": {val: "ad", opts: opts, wantErr: &ber.EncodeError{}},
			"DisallowedRune":  {val: "aÜ", opts: opts, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[asn1.UTF8String]{
			"TooShort":       {data: append([]byte{0x0C, 0x02}, "Ä"...), opts: opts, wantErr: &ber.StructuralError{}},
			"DisallowedRune": {data: append([]byte{0x0C, 0x03}, "aÜ"...), opts: opts, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("IA5Size", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 4}})}
		testCodec(t, map[string]testCase[asn1.IA5String]{
			"InRange": {val: "abc", data: append([]byte{0x16, 0x03}, "abc"...), opts: opts},
		}, map[string]testCase[asn1.IA5String]{
			"Empty":   {val: "", opts: opts, wantErr: &ber.EncodeError{}},
			"TooLong": {val: "abcde", opts: opts, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[asn1.IA5String]{
			"Empty":   {data: []byte{0x16, 0x00}, opts: opts, wantErr: &ber.StructuralError{}},
			"TooLong": {data: append([]byte{0x16, 0x05}, "abcde"...), opts: opts, wantErr: &ber.StructuralError{}},
		})
	})
}

func TestConstraints_SequenceAndSetOf(t *testing.T) {
	t.Parallel()

	t.Run("SequenceOf", func(t *testing.T) {
		t.Parallel()
		opt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 3}})}
		zeroOpt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 0}})}
		testCodec(t, map[string]testCase[[]int]{
			"InRange":  {val: []int{1, 2}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, opts: opt},
			"SizeZero": {val: []int{}, data: []byte{0x30, 0x00}, opts: zeroOpt},
		}, map[string]testCase[[]int]{
			"TooShort":     {val: []int{1}, opts: opt, wantErr: &ber.EncodeError{}},
			"TooLong":      {val: []int{1, 2, 3, 4}, opts: opt, wantErr: &ber.EncodeError{}},
			"NonEmptyZero": {val: []int{1}, opts: zeroOpt, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[[]int]{
			"TooShort":     {data: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, opts: opt, wantErr: &ber.StructuralError{}},
			"TooLong":      {data: mustMarshalBER(t, []int{1, 2, 3, 4}), opts: opt, wantErr: &ber.StructuralError{}},
			"NonEmptyZero": {data: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, opts: zeroOpt, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("SetOfDER", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{
			asn1.WithSchema(&asn1.Schema{
				Builtin:     asn1.BuiltinSetOf,
				Elem:        &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
				Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 3}},
			}),
			ber.DER,
		}
		testCodec(t, map[string]testCase[[]int]{
			"InRange": {val: []int{1, 3}, data: []byte{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03}, opts: opts},
		}, map[string]testCase[[]int]{
			"TooShort": {val: []int{1}, opts: opts, wantErr: &ber.EncodeError{}},
			"TooLong":  {val: []int{1, 2, 3, 4}, opts: opts, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[[]int]{
			"TooShort": {data: []byte{0x31, 0x03, 0x02, 0x01, 0x01}, opts: opts, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("IterSeq", func(t *testing.T) {
		t.Parallel()
		seqOpts := []asn1.Option{asn1.WithSchema(&asn1.Schema{
			Builtin:     asn1.BuiltinSequenceOf,
			Elem:        &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
			Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 3}},
		})}
		setOpts := []asn1.Option{
			asn1.WithSchema(&asn1.Schema{
				Builtin:     asn1.BuiltinSetOf,
				Elem:        &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
				Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 3}},
			}),
			ber.DER,
		}
		testMarshal(t, map[string]testCase[iter.Seq[int]]{
			"SeqOfValid":    {val: slices.Values([]int{1, 2}), data: []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00}, opts: seqOpts},
			"SeqOfTooShort": {val: slices.Values([]int{1}), opts: seqOpts, wantErr: &ber.EncodeError{}},
			"SeqOfTooLong":  {val: slices.Values([]int{1, 2, 3, 4}), opts: seqOpts, wantErr: &ber.EncodeError{}},
			"SetOfValid":    {val: slices.Values([]int{3, 1}), data: []byte{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03}, opts: setOpts},
			"SetOfTooShort": {val: slices.Values([]int{1}), opts: setOpts, wantErr: &ber.EncodeError{}},
			"SetOfTooLong":  {val: slices.Values([]int{1, 2, 3, 4}), opts: setOpts, wantErr: &ber.EncodeError{}},
		})
	})
}

type nonSpecialReal float64

func (r nonSpecialReal) ASN1Validate() error {
	f := float64(r)
	if f == 0 || math.IsInf(f, 0) || math.IsNaN(f) {
		return errors.New("special or zero REAL not allowed")
	}
	return nil
}

func TestConstraints_Real(t *testing.T) {
	t.Parallel()

	t.Run("Base10NR3Float64", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Base: 10}), ber.DER}
		tests := map[string]struct {
			val  float64
			want []byte
		}{
			"PosZero":      {0, []byte{0x09, 0x00}},
			"NegZero":      {math.Copysign(0, -1), []byte{0x09, 0x01, 0x43}},
			"PosInf":       {math.Inf(1), []byte{0x09, 0x01, 0x40}},
			"NegInf":       {math.Inf(-1), []byte{0x09, 0x01, 0x41}},
			"NaN":          {math.NaN(), []byte{0x09, 0x01, 0x42}},
			"One":          {1.0, append([]byte{0x09, 0x06, 0x03}, "1.E+0"...)},
			"NegOne":       {-1.0, append([]byte{0x09, 0x07, 0x03}, "-1.E+0"...)},
			"OnePointFive": {1.5, append([]byte{0x09, 0x07, 0x03}, "15.E-1"...)},
			"Hundred":      {100.0, append([]byte{0x09, 0x05, 0x03}, "1.E2"...)},
			"PointOne":     {0.1, append([]byte{0x09, 0x06, 0x03}, "1.E-1"...)},
			"Milli":        {0.001, append([]byte{0x09, 0x06, 0x03}, "1.E-3"...)},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got := mustMarshalBER(t, tt.val, opts...)
				if !bytes.Equal(got, tt.want) {
					t.Fatalf("Marshal(%v) = % X (%q), want % X (%q)", tt.val, got, got, tt.want, tt.want)
				}
				var dec float64
				if err := ber.Unmarshal(got, &dec, opts...); err != nil {
					t.Fatalf("Unmarshal(% X) error = %v", got, err)
				}
				if math.IsNaN(tt.val) {
					if !math.IsNaN(dec) {
						t.Fatalf("Unmarshal() = %v, want NaN", dec)
					}
				} else if dec != tt.val || math.Signbit(dec) != math.Signbit(tt.val) {
					t.Fatalf("Unmarshal() = %v, want %v", dec, tt.val)
				}
			})
		}
	})

	t.Run("Base10NR3Float32AndBigFloat", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Base: 10}), ber.DER}
		testCodec(t, map[string]testCase[float32]{
			"PointOne": {val: float32(0.1), data: append([]byte{0x09, 0x06, 0x03}, "1.E-1"...), opts: opts},
		}, nil, nil)

		bf, _, _ := new(big.Float).SetPrec(128).Parse("1.5", 10)
		// 200-bit exact integer decimal value (> 128 bits).
		bigInt200 := new(big.Int).Lsh(big.NewInt(1), 200)
		bigInt200.Add(bigInt200, big.NewInt(12345))
		bf200 := new(big.Float).SetPrec(256).SetInt(bigInt200)
		testCodec(t, map[string]testCase[*big.Float]{
			"OnePointFive": {val: bf, data: append([]byte{0x09, 0x07, 0x03}, "15.E-1"...), opts: opts},
			"Over128Bits":  {val: bf200, data: mustMarshalBER(t, bf200, opts...), opts: opts},
		}, nil, nil)
	})

	t.Run("BaseAndMantissaExponent", func(t *testing.T) {
		t.Parallel()
		binOpt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Base: 2})}
		decOpt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{Base: 10})}
		// 1.5 is 3*2^-1 (binary) vs 15*10^-1 (decimal).
		anyBaseOpt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{
			Mantissa: asn1.Bounds{Lower: 1, Upper: 10},
			Exponent: asn1.Bounds{Lower: -2, Upper: 2},
		})}
		scaleOpt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{
			Base:     10,
			Mantissa: asn1.Bounds{Lower: 1, Upper: 10},
			Exponent: asn1.Bounds{Lower: -2, Upper: 1},
		})}

		bin1_5 := mustMarshalBER(t, 1.5, binOpt...)
		dec1_5 := mustMarshalBER(t, 1.5, decOpt...)

		testCodec(t, map[string]testCase[float64]{
			"DecimalScaling": {val: 100.0, data: append([]byte{0x09, 0x05, 0x03}, "1.E2"...), opts: scaleOpt},
		}, map[string]testCase[float64]{
			"DecimalScaleOverflow": {val: 1000.0, opts: scaleOpt, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[float64]{
			"Base2RejectsDecimal":   {data: dec1_5, opts: binOpt, wantErr: &ber.StructuralError{}},
			"Base10RejectsBinary":   {data: bin1_5, opts: decOpt, wantErr: &ber.StructuralError{}},
			"AnyBaseAcceptsBinary":  {val: 1.5, data: bin1_5, opts: anyBaseOpt},
			"AnyBaseRejectsDecimal": {data: dec1_5, opts: anyBaseOpt, wantErr: &ber.StructuralError{}},
		})

		f32Opt := []asn1.Option{asn1.WithConstraints(asn1.Constraints{
			Base:     10,
			Mantissa: asn1.Bounds{Lower: 1, Upper: 10},
			Exponent: asn1.Bounds{Lower: -2, Upper: 2},
		})}
		testCodec(t, map[string]testCase[float32]{
			"Float32Decimal": {val: float32(0.1), data: append([]byte{0x09, 0x06, 0x03}, "1.E-1"...), opts: f32Opt},
		}, nil, nil)
	})

	t.Run("SpecialValuesAndValidator", func(t *testing.T) {
		t.Parallel()
		opt := asn1.WithConstraints(asn1.Constraints{
			Base:     10,
			Mantissa: asn1.Bounds{Lower: 1, Upper: 10},
			Exponent: asn1.Bounds{Lower: 0, Upper: 2},
		})
		specials := map[string]float64{
			"PosZero": 0,
			"NegZero": math.Copysign(0, -1),
			"PosInf":  math.Inf(1),
			"NegInf":  math.Inf(-1),
			"NaN":     math.NaN(),
		}
		for name, v := range specials {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				data := mustMarshalBER(t, v, opt)
				var got float64
				if err := ber.Unmarshal(data, &got, opt); err != nil {
					t.Fatalf("Unmarshal(float64) error = %v", err)
				}
				if _, err := ber.Marshal(nonSpecialReal(v), opt); !errors.As(err, new(*ber.EncodeError)) {
					t.Errorf("Marshal(nonSpecialReal) error = %v, want *ber.EncodeError", err)
				}
				var nv nonSpecialReal
				if err := ber.Unmarshal(data, &nv, opt); !errors.As(err, new(*ber.StructuralError)) {
					t.Errorf("Unmarshal(nonSpecialReal) error = %v, want *ber.StructuralError", err)
				}
				if _, err := ber.Marshal(nonSpecialReal(v), opt, asn1.SkipValidation(true)); err != nil {
					t.Errorf("Marshal(SkipValidation) error = %v", err)
				}
				if err := ber.Unmarshal(data, &nv, opt, asn1.SkipValidation(true)); err != nil {
					t.Errorf("Unmarshal(SkipValidation) error = %v", err)
				}
			})
		}
	})
}

func TestConstraints_Enumerated(t *testing.T) {
	t.Parallel()
	closedOpt := []asn1.Option{asn1.WithSchema(&asn1.Schema{
		Builtin:      asn1.BuiltinEnumerated,
		NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 2}},
	})}
	extOpt := []asn1.Option{asn1.WithSchema(&asn1.Schema{
		Builtin:      asn1.BuiltinEnumerated,
		Extensible:   true,
		NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 2}},
	})}

	testCodec(t, map[string]testCase[asn1.Enumerated]{
		"ClosedListed":       {val: 2, data: []byte{0x0A, 0x01, 0x02}, opts: closedOpt},
		"ExtensibleUnlisted": {val: 1, data: []byte{0x0A, 0x01, 0x01}, opts: extOpt},
	}, map[string]testCase[asn1.Enumerated]{
		"ClosedUnlisted": {val: 1, opts: closedOpt, wantErr: &ber.EncodeError{}},
	}, map[string]testCase[asn1.Enumerated]{
		"ClosedUnlisted": {data: []byte{0x0A, 0x01, 0x01}, opts: closedOpt, wantErr: &ber.StructuralError{}},
	})
}

type loggedChild struct {
	V   int
	log *[]string
}

func (c loggedChild) ASN1Validate() error {
	if c.log != nil {
		*c.log = append(*c.log, "child")
	}
	if c.V < 0 {
		return errors.New("negative child")
	}
	return nil
}

// forbiddenChild fails if ASN1Validate is ever invoked (used to verify absent
// OPTIONAL and omitted DEFAULT components are not validated).
type forbiddenChild int

func (forbiddenChild) ASN1Validate() error {
	return errors.New("unexpected validation of absent/default component")
}

type loggedParent struct {
	A   loggedChild
	B   *forbiddenChild
	C   forbiddenChild
	log *[]string
}

func (loggedParent) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "a", Schema: asn1.ComponentSchema[loggedChild]()},
			{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}}, Optional: true},
			{Name: "c", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 1}}, Default: 7},
		},
	}
}

func (p loggedParent) ASN1Validate() error {
	if p.log != nil {
		*p.log = append(*p.log, "parent")
	}
	if p.C != 7 {
		return errors.New("default C not populated before parent validation")
	}
	return nil
}

type loggedValuer struct {
	Raw int
	log *[]string
}

func (*loggedValuer) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}},
	}
}

func (lv *loggedValuer) ASN1Validate() error {
	if lv.log != nil {
		*lv.log = append(*lv.log, "validate")
	}
	if lv.Raw == 99 {
		return errors.New("bad raw")
	}
	return nil
}

func (lv *loggedValuer) ASN1Value() (any, error) {
	if lv.log != nil {
		*lv.log = append(*lv.log, "value")
	}
	return lv.Raw, nil
}

func (lv *loggedValuer) SetASN1Value(decode func(any) error) error {
	if lv.log != nil {
		*lv.log = append(*lv.log, "set")
	}
	var n int
	if err := decode(&n); err != nil {
		return err
	}
	lv.Raw = n
	return nil
}

type validatedExtChoice struct {
	asn1.Choice
	A *int
	asn1.Extensible
}

func (c validatedExtChoice) ASN1Validate() error {
	if c.A == nil {
		return errors.New("no alternative selected")
	}
	if *c.A < 0 {
		return errors.New("negative A")
	}
	return nil
}

func TestConstraints_ValidateOrderAndSkip(t *testing.T) {
	t.Parallel()

	t.Run("ExtensibleChoiceUnknownSkipsValidate", func(t *testing.T) {
		t.Parallel()
		// Unknown BOOLEAN alternative on extensible CHOICE skips ASN1Validate.
		var unknown validatedExtChoice
		if err := ber.Unmarshal([]byte{0x01, 0x01, 0xFF}, &unknown); err != nil {
			t.Fatalf("Unmarshal(unknown extension) error = %v", err)
		}
		if unknown.A != nil {
			t.Fatalf("unknown.A = %v, want nil", unknown.A)
		}
		// Known alternative still runs ASN1Validate.
		var known validatedExtChoice
		if err := ber.Unmarshal([]byte{0x02, 0x01, 0xFF}, &known); !errors.As(err, new(*ber.StructuralError)) {
			t.Fatalf("Unmarshal(invalid known alternative) error = %v, want *ber.StructuralError", err)
		}
	})

	t.Run("BottomUpOptionalAndDefault", func(t *testing.T) {
		t.Parallel()
		var encLog []string
		in := loggedParent{
			A:   loggedChild{V: 1, log: &encLog},
			C:   7, // matches DEFAULT; omitted under DER
			log: &encLog,
		}
		data := mustMarshalBER(t, in, ber.DER)
		if want := []string{"child", "parent"}; !slices.Equal(encLog, want) {
			t.Fatalf("encode validate order = %v, want %v", encLog, want)
		}

		var decLog []string
		out := loggedParent{
			A:   loggedChild{log: &decLog},
			log: &decLog,
		}
		if err := ber.Unmarshal(data, &out, ber.DER); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if out.C != 7 {
			t.Fatalf("default C = %d, want 7", out.C)
		}
		if want := []string{"child", "parent"}; !slices.Equal(decLog, want) {
			t.Fatalf("decode validate order = %v, want %v", decLog, want)
		}
	})

	t.Run("SkipValidation", func(t *testing.T) {
		t.Parallel()
		var log []string
		bad := loggedParent{
			A:   loggedChild{V: -1, log: &log},
			C:   7,
			log: &log,
		}
		if _, err := ber.Marshal(bad); !errors.As(err, new(*ber.EncodeError)) {
			t.Fatalf("Marshal(invalid) error = %v, want *ber.EncodeError", err)
		}
		log = nil
		data := mustMarshalBER(t, bad, asn1.SkipValidation(true))
		if len(log) != 0 {
			t.Fatalf("SkipValidation encode called ASN1Validate: %v", log)
		}
		out := loggedParent{A: loggedChild{log: &log}, log: &log}
		if err := ber.Unmarshal(data, &out, asn1.SkipValidation(true)); err != nil {
			t.Fatalf("SkipValidation Unmarshal() error = %v", err)
		}
		if len(log) != 0 {
			t.Fatalf("SkipValidation decode called ASN1Validate: %v", log)
		}

		// Data constraints still run when SkipValidation(true) is set.
		opts := []asn1.Option{
			asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}}),
			asn1.SkipValidation(true),
		}
		testCodec(t, nil, map[string]testCase[int]{
			"DataConstraintStillChecked": {val: 20, opts: opts, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[int]{
			"DataConstraintStillChecked": {data: []byte{0x02, 0x01, 0x14}, opts: opts, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("ValuerAndValueSetterOrder", func(t *testing.T) {
		t.Parallel()
		var encLog []string
		lv := loggedValuer{Raw: 5, log: &encLog}
		data := mustMarshalBER(t, &lv)
		if want := []string{"validate", "value"}; !slices.Equal(encLog, want) {
			t.Fatalf("encode Valuer order = %v, want %v", encLog, want)
		}
		if _, err := ber.Marshal(&loggedValuer{Raw: 15}); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal(Valuer out of bounds) error = %v, want *ber.EncodeError", err)
		}

		var decLog []string
		dec := loggedValuer{log: &decLog}
		if err := ber.Unmarshal(data, &dec); err != nil {
			t.Fatalf("Unmarshal(Valuer) error = %v", err)
		}
		if want := []string{"set", "validate"}; !slices.Equal(decLog, want) {
			t.Fatalf("decode ValueSetter order = %v, want %v", decLog, want)
		}
		if err := ber.Unmarshal([]byte{0x02, 0x01, 0x0F}, &dec); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(ValueSetter out of bounds) error = %v, want *ber.StructuralError", err)
		}
	})
}

func TestConstraints_TopLevelOptionsAndDecodeAll(t *testing.T) {
	t.Parallel()
	cOpt := asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}})
	tOpt := asn1.Explicit(asn1.ClassContextSpecific | 3)

	t.Run("ExplicitWithConstraints", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{cOpt, tOpt}
		testCodec(t, map[string]testCase[int]{
			"InRange": {val: 15, data: []byte{0xA3, 0x03, 0x02, 0x01, 0x0F}, opts: opts},
		}, map[string]testCase[int]{
			"BelowMin": {val: 5, opts: opts, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[int]{
			"BelowMin": {data: []byte{0xA3, 0x03, 0x02, 0x01, 0x05}, opts: opts, wantErr: &ber.StructuralError{}},
		})
	})

	t.Run("RepeatedWithConstraintsMerge", func(t *testing.T) {
		t.Parallel()
		cA := asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 20}})
		cB := asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 30}})
		cDisjoint := asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 25, Upper: 30}})
		mergedOpts := []asn1.Option{cA, cB}
		disjointOpts := []asn1.Option{cA, cDisjoint}

		testCodec(t, map[string]testCase[int]{
			"InIntersection": {val: 15, data: []byte{0x02, 0x01, 0x0F}, opts: mergedOpts},
		}, map[string]testCase[int]{
			"BelowSecond": {val: 5, opts: mergedOpts, wantErr: &ber.EncodeError{}},
			"AboveFirst":  {val: 25, opts: mergedOpts, wantErr: &ber.EncodeError{}},
		}, map[string]testCase[int]{
			"BelowSecond": {data: []byte{0x02, 0x01, 0x05}, opts: mergedOpts, wantErr: &ber.StructuralError{}},
			"AboveFirst":  {data: []byte{0x02, 0x01, 0x19}, opts: mergedOpts, wantErr: &ber.StructuralError{}},
		})

		if _, err := ber.Marshal(25, disjointOpts...); err == nil || !strings.HasPrefix(err.Error(), "asn1: invalid options:") {
			t.Errorf("Marshal(disjoint) error = %v, want asn1: invalid options error", err)
		}
		var dst int
		if err := ber.Unmarshal([]byte{0x02, 0x01, 0x19}, &dst, disjointOpts...); err == nil || !strings.HasPrefix(err.Error(), "asn1: invalid options:") {
			t.Errorf("Unmarshal(disjoint) error = %v, want asn1: invalid options error", err)
		}
	})

	t.Run("UnmarshalDecodeAll", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			data    []byte
			want    []int
			wantErr error
		}{
			"AllValid": {
				data: []byte{0x02, 0x01, 0x0C, 0x02, 0x01, 0x12},
				want: []int{12, 18},
			},
			"ElementViolatesConstraint": {
				data:    []byte{0x02, 0x01, 0x0C, 0x02, 0x01, 0x63},
				wantErr: &ber.StructuralError{},
			},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(bytes.NewReader(tt.data))
				var got []int
				err := ber.UnmarshalDecodeAll(d, &got, cOpt)
				if tt.wantErr != nil {
					if !errors.As(err, new(*ber.StructuralError)) {
						t.Fatalf("UnmarshalDecodeAll() error = %v, want %T", err, tt.wantErr)
					}
					return
				}
				if err != nil || !slices.Equal(got, tt.want) {
					t.Fatalf("UnmarshalDecodeAll() = (%v, %v), want (%v, nil)", got, err, tt.want)
				}
			})
		}
	})
}

type tagByteInt int

func (tagByteInt) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}},
	}
}

func TestStructTagConstraints(t *testing.T) {
	t.Parallel()
	type packet struct {
		Version int        `asn1:"value:1..3"`
		Name    string     `asn1:"size:1..4"`
		Ext     int        `asn1:"value:0..10,..."`
		Narrow  tagByteInt `asn1:"value:0..10,..."`
	}
	type rawPacket struct {
		Version int
		Name    string
		Ext     int
		Narrow  int
	}

	valid := packet{Version: 2, Name: "ok", Ext: 999, Narrow: 200}

	testCodec(t, map[string]testCase[packet]{
		"Valid": {val: valid, data: mustMarshalBER(t, valid)},
	}, map[string]testCase[packet]{
		"VersionOutOfRange":   {val: packet{Version: 4, Name: "ok", Ext: 5, Narrow: 5}, wantErr: &ber.EncodeError{}},
		"NameTooLong":         {val: packet{Version: 2, Name: "toolong", Ext: 5, Narrow: 5}, wantErr: &ber.EncodeError{}},
		"SerialOuterViolated": {val: packet{Version: 2, Name: "ok", Ext: 5, Narrow: 300}, wantErr: &ber.EncodeError{}},
	}, map[string]testCase[packet]{
		"VersionOutOfRange":   {data: mustMarshalBER(t, rawPacket{Version: 4, Name: "ok", Ext: 5, Narrow: 5}), wantErr: &ber.StructuralError{}},
		"NameTooLong":         {data: mustMarshalBER(t, rawPacket{Version: 2, Name: "toolong", Ext: 5, Narrow: 5}), wantErr: &ber.StructuralError{}},
		"SerialOuterViolated": {data: mustMarshalBER(t, rawPacket{Version: 2, Name: "ok", Ext: 5, Narrow: 300}), wantErr: &ber.StructuralError{}},
	})
}
