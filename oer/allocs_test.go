//go:build !race

package oer_test

import (
	"bytes"
	"io"
	"net/netip"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func assertZeroAllocs(t *testing.T, f func()) {
	t.Helper()
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}
	if n := testing.AllocsPerRun(100, f); n != 0 {
		t.Errorf("allocs = %v, want 0", n)
	}
}

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	t.Run("GetOption", func(t *testing.T) {
		opts := asn1.JoinOptions(oer.Canonical)
		assertZeroAllocs(t, func() {
			_, _ = asn1.GetOption(opts, oer.WithTrueByte)
			_, _ = asn1.GetOption(opts, oer.RequireMinimalLength)
			_, _ = asn1.GetOption(opts, oer.RequireMinimalIntegers)
			_, _ = asn1.GetOption(opts, oer.RequireSortedSetOf)
		})
	})

	t.Run("MarshalWriteAndUnmarshalStruct", func(t *testing.T) {
		type allocStruct struct {
			A bool
			B [4]byte
			C *bool `asn1:"optional"`
			D asn1.Null
		}
		v := allocStruct{A: true, B: [4]byte{1, 2, 3, 4}, C: new(false)}
		if err := oer.MarshalWrite(io.Discard, &v, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &v, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})

		data, err := oer.Marshal(&v, oer.Canonical)
		if err != nil {
			t.Fatal(err)
		}
		dst := allocStruct{C: new(true)}
		if err := oer.Unmarshal(data, &dst, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.Unmarshal(data, &dst, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("MarshalWriteBinaryAppender", func(t *testing.T) {
		addr := netip.MustParseAddr("192.0.2.1")
		if err := oer.MarshalWrite(io.Discard, &addr, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &addr, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("MarshalWriteSlice", func(t *testing.T) {
		v := make([]bool, 64)
		if err := oer.MarshalWrite(io.Discard, &v); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &v); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("UnmarshalSliceReuse", func(t *testing.T) {
		in := make([]bool, 64)
		for i := range in {
			in[i] = i%2 == 0
		}
		data, err := oer.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		dst := make([]bool, 0, len(in))
		if err := oer.Unmarshal(data, &dst); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.Unmarshal(data, &dst); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("UnmarshalByteSliceReuse", func(t *testing.T) {
		in := bytes.Repeat([]byte{0x42}, 32)
		data, err := oer.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		dst := make([]byte, 0, len(in))
		if err := oer.Unmarshal(data, &dst); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.Unmarshal(data, &dst); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("SetCanonical", func(t *testing.T) {
		type allocSet struct {
			asn1.Set
			C bool    `asn1:"tag:2"`
			A bool    `asn1:"tag:0"`
			B [2]byte `asn1:"tag:1"`
		}
		v := allocSet{C: true, A: false, B: [2]byte{0xAA, 0xBB}}
		if err := oer.MarshalWrite(io.Discard, &v, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &v, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})

		data, err := oer.Marshal(&v, oer.Canonical)
		if err != nil {
			t.Fatal(err)
		}
		var dst allocSet
		if err := oer.Unmarshal(data, &dst, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.Unmarshal(data, &dst, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("ChoiceStruct", func(t *testing.T) {
		type allocChoice struct {
			asn1.Choice
			A *bool    `asn1:"tag:0"`
			B *[2]byte `asn1:"tag:1"`
		}
		v := allocChoice{A: new(true)}
		if err := oer.MarshalWrite(io.Discard, &v); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &v); err != nil {
				t.Fatal(err)
			}
		})

		data, err := oer.Marshal(&v)
		if err != nil {
			t.Fatal(err)
		}
		dst := allocChoice{A: new(false)}
		if err := oer.Unmarshal(data, &dst); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.Unmarshal(data, &dst); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("ConstrainedInteger", func(t *testing.T) {
		type allocInts struct {
			U8  uint8
			I16 int16
			U32 uint32
			I64 int64
		}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "u8", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}}}},
				{Name: "i16", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: -1000, Upper: 1000}}}},
				{Name: "u32", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0}}}},
				{Name: "i64", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
			},
		}
		opt := asn1.WithSchema(schema)
		v := allocInts{U8: 200, I16: -500, U32: 123456, I64: -987654321}
		if err := oer.MarshalWrite(io.Discard, &v, opt, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &v, opt, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})

		data, err := oer.Marshal(&v, opt, oer.Canonical)
		if err != nil {
			t.Fatal(err)
		}
		var dst allocInts
		if err := oer.Unmarshal(data, &dst, opt, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.Unmarshal(data, &dst, opt, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("Enumerated", func(t *testing.T) {
		type allocEnums struct {
			Short int64
			Long  int64
		}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "short", Schema: &asn1.Schema{Builtin: asn1.BuiltinEnumerated}},
				{Name: "long", Schema: &asn1.Schema{Builtin: asn1.BuiltinEnumerated}},
			},
		}
		opt := asn1.WithSchema(schema)
		v := allocEnums{Short: 5, Long: -1000}
		if err := oer.MarshalWrite(io.Discard, &v, opt, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &v, opt, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})

		data, err := oer.Marshal(&v, opt, oer.Canonical)
		if err != nil {
			t.Fatal(err)
		}
		var dst allocEnums
		if err := oer.Unmarshal(data, &dst, opt, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.Unmarshal(data, &dst, opt, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("BitStringUint", func(t *testing.T) {
		type allocBits struct {
			Fixed uint16
			Var   uint16
		}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "fixed", Schema: &asn1.Schema{
					Builtin:      asn1.BuiltinBitString,
					NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 9}},
					Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 10, Upper: 10}},
				}},
				{Name: "var", Schema: &asn1.Schema{
					Builtin:      asn1.BuiltinBitString,
					NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 9}},
				}},
			},
		}
		opt := asn1.WithSchema(schema)
		v := allocBits{Fixed: 0b10_0000_0001, Var: 0b10_0000_0001}
		if err := oer.MarshalWrite(io.Discard, &v, opt, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &v, opt, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})

		data, err := oer.Marshal(&v, opt, oer.Canonical)
		if err != nil {
			t.Fatal(err)
		}
		var dst allocBits
		if err := oer.Unmarshal(data, &dst, opt, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.Unmarshal(data, &dst, opt, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("X690Contents", func(t *testing.T) {
		type allocContents struct {
			OID    asn1.ObjectIdentifier
			Rel    asn1.RelativeOID
			Real   float64
			String string
			BMP    asn1.BMPString
			Time   asn1.GeneralizedTime
		}
		v := allocContents{
			OID:    asn1.ObjectIdentifier{1, 2, 840, 113549},
			Rel:    asn1.RelativeOID{8571, 3},
			Real:   1.5,
			String: "hello",
			BMP:    "hello",
			Time:   asn1.GeneralizedTime(time.Date(2019, 8, 29, 15, 12, 3, 0, time.UTC)),
		}
		if err := oer.MarshalWrite(io.Discard, &v, oer.Canonical); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := oer.MarshalWrite(io.Discard, &v, oer.Canonical); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("Real", func(t *testing.T) {
		binary32 := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinReal, Constraints: &asn1.Constraints{
			Base:     2,
			Mantissa: asn1.Bounds{Lower: -99999, Upper: 99999},
			Exponent: asn1.Bounds{Lower: -20, Upper: 20},
		}})
		v := 1.5
		for _, opts := range [][]asn1.Option{{oer.Canonical}, {oer.Canonical, binary32}} {
			data, err := oer.Marshal(&v, opts...)
			if err != nil {
				t.Fatal(err)
			}
			var dst float64
			assertZeroAllocs(t, func() {
				if err := oer.MarshalWrite(io.Discard, &v, opts...); err != nil {
					t.Fatal(err)
				}
				if err := oer.Unmarshal(data, &dst, opts...); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
}
