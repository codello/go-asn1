//go:build !race

package oer_test

import (
	"bytes"
	"io"
	"net/netip"
	"testing"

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
}
