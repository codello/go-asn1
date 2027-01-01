//go:build !race

package ber_test

import (
	"bytes"
	"io"
	"net/netip"
	"strings"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}

	type set struct {
		asn1.Set
		C int  `asn1:"tag:2"`
		A int  `asn1:"tag:0"`
		B bool `asn1:"tag:1"`
	}
	type choice struct {
		asn1.Choice
		A *int  `asn1:"tag:0"`
		B *bool `asn1:"tag:1"`
	}
	scalar := newBenchScalar()
	slice := newBenchSlice()
	addr := netip.MustParseAddr("192.0.2.1")
	named := uint16(1<<0 | 1<<2 | 1<<8)
	str := strings.Repeat("a", 256)

	tests := map[string]struct {
		v           any // pointer to the value, which Unmarshal reuses
		schema      *asn1.Schema
		encodeOnly  bool
		decodeAlloc float64
	}{
		"Scalar": {v: &scalar},
		"Set":    {v: &set{C: 3, A: 1, B: true}},
		"Choice": {v: &choice{A: new(42)}},
		"Slice":  {v: &slice},
		"NamedBits": {v: &named, schema: &asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 2}, {Name: "c", Value: 8}},
		}},
		"ConstrainedInteger": {v: new(42), schema: &asn1.Schema{
			Builtin:     asn1.BuiltinInteger,
			Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}},
		}},
		// Decoding allocates only the memory of the string.
		"OctetStringAsString": {v: &str, schema: &asn1.Schema{Builtin: asn1.BuiltinOctetString}, decodeAlloc: 1},
		"Struct":              {v: newBenchStruct(), encodeOnly: true},
		"BinaryAppender":      {v: &addr, encodeOnly: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			opts := []asn1.Option{ber.DER}
			if tc.schema != nil {
				opts = append(opts, asn1.WithSchema(tc.schema))
			}
			data, err := ber.Marshal(tc.v, opts...)
			if err != nil {
				t.Fatal(err)
			}
			if n := testing.AllocsPerRun(100, func() {
				if err := ber.MarshalWrite(io.Discard, tc.v, opts...); err != nil {
					t.Fatal(err)
				}
			}); n != 0 {
				t.Errorf("MarshalWrite() allocs = %v, want 0", n)
			}
			if tc.encodeOnly {
				return
			}
			if n := testing.AllocsPerRun(100, func() {
				if err := ber.Unmarshal(data, tc.v, opts...); err != nil {
					t.Fatal(err)
				}
			}); n != tc.decodeAlloc {
				t.Errorf("Unmarshal() allocs = %v, want %v", n, tc.decodeAlloc)
			}
		})
	}

	t.Run("GetOption", func(t *testing.T) {
		opts := tlv.NewDecoder(nil, ber.DER).Options()
		if n := testing.AllocsPerRun(100, func() {
			_, _ = asn1.GetOption(opts, ber.WithTrueByte)
			_, _ = asn1.GetOption(opts, ber.RequireSortedSetOf)
			_, _ = asn1.GetOption(opts, ber.RequireCanonicalTimes)
		}); n != 0 {
			t.Errorf("GetOption() allocs = %v, want 0", n)
		}
	})
}

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs_StringReader(t *testing.T) {
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}
	data := stringReaderTests["Constructed"].data
	br := bytes.NewReader(data)
	d := tlv.NewDecoder(br)
	var buf [16]byte
	// The calls are direct, so that the StringReader can stay on the stack.
	if n := testing.AllocsPerRun(100, func() {
		br.Reset(data)
		d.Reset(br)
		r, err := ber.NewStringReader(d)
		if err != nil {
			t.Fatal(err)
		}
		for seg, err := range r.Segments() {
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(seg, buf[:seg.Len()]); err != nil {
				t.Fatal(err)
			}
		}
	}); n != 0 {
		t.Errorf("Segments() allocs = %v, want 0", n)
	}
	if n := testing.AllocsPerRun(100, func() {
		br.Reset(data)
		d.Reset(br)
		r, err := ber.NewStringReader(d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Read(buf[:]); err != io.EOF {
			t.Fatalf("Read() error = %v, want io.EOF", err)
		}
	}); n != 0 {
		t.Errorf("Read() allocs = %v, want 0", n)
	}
}
