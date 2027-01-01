//go:build !race

package oer_test

import (
	"bytes"
	"io"
	"net/netip"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/coer"
	"codello.dev/asn1/oer"
)

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}

	type set struct {
		asn1.Set
		B bool `asn1:"tag:1"`
		A int  `asn1:"tag:0"`
	}
	type choice struct {
		asn1.Choice
		A *int  `asn1:"tag:0"`
		B *bool `asn1:"tag:1"`
	}
	type constrained struct {
		Uint8  uint8    `asn1:"value:0..255"`
		Int64  int64    `asn1:"value:MIN..100"`
		Octets [4]byte  `asn1:"size:4"`
		List   []uint16 `asn1:"size:1..10"`
	}
	scalar := newBenchScalar()
	slice := newBenchSlice()
	octets := bytes.Repeat([]byte{0x42}, 32)
	addr := netip.MustParseAddr("192.0.2.1")
	named := uint16(1 << 4)

	tests := map[string]struct {
		v          any // pointer to the value, which Unmarshal reuses
		opts       []asn1.Option
		encodeOnly bool // decoding allocates memory for the value
	}{
		"Scalar":         {v: &scalar},
		"Constrained":    {v: &constrained{Uint8: 1, Int64: -1, List: []uint16{1, 2}}},
		"Set":            {v: &set{A: 1, B: true}},
		"Choice":         {v: &choice{A: new(1)}},
		"Slice":          {v: &slice},
		"OctetString":    {v: &octets},
		"NamedBits":      {v: &named, opts: namedBits(asn1.Constraints{})},
		"Struct":         {v: newBenchStruct(), encodeOnly: true},
		"Extensible":     {v: newBenchExtensible(), encodeOnly: true},
		"BinaryAppender": {v: &addr, encodeOnly: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			data, err := coer.Marshal(tc.v, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}
			if n := testing.AllocsPerRun(100, func() {
				if err := oer.MarshalWrite(io.Discard, tc.v, tc.opts...); err != nil {
					t.Fatal(err)
				}
				if err := coer.MarshalWrite(io.Discard, tc.v, tc.opts...); err != nil {
					t.Fatal(err)
				}
			}); n != 0 {
				t.Errorf("MarshalWrite() allocs = %v, want 0", n)
			}
			if tc.encodeOnly {
				return
			}
			r := bytes.NewReader(data)
			if n := testing.AllocsPerRun(100, func() {
				if err := oer.Unmarshal(data, tc.v, tc.opts...); err != nil {
					t.Fatal(err)
				}
				r.Reset(data)
				if err := coer.UnmarshalDecode(r, tc.v, tc.opts...); err != nil {
					t.Fatal(err)
				}
			}); n != 0 {
				t.Errorf("Unmarshal() allocs = %v, want 0", n)
			}
		})
	}
}
