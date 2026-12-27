// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !race

package ber_test

import (
	"bytes"
	"io"
	"net/netip"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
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
	t.Run("StringReader", func(t *testing.T) {
		tc := stringReaderTests["Constructed"]
		br := bytes.NewReader(tc.data)
		d := tlv.NewDecoder(br)
		buf := make([]byte, len(tc.want))

		t.Run("Segments", func(t *testing.T) {
			assertZeroAllocs(t, func() {
				br.Reset(tc.data)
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
			})
		})

		t.Run("Read", func(t *testing.T) {
			var p [4]byte
			assertZeroAllocs(t, func() {
				br.Reset(tc.data)
				d.Reset(br)
				r, err := ber.NewStringReader(d)
				if err != nil {
					t.Fatal(err)
				}
				for {
					if _, err := r.Read(p[:]); err == io.EOF {
						break
					} else if err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	})

	t.Run("GetOption", func(t *testing.T) {
		d := tlv.NewDecoder(nil, ber.DER)
		opts := d.Options()
		assertZeroAllocs(t, func() {
			_, _ = asn1.GetOption(opts, ber.WithTrueByte)
			_, _ = asn1.GetOption(opts, ber.RequireSortedSetOf)
			_, _ = asn1.GetOption(opts, ber.RequireCanonicalTimes)
		})
	})

	t.Run("MarshalWriteStruct", func(t *testing.T) {
		v := newBenchStruct()
		// Warm up the binding cache and encodeState pool.
		if err := ber.MarshalWrite(io.Discard, v, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.MarshalWrite(io.Discard, v, ber.DER); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("MarshalWriteBinaryAppender", func(t *testing.T) {
		addr := netip.MustParseAddr("192.0.2.1")
		if err := ber.MarshalWrite(io.Discard, &addr, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.MarshalWrite(io.Discard, &addr, ber.DER); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("MarshalWriteScalar", func(t *testing.T) {
		v := newBenchScalar()
		// Warm up the binding cache and encodeState pool.
		if err := ber.MarshalWrite(io.Discard, &v, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.MarshalWrite(io.Discard, &v, ber.DER); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("UnmarshalScalar", func(t *testing.T) {
		v := newBenchScalar()
		data, err := ber.Marshal(&v, ber.DER)
		if err != nil {
			t.Fatal(err)
		}
		// Warm up the binding cache and decodeState pool.
		if err := ber.Unmarshal(data, &v, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.Unmarshal(data, &v, ber.DER); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("UnmarshalSliceReuse", func(t *testing.T) {
		slice := newBenchSlice()
		data, err := ber.Marshal(slice)
		if err != nil {
			t.Fatal(err)
		}
		dst := make([]int, 0, len(slice))
		// Warm up the binding cache and decodeState pool.
		if err := ber.Unmarshal(data, &dst); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.Unmarshal(data, &dst); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("OctetStringAsString", func(t *testing.T) {
		octetOpt := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinOctetString})
		s := string(bytes.Repeat([]byte("a"), 256))
		if err := ber.MarshalWrite(io.Discard, &s, octetOpt); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.MarshalWrite(io.Discard, &s, octetOpt); err != nil {
				t.Fatal(err)
			}
		})

		data, err := ber.Marshal(&s, octetOpt)
		if err != nil {
			t.Fatal(err)
		}
		var dst string
		if err := ber.Unmarshal(data, &dst, octetOpt); err != nil {
			t.Fatal(err)
		}
		if testing.CoverMode() == "" {
			if n := testing.AllocsPerRun(100, func() {
				if err := ber.Unmarshal(data, &dst, octetOpt); err != nil {
					t.Fatal(err)
				}
			}); n != 1 {
				t.Errorf("Unmarshal allocs = %v, want 1", n)
			}
		}
	})

	t.Run("SetDER", func(t *testing.T) {
		type allocSet struct {
			asn1.Set
			C int  `asn1:"tag:2"`
			A int  `asn1:"tag:0"`
			B bool `asn1:"tag:1"`
		}
		v := allocSet{C: 3, A: 1, B: true}
		if err := ber.MarshalWrite(io.Discard, &v, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.MarshalWrite(io.Discard, &v, ber.DER); err != nil {
				t.Fatal(err)
			}
		})

		data, err := ber.Marshal(&v, ber.DER)
		if err != nil {
			t.Fatal(err)
		}
		var dst allocSet
		if err := ber.Unmarshal(data, &dst, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.Unmarshal(data, &dst, ber.DER); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("BitStringUint", func(t *testing.T) {
		schema := &asn1.Schema{
			Builtin:      asn1.BuiltinBitString,
			NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 2}, {Name: "c", Value: 8}},
		}
		opt := asn1.WithSchema(schema)
		v := uint16(1<<0 | 1<<2 | 1<<8)
		if err := ber.MarshalWrite(io.Discard, &v, opt, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.MarshalWrite(io.Discard, &v, opt, ber.DER); err != nil {
				t.Fatal(err)
			}
		})

		data, err := ber.Marshal(&v, opt, ber.DER)
		if err != nil {
			t.Fatal(err)
		}
		var dst uint16
		if err := ber.Unmarshal(data, &dst, opt, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.Unmarshal(data, &dst, opt, ber.DER); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("ConstrainedInteger", func(t *testing.T) {
		schema := &asn1.Schema{
			Builtin:     asn1.BuiltinInteger,
			Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}},
		}
		opt := asn1.WithSchema(schema)
		v := 42
		if err := ber.MarshalWrite(io.Discard, &v, opt, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.MarshalWrite(io.Discard, &v, opt, ber.DER); err != nil {
				t.Fatal(err)
			}
		})

		data, err := ber.Marshal(&v, opt, ber.DER)
		if err != nil {
			t.Fatal(err)
		}
		var dst int
		if err := ber.Unmarshal(data, &dst, opt, ber.DER); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.Unmarshal(data, &dst, opt, ber.DER); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("ChoiceStruct", func(t *testing.T) {
		type allocChoice struct {
			asn1.Choice
			A *int  `asn1:"tag:0"`
			B *bool `asn1:"tag:1"`
		}
		v := allocChoice{A: new(42)}
		data, err := ber.Marshal(&v)
		if err != nil {
			t.Fatal(err)
		}
		dst := allocChoice{A: new(0)}
		if err := ber.Unmarshal(data, &dst); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if err := ber.Unmarshal(data, &dst); err != nil {
				t.Fatal(err)
			}
		})
	})
}
