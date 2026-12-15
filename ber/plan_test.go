// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"testing"
	"unsafe"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func TestEncodePlan_Buffer(t *testing.T) {
	t.Parallel()

	t.Run("NoAliasingAcrossGrowth", func(t *testing.T) {
		t.Parallel()
		var p encodePlan
		var kept [][]byte
		// Exceed initialBufSize (64) to trigger multiple buffer allocations.
		for i := range 20 {
			b := p.reserveBuffer(16)
			for j := range 16 {
				b = append(b, byte(i+j))
			}
			kept = append(kept, p.keepBuffer(b))
		}
		for i, b := range kept {
			for j, got := range b {
				if want := byte(i + j); got != want {
					t.Fatalf("slice %d byte %d = %d, want %d (buffer aliased)", i, j, got, want)
				}
			}
		}
	})

	t.Run("OversizedAppendDoesNotCorruptSharedBuffer", func(t *testing.T) {
		t.Parallel()
		var p encodePlan
		first := p.keepBuffer(append(p.reserveBuffer(4), "abcd"...))
		// Append more than the reserved/remaining capacity so append allocates a separate array.
		bigPayload := bytes.Repeat([]byte{'X'}, 2*initialBufSize)
		spilled := p.keepBuffer(append(p.reserveBuffer(4), bigPayload...))
		after := p.keepBuffer(append(p.reserveBuffer(4), "efgh"...))

		if string(first) != "abcd" {
			t.Errorf("first = %q, want abcd", first)
		}
		if !bytes.Equal(spilled, bigPayload) {
			t.Errorf("spilled slice corrupted")
		}
		if string(after) != "efgh" {
			t.Errorf("after = %q, want efgh", after)
		}
	})
}

func TestEncodePlan_Finalize(t *testing.T) {
	t.Parallel()

	t.Run("NestedLengths", func(t *testing.T) {
		t.Parallel()
		var p encodePlan
		p.beginConstructed(asn1.TagSequence)
		p.addPrimitive(asn1.TagInteger, []byte{0x05}) // 3 bytes
		p.beginConstructed(asn1.TagSet)
		p.addPrimitive(asn1.TagBoolean, []byte{0xFF}) // 3 bytes
		p.endConstructed()                            // 2 + 3 = 5 bytes
		p.endConstructed()                            // 2 + 3 + 5 = 10 bytes

		if got := p.finalize(); got != 10 {
			t.Fatalf("finalize() = %d, want 10", got)
		}
		if got := p.values[0].h.Length; got != 8 {
			t.Errorf("outer length = %d, want 8", got)
		}
		if got := p.values[2].h.Length; got != 3 {
			t.Errorf("inner length = %d, want 3", got)
		}
	})

	t.Run("RawNonMinimalHeader", func(t *testing.T) {
		t.Parallel()
		var p encodePlan
		// RawValue with 2-byte non-minimal length encoding (total 4 bytes).
		raw := []byte{0x04, 0x81, 0x01, 0xAB}
		p.beginConstructed(asn1.TagSequence)
		p.values = append(p.values, planEntry{
			h:    tlv.Header{Tag: asn1.TagOctetString, Length: 1},
			data: raw,
			raw:  true,
		})
		p.endConstructed()

		if got := p.finalize(); got != 6 {
			t.Fatalf("finalize() = %d, want 6", got)
		}
		if got := p.values[0].h.Length; got != 4 {
			t.Errorf("outer length = %d, want 4", got)
		}
	})

	t.Run("IndefiniteDataValuePropagates", func(t *testing.T) {
		t.Parallel()
		var p encodePlan
		p.beginConstructed(asn1.TagSequence)
		p.values = append(p.values, planEntry{
			h:  tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite},
			dv: DataValueFunc(func(*tlv.Encoder, tlv.Header) error { return nil }),
		})
		p.endConstructed()

		if got := p.finalize(); got != tlv.LengthIndefinite {
			t.Fatalf("finalize() = %d, want LengthIndefinite", got)
		}
		if got := p.values[0].h.Length; got != tlv.LengthIndefinite {
			t.Errorf("outer length = %d, want LengthIndefinite", got)
		}
	})
}

func TestEncodePlan_Reset(t *testing.T) {
	t.Parallel()

	t.Run("ReusesSmallBackingArraysAndClearsRefs", func(t *testing.T) {
		t.Parallel()
		var p encodePlan
		p.beginConstructed(asn1.TagSequence)
		b := p.keepBuffer(append(p.reserveBuffer(4), 1, 2, 3, 4))
		p.addPrimitive(asn1.TagOctetString, b)
		p.values = append(p.values, planEntry{
			h:  tlv.Header{Tag: asn1.TagNull},
			dv: DataValueFunc(func(*tlv.Encoder, tlv.Header) error { return nil }),
		})
		p.endConstructed()

		oldValues := p.values[:cap(p.values)]
		oldBufCap := cap(p.buf)
		p.reset()

		if len(p.values) != 0 || cap(p.values) == 0 {
			t.Errorf("values len=%d cap=%d, want len=0 cap>0", len(p.values), cap(p.values))
		}
		if len(p.buf) != 0 || cap(p.buf) != oldBufCap {
			t.Errorf("buf len=%d cap=%d, want len=0 cap=%d", len(p.buf), cap(p.buf), oldBufCap)
		}
		if p.depth != 0 {
			t.Errorf("depth = %d, want 0", p.depth)
		}
		for i, pe := range oldValues {
			if pe.data != nil || pe.dv != nil {
				t.Errorf("oldValues[%d] still retains references: %+v", i, pe)
			}
		}
	})

	t.Run("DropsOversizedBackingArrays", func(t *testing.T) {
		t.Parallel()
		var p encodePlan
		p.buf = make([]byte, 0, (64<<10)+1)
		p.values = make([]planEntry, 0, (64<<10)/int(unsafe.Sizeof(planEntry{}))+1)
		p.reset()

		if p.buf != nil {
			t.Errorf("oversized buf was retained (cap=%d)", cap(p.buf))
		}
		if p.values != nil {
			t.Errorf("oversized values was retained (cap=%d)", cap(p.values))
		}
	})
}
