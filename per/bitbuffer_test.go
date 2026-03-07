package per

import (
	"testing"
)

func TestBitBuffer_ReadBits(t *testing.T) {
	bb := NewBitBuffer([]byte{0xA5, 0x3C}, true)

	// 0xA5 = 10100101, 0x3C = 00111100
	v, err := bb.ReadBits(4)
	if err != nil {
		t.Fatal(err)
	}
	if v != 0xA { // 1010
		t.Errorf("expected 0xA, got 0x%X", v)
	}

	v, err = bb.ReadBits(8)
	if err != nil {
		t.Fatal(err)
	}
	if v != 0x53 { // 0101 0011
		t.Errorf("expected 0x53, got 0x%X", v)
	}

	v, err = bb.ReadBits(4)
	if err != nil {
		t.Fatal(err)
	}
	if v != 0xC { // 1100
		t.Errorf("expected 0xC, got 0x%X", v)
	}

	if bb.BitsRemaining() != 0 {
		t.Errorf("expected 0 bits remaining, got %d", bb.BitsRemaining())
	}
}

func TestBitBuffer_ReadBool(t *testing.T) {
	bb := NewBitBuffer([]byte{0x80}, true)
	b, err := bb.ReadBool()
	if err != nil {
		t.Fatal(err)
	}
	if !b {
		t.Error("expected true")
	}
	b, err = bb.ReadBool()
	if err != nil {
		t.Fatal(err)
	}
	if b {
		t.Error("expected false")
	}
}

func TestBitBuffer_Align(t *testing.T) {
	bb := NewBitBuffer([]byte{0xFF, 0xAA}, true)
	bb.ReadBits(3) // consume 3 bits
	bb.Align()     // should skip to bit 8
	if bb.BitsRead() != 8 {
		t.Errorf("expected 8 bits read after align, got %d", bb.BitsRead())
	}
	v, err := bb.ReadBits(8)
	if err != nil {
		t.Fatal(err)
	}
	if v != 0xAA {
		t.Errorf("expected 0xAA, got 0x%X", v)
	}
}

func TestBitBuffer_AlignUPER(t *testing.T) {
	bb := NewBitBuffer([]byte{0xFF, 0xAA}, false) // UPER mode
	bb.ReadBits(3)                                // consume 3 bits
	bb.Align()                                    // should be no-op in UPER
	if bb.BitsRead() != 3 {
		t.Errorf("expected 3 bits read (UPER no-op align), got %d", bb.BitsRead())
	}
}

func TestBitBuffer_ReadBytes(t *testing.T) {
	bb := NewBitBuffer([]byte{0x01, 0x02, 0x03}, true)
	bb.ReadBits(3) // read 3 bits
	// ReadBytes should align first in APER mode
	data, err := bb.ReadBytes(2)
	if err != nil {
		t.Fatal(err)
	}
	if data[0] != 0x02 || data[1] != 0x03 {
		t.Errorf("expected [02 03], got %x", data)
	}
}
