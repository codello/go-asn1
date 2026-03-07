package per

import (
	"fmt"
	"io"
)

// BitBuffer provides bit-level reading from a byte slice. It supports both
// aligned (APER) and unaligned (UPER) modes controlled by the aligned flag.
type BitBuffer struct {
	data    []byte
	offset  int  // current bit offset
	aligned bool // true = APER, false = UPER
}

// NewBitBuffer creates a new BitBuffer reading from data.
func NewBitBuffer(data []byte, aligned bool) *BitBuffer {
	return &BitBuffer{
		data:    data,
		aligned: aligned,
	}
}

// BitsRead returns the number of bits consumed so far.
func (b *BitBuffer) BitsRead() int {
	return b.offset
}

// BitsRemaining returns the number of bits left to read.
func (b *BitBuffer) BitsRemaining() int {
	return len(b.data)*8 - b.offset
}

// ReadBits reads n bits (up to 64) and returns them right-aligned in a uint64.
func (b *BitBuffer) ReadBits(n int) (uint64, error) {
	if n < 0 || n > 64 {
		return 0, fmt.Errorf("per: ReadBits: invalid count %d", n)
	}
	if n == 0 {
		return 0, nil
	}
	if b.offset+n > len(b.data)*8 {
		return 0, io.ErrUnexpectedEOF
	}

	var val uint64
	remaining := n
	for remaining > 0 {
		byteIdx := b.offset / 8
		bitIdx := b.offset % 8
		bitsAvail := 8 - bitIdx
		bitsToRead := remaining
		if bitsToRead > bitsAvail {
			bitsToRead = bitsAvail
		}

		// Extract bits from current byte, shift them to position
		mask := byte((1 << bitsToRead) - 1)
		shift := bitsAvail - bitsToRead
		bits := (b.data[byteIdx] >> shift) & mask

		val = (val << bitsToRead) | uint64(bits)
		b.offset += bitsToRead
		remaining -= bitsToRead
	}
	return val, nil
}

// ReadBool reads a single bit and returns it as a boolean.
func (b *BitBuffer) ReadBool() (bool, error) {
	v, err := b.ReadBits(1)
	return v == 1, err
}

// ReadBytes reads n bytes from the buffer. If aligned mode is on, the buffer
// is first aligned to the next octet boundary.
func (b *BitBuffer) ReadBytes(n int) ([]byte, error) {
	if b.aligned {
		b.Align()
	}
	if b.offset+n*8 > len(b.data)*8 {
		return nil, io.ErrUnexpectedEOF
	}
	// Fast path: if byte-aligned, slice directly
	if b.offset%8 == 0 {
		start := b.offset / 8
		b.offset += n * 8
		result := make([]byte, n)
		copy(result, b.data[start:start+n])
		return result, nil
	}
	// Slow path: read bit by bit
	result := make([]byte, n)
	for i := range result {
		v, err := b.ReadBits(8)
		if err != nil {
			return nil, err
		}
		result[i] = byte(v)
	}
	return result, nil
}

// Align advances the offset to the next octet boundary. In unaligned mode
// this is a no-op.
func (b *BitBuffer) Align() {
	if !b.aligned {
		return
	}
	rem := b.offset % 8
	if rem != 0 {
		b.offset += 8 - rem
	}
}
