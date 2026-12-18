// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package options

// Flags of the ber package. The functions in [codello.dev/asn1/ber] set them.
const (
	FlagBERSortedSetOf     Flag = tlvFlagsEnd << iota // SET OF elements are sorted by their encodings
	FlagBERCanonicalTimes                             // time types use the canonical form
	FlagBERZeroUnusedBits                             // the unused bits of a BIT STRING are zero
	FlagBERNormalizedReals                            // REAL values are normalized
)

// TrueByte returns the byte of the WithTrueByte option. If o does not contain
// the option, TrueByte returns 0.
func TrueByte(o Options) byte { return o.berTrueByte }

// WithTrueByte returns an Option that sets the byte for the BOOLEAN value TRUE.
// See [codello.dev/asn1/ber.WithTrueByte].
func WithTrueByte(b byte) Option { return trueByte(b) }

type trueByte byte

func (b trueByte) apply(o Options) Options {
	o.berTrueByte = byte(b)
	return o
}

func (trueByte) get(o Options) (byte, bool) { return o.berTrueByte, o.berTrueByte != 0 }

// SetOrder returns the SET component ordering rule in o. If o does not contain
// the option, SetOrder returns 0.
func SetOrder[T ~uint8](o Options) T {
	if o.berSetOrder == 0 {
		return 0
	}
	return T(o.berSetOrder - 1)
}

// WithSetOrder returns an Option that sets the ordering rule for SET
// components. See [codello.dev/asn1/ber.WithSetOrder].
func WithSetOrder[T ~uint8](order T) Option { return setOrder[T](order) }

type setOrder[T ~uint8] uint8

func (s setOrder[T]) apply(o Options) Options {
	o.berSetOrder = uint8(s) + 1
	return o
}

func (setOrder[T]) get(o Options) (T, bool) {
	if o.berSetOrder == 0 {
		return 0, false
	}
	return T(o.berSetOrder - 1), true
}

// SegmentSizePrimitive is the segment size that requires the primitive form.
const SegmentSizePrimitive = -1

// SegmentSize returns the segment size of strings. If o does not contain the
// option, SegmentSize returns 0.
func SegmentSize(o Options) int { return o.berSegmentSize }

// WithSegmentSize returns an Option that sets the segment size of strings. n
// can be [SegmentSizePrimitive]. See [codello.dev/asn1/ber.WithSegmentSize].
func WithSegmentSize(n int) Option { return segmentSize(n) }

type segmentSize int

func (n segmentSize) apply(o Options) Options {
	o.berSegmentSize = int(n)
	return o
}

func (segmentSize) get(o Options) (int, bool) {
	if o.berSegmentSize == SegmentSizePrimitive {
		return 0, false
	}
	return o.berSegmentSize, o.berSegmentSize != 0
}

// PrimitiveStrings returns an Option that requires the primitive form for
// strings, or removes this requirement. See
// [codello.dev/asn1/ber.RequirePrimitiveStrings].
func PrimitiveStrings(v bool) Option { return primitiveStrings(v) }

type primitiveStrings bool

func (v primitiveStrings) apply(o Options) Options {
	switch {
	case bool(v):
		o.berSegmentSize = SegmentSizePrimitive
	case o.berSegmentSize == SegmentSizePrimitive:
		o.berSegmentSize = 0
	}
	return o
}

func (primitiveStrings) get(o Options) (bool, bool) {
	return o.berSegmentSize == SegmentSizePrimitive, o.berSegmentSize != 0
}
