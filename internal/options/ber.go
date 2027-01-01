package options

// SetOrder returns the SET component ordering rule in o. If o does not contain
// the option, SetOrder returns 0.
func SetOrder[T ~uint8](o Options) T { return T(o.setOrder) }

// WithSetOrder returns an Option that sets the ordering rule for SET
// components. See [codello.dev/asn1/ber.WithSetOrder].
func WithSetOrder[T ~uint8](order T) Option { return setOrder[T](order) }

type setOrder[T ~uint8] uint8

func (s setOrder[T]) apply(o Options) Options {
	o.present |= flagSetOrder
	o.setOrder = uint8(s)
	return o
}

func (setOrder[T]) get(o Options) (T, bool) {
	return T(o.setOrder), o.present&flagSetOrder != 0
}

// SegmentSizePrimitive is the segment size that requires the primitive form.
const SegmentSizePrimitive = -1

// SegmentSize returns the segment size of strings. If o does not contain the
// option, SegmentSize returns 0.
func SegmentSize(o Options) int { return o.segmentSize }

// WithSegmentSize returns an Option that sets the segment size of strings. n
// can be [SegmentSizePrimitive]. See [codello.dev/asn1/ber.WithSegmentSize].
func WithSegmentSize(n int) Option { return segmentSize(n) }

type segmentSize int

func (n segmentSize) apply(o Options) Options {
	o.present |= flagSegmentSize | flagPrimitiveStrings
	o.segmentSize = int(n)
	return o
}

func (segmentSize) get(o Options) (int, bool) {
	if o.present&flagSegmentSize == 0 {
		return 0, false
	}
	return o.segmentSize, true
}

// PrimitiveStrings returns an Option that requires the primitive form for
// strings, or removes this requirement. See
// [codello.dev/asn1/ber.RequirePrimitiveStrings].
func PrimitiveStrings(v bool) Option { return primitiveStrings(v) }

type primitiveStrings bool

func (v primitiveStrings) apply(o Options) Options {
	if bool(v) {
		o.present = o.present&^flagSegmentSize | flagPrimitiveStrings
		o.segmentSize = SegmentSizePrimitive
		return o
	}
	o.present |= flagPrimitiveStrings
	if o.segmentSize == SegmentSizePrimitive {
		o.segmentSize = 0
	}
	return o
}

func (primitiveStrings) get(o Options) (bool, bool) {
	return o.segmentSize == SegmentSizePrimitive, o.present&flagPrimitiveStrings != 0
}
