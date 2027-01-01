// Package options contains the options that the asn1 packages share. It is not
// part of the public API. The asn1 package declares public aliases of [Option]
// and [Options]. The other packages declare the functions for setting options.
//
// This design is inspired by the json/v2 package.
package options

// An Option changes one or more values of an [Options] set. Only this package
// can implement Option.
type Option interface {
	apply(o Options) Options // returns o with this option applied.
}

// If possible, a single option is a constant. A conversion of a constant to
// [Option] does not allocate.

// Options is a set of option values. The zero Options sets no options (meaning
// defaults will be applied). As an [Option], Options changes only the options
// that it sets.
type Options struct {
	present Flag // the flags of the options in the set
	values  Flag // the values of the bool options in the set

	trueByte    byte
	setOrder    uint8
	segmentSize int
}

// New returns the set that opts give. If options conflict, later options
// override earlier ones. Nil options are ignored.
func New[O Option](opts ...O) Options {
	var o Options
	for _, opt := range opts {
		if any(opt) != nil {
			o = opt.apply(o)
		}
	}
	return o
}

func (o Options) apply(dst Options) Options {
	dst.present |= o.present
	dst.values = dst.values&^o.present | o.values
	if o.present&flagTrueByte != 0 {
		dst.trueByte = o.trueByte
	}
	if o.present&flagSetOrder != 0 {
		dst.setOrder = o.setOrder
	}
	switch {
	case o.present&flagSegmentSize != 0:
		dst.segmentSize = o.segmentSize
	case o.segmentSize == SegmentSizePrimitive:
		dst.segmentSize = SegmentSizePrimitive
		dst.present &^= flagSegmentSize
	case o.present&flagPrimitiveStrings != 0 && dst.segmentSize == SegmentSizePrimitive:
		dst.segmentSize = 0
	}
	return dst
}

// Get returns the value in o of the option that setter makes, and reports
// whether o contains the option. Get panics if setter does not make a single
// option that Get supports.
func Get[T any](o Options, setter func(T) Option) (T, bool) {
	var zero T
	opt, ok := setter(zero).(interface{ get(o Options) (T, bool) })
	if !ok {
		panic("asn1: GetOption with an unknown option")
	}
	return opt.get(o)
}

// A Flag is a bit mask that identifies an option. The least significant bit of
// a Flag value encodes the value of a bool option.
type Flag uint64

// Available option flags shared between packages.
const (
	FlagReserved Flag = 1 << iota // LSB stores the value of a bool flag

	FlagSkipValidation      // asn1: skip Validator.ASN1Validate calls
	FlagMinimalLength       // tlv, ber, oer: length values use the minimal form
	FlagDefiniteLength      // tlv, ber: constructed data values use the definite form
	FlagIndefiniteLength    // tlv, ber: constructed data values use the indefinite form
	FlagSortedSetOf         // ber, oer: SET OF elements are sorted by their encodings
	FlagCanonicalTimes      // ber, oer: time types use the canonical form
	FlagCanonicalBitStrings // ber, oer: BIT STRING values use the canonical form
	FlagNormalizedReals     // ber: REAL values are normalized
	FlagMinimalIntegers     // oer: variable-size INTEGER and ENUMERATED values use minimal octets

	// Presence flags for non-bool options.
	flagTrueByte         // ber, oer
	flagSetOrder         // ber
	flagSegmentSize      // ber
	flagPrimitiveStrings // ber
)

// Known constants for the value bit of a bool option.
const (
	False Flag = 0
	True  Flag = 1
)

// Test reports whether the bool option f in o is true. If o does not contain
// the option, Test returns false.
func Test(o Options, f Flag) bool { return o.values&f != 0 }

func (b Flag) get(o Options) (bool, bool) {
	f := b &^ True
	return o.values&f != 0, o.present&f != 0
}

func (b Flag) apply(o Options) Options {
	f := b &^ True
	o.present |= f
	if b&True == 0 {
		o.values &^= f
		return o
	}
	x := exclusive(f)
	o.present |= x
	o.values = o.values&^x | f
	return o
}

// exclusive returns the bool options that the bool option f sets to false when
// f is set to true.
func exclusive(f Flag) Flag {
	switch f {
	case FlagDefiniteLength:
		return FlagIndefiniteLength
	case FlagIndefiniteLength:
		return FlagDefiniteLength
	}
	return 0
}

// TrueByte returns the byte of the WithTrueByte option. If o does not contain
// the option, TrueByte returns 0.
func TrueByte(o Options) byte { return o.trueByte }

// WithTrueByte returns an Option that sets the byte for the BOOLEAN value TRUE.
// See [codello.dev/asn1/ber.WithTrueByte] and
// [codello.dev/asn1/oer.WithTrueByte].
func WithTrueByte(b byte) Option { return trueByte(b) }

type trueByte byte

func (b trueByte) apply(o Options) Options {
	o.present |= flagTrueByte
	o.trueByte = byte(b)
	return o
}

func (trueByte) get(o Options) (byte, bool) { return o.trueByte, o.present&flagTrueByte != 0 }
