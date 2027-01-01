package oer

import (
	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
)

// The options of [Canonical]. A pointer to an [asn1.Options] value converts to
// an [asn1.Option] without an allocation.
var canonicalOptions = options.New(
	WithTrueByte(0xFF),
	RequireMinimalLength(true),
	RequireMinimalIntegers(true),
	RequireCanonicalBitStrings(true),
	RequireSortedSetOf(true),
	RequireCanonicalTimes(true),
)

// Canonical is an option that sets the options for the Canonical Octet Encoding
// Rules (CANONICAL-OER / COER) of Rec. ITU-T X.696, section 31.
var Canonical asn1.Option = &canonicalOptions

// WithTrueByte returns an option that sets the octet for the BOOLEAN value
// TRUE. Rec. ITU-T X.696, section 31.3 requires 0xFF for CANONICAL-OER.
//
// During encoding, TRUE is written as b (or 0xFF if b is 0). During decoding,
// values other than 0x00 and b are rejected. If b is 0, all non-zero values are
// valid TRUE values.
func WithTrueByte(b byte) asn1.Option { return options.WithTrueByte(b) }

// RequireMinimalLength returns an option that requires length determinants to
// use the smallest possible form (Rec. ITU-T X.696, section 31.2).
//
// During encoding, minimal length determinants are always written. During
// decoding, non-minimal length determinants are rejected.
func RequireMinimalLength(v bool) asn1.Option {
	if v {
		return options.FlagMinimalLength | options.True
	}
	return options.FlagMinimalLength | options.False
}

// RequireMinimalIntegers returns an option that requires variable-size INTEGER
// values, ENUMERATED values, and SEQUENCE OF / SET OF quantities to use the
// smallest possible form (Rec. ITU-T X.696, sections 31.4, 31.5, and 31.7).
//
// During encoding, minimal encodings are always written. During decoding,
// non-minimal encodings are rejected.
func RequireMinimalIntegers(v bool) asn1.Option {
	if v {
		return options.FlagMinimalIntegers | options.True
	}
	return options.FlagMinimalIntegers | options.False
}

// RequireCanonicalBitStrings returns an option that requires the canonical form
// of Rec. ITU-T X.696, section 31.6 for variable-size BIT STRING values with
// named bits.
//
// During encoding, trailing zero bits are trimmed down to the minimum effective
// size when the schema defines NamedNumbers. During decoding, trailing zero
// bits beyond the minimum effective size are rejected.
func RequireCanonicalBitStrings(v bool) asn1.Option {
	if v {
		return options.FlagCanonicalBitStrings | options.True
	}
	return options.FlagCanonicalBitStrings | options.False
}

// RequireSortedSetOf returns an option that requires the elements of a SET OF
// value to appear in ascending order of their encodings, compared with zero
// octets padded on the right to equal length (Rec. ITU-T X.696, section 31.8).
//
// During encoding, all elements are buffered in memory and sorted. During
// decoding, set order is currently ignored.
func RequireSortedSetOf(v bool) asn1.Option {
	if v {
		return options.FlagSortedSetOf | options.True
	}
	return options.FlagSortedSetOf | options.False
}

// RequireCanonicalTimes returns an option that requires the canonical form of
// Rec. ITU-T X.690, sections 11.7 and 11.8 for UTCTime and GeneralizedTime
// values (Rec. ITU-T X.696, section 31.11).
//
// During encoding, values are converted to UTC. Values in local time produce an
// error. During decoding, non-canonical values are rejected.
func RequireCanonicalTimes(v bool) asn1.Option {
	if v {
		return options.FlagCanonicalTimes | options.True
	}
	return options.FlagCanonicalTimes | options.False
}
