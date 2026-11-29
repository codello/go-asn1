// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
)

// WithTrueByte returns an option that sets the contents octet for the BOOLEAN
// value TRUE. An encoder writes b for TRUE. A decoder returns an error for
// values other than 0x00 and b. Rec. ITU-T X.690, 11.1 requires 0xFF for DER
// and CER.
//
// If b is 0, all non-zero values are valid TRUE values. This is the default.
func WithTrueByte(b byte) asn1.Option { return options.WithTrueByte(b) }

// RequireSortedSetOf returns an option that requires the elements of an
// [asn1.SetOf] in ascending order of their encodings. Rec. ITU-T X.690, 11.6
// requires this for DER and CER. Sorting the elements buffers the encoding of
// the entire set in memory.
func RequireSortedSetOf(v bool) asn1.Option {
	if v {
		return options.FlagBERSortedSetOf | options.True
	}
	return options.FlagBERSortedSetOf | options.False
}

// RequireCanonicalTimes returns an option that requires the canonical form of
// Rec. ITU-T X.690, 11.7 to 11.9 for the time types. DER and CER require this.
// UTCTime and GeneralizedTime values use UTC. An encoder converts these values
// to UTC. It returns an error for a local time without a time zone. A decoder
// returns an error for other forms.
func RequireCanonicalTimes(v bool) asn1.Option {
	if v {
		return options.FlagBERCanonicalTimes | options.True
	}
	return options.FlagBERCanonicalTimes | options.False
}

// RequireZeroUnusedBits returns an option that  the unused bits in the final
// octet of a BIT STRING are all zeros. Rec. ITU-T X.690, 11.2.1 requires this
// for DER and CER. A decoder returns an error for unused bits that are not zero.
// An encoder always sets the unused bits to zero.
func RequireZeroUnusedBits(v bool) asn1.Option {
	if v {
		return options.FlagBERZeroUnusedBits | options.True
	}
	return options.FlagBERZeroUnusedBits | options.False
}

// RequireNormalizedReals returns an option that requires the form of Rec.
// ITU-T X.690, 11.3 for REAL values. DER and CER require this. A binary encoding
// uses base 2, a scaling factor of 0, an odd mantissa, and the fewest octets for
// the mantissa and the exponent. A decimal encoding uses the NR3 form of 11.3.2.
// A decoder returns an error for other forms. An encoder writes REALs using the
// normalized binary form.
func RequireNormalizedReals(v bool) asn1.Option {
	if v {
		return options.FlagBERNormalizedReals | options.True
	}
	return options.FlagBERNormalizedReals | options.False
}

// RequirePrimitiveStrings returns an option that requires the primitive form
// for BIT STRING, OCTET STRING and restricted character string values. Rec.
// ITU-T X.690, 10.2 requires this for DER. A decoder returns an error for the
// constructed form. If v is true, the option replaces [WithSegmentSize].
func RequirePrimitiveStrings(v bool) asn1.Option { return options.PrimitiveStrings(v) }

// WithSegmentSize returns an option that sets the segment size n for BIT
// STRING, OCTET STRING and restricted character string values. A value of at
// most n octets uses the primitive form. A longer value uses the constructed
// form, with primitive segments of n octets. Only the last segment can be
// shorter. Rec. ITU-T X.690, 9.2 requires a segment size of 1000 for CER.
//
// An encoder splits the values into segments. A decoder returns an error for
// other forms. The option replaces [RequirePrimitiveStrings]. If n is 0,
// strings can use all forms. This is the default.
func WithSegmentSize(n int) asn1.Option {
	if n < 0 || n == 1 {
		panic("ber: invalid segment size")
	}
	return options.WithSegmentSize(n)
}
