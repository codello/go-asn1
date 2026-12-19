// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/tlv"
)

// The options of [DER] and [CER]. A pointer to an [asn1.Options] value converts
// to an [asn1.Option] without an allocation.
var (
	derOptions = options.New(
		tlv.RequireMinimalLength(true),
		tlv.RequireDefiniteLength(true),
		WithTrueByte(0xFF),
		WithSetOrder(SetOrderDER),
		RequireSortedSetOf(true),
		RequireCanonicalTimes(true),
		RequireCanonicalBitStrings(true),
		RequireNormalizedReals(true),
		RequirePrimitiveStrings(true),
	)
	cerOptions = options.New(
		tlv.RequireMinimalLength(true),
		tlv.RequireIndefiniteLength(true),
		WithTrueByte(0xFF),
		WithSetOrder(SetOrderCER),
		RequireSortedSetOf(true),
		RequireCanonicalTimes(true),
		RequireCanonicalBitStrings(true),
		RequireNormalizedReals(true),
		WithSegmentSize(1000),
	)
)

// DER is an option that sets the options for the Distinguished Encoding Rules
// of Rec. ITU-T X.690, sections 10 and 11.
var DER asn1.Option = &derOptions

// CER is an option that sets the options for the Canonical Encoding Rules of
// Rec. ITU-T X.690, sections 9 and 11.
var CER asn1.Option = &cerOptions

// WithTrueByte returns an option that sets the contents octet for the BOOLEAN
// value TRUE. Rec. ITU-T X.690, section 11.1 requires 0xFF for DER and CER.
//
// During encoding, TRUE is written as b. During decoding, values other than
// 0x00 and b are rejected. If b is 0, all non-zero values are valid TRUE
// values.
func WithTrueByte(b byte) asn1.Option { return options.WithTrueByte(b) }

// SetOrder specifies the component order required for ASN.1 SET values.
type SetOrder uint8

// Predefined [SetOrder] values.
const (
	// SetOrderAny places no order requirement on SET components (BER, Rec.
	// ITU-T X.690, section 8.11).
	SetOrderAny SetOrder = iota

	// SetOrderDER orders SET components by their encoded outermost tag in
	// canonical tag order (DER, Rec. ITU-T X.690, section 10.3).
	SetOrderDER

	// SetOrderCER orders SET components in canonical tag order, using the
	// smallest tag among its alternatives for each untagged CHOICE component
	// (CER, Rec. ITU-T X.690, section 9.3).
	SetOrderCER
)

// WithSetOrder returns an option that sets the ordering rule for SET
// components. WithSetOrder panics if order is not a valid [SetOrder].
//
// During encoding, present components are written in the requested order.
// During decoding, out-of-order components are rejected.
func WithSetOrder(order SetOrder) asn1.Option {
	if order > SetOrderCER {
		panic("ber: invalid set order")
	}
	return options.WithSetOrder(order)
}

// RequireSortedSetOf returns an option that requires the elements of a SET OF
// value in ascending order of their encodings. Rec. ITU-T X.690, section 11.6
// requires this for DER and CER.
//
// During encoding, all elements are buffered in memory and sorted. During
// decoding, set order is currently ignored.
func RequireSortedSetOf(v bool) asn1.Option {
	if v {
		return options.FlagBERSortedSetOf | options.True
	}
	return options.FlagBERSortedSetOf | options.False
}

// RequireCanonicalTimes returns an option that requires the canonical form of
// Rec. ITU-T X.690, sections 11.7 to 11.9 for the time types. DER and CER
// require this. UTCTime and GeneralizedTime values use UTC.
//
// During encoding, values are converted to UTC. Values in local time produce an
// error. During decoding non-canonical values are rejected.
func RequireCanonicalTimes(v bool) asn1.Option {
	if v {
		return options.FlagBERCanonicalTimes | options.True
	}
	return options.FlagBERCanonicalTimes | options.False
}

// RequireCanonicalBitStrings returns an option that requires the canonical form
// of Rec. ITU-T X.690, section 11.2 for BIT STRING values (as required by DER
// and CER).
//
// During encoding, unused bits are always zero, and trailing zero bits are
// removed when the schema indicates the use of NamedNumbers. During decoding,
// non-zero unused bits and trailing zero bits (for NamedNumbers) are rejected.
func RequireCanonicalBitStrings(v bool) asn1.Option {
	if v {
		return options.FlagBERCanonicalBitStrings | options.True
	}
	return options.FlagBERCanonicalBitStrings | options.False
}

// RequireNormalizedReals returns an option that requires the form of Rec.
// ITU-T X.690, section 11.3 for REAL values. DER and CER require this. A binary
// encoding uses base 2, a scaling factor of 0, an odd mantissa, and the fewest
// octets for the mantissa and the exponent. A decimal encoding uses the NR3
// form of section 11.3.2.
//
// During encoding, REAL values are always written in the normalized binary
// form. During decoding, other forms are rejected.
func RequireNormalizedReals(v bool) asn1.Option {
	if v {
		return options.FlagBERNormalizedReals | options.True
	}
	return options.FlagBERNormalizedReals | options.False
}

// RequirePrimitiveStrings returns an option that requires the primitive form
// for BIT STRING, OCTET STRING and restricted character string values. Rec.
// ITU-T X.690, section 10.2 requires this for DER. If v is true, the option
// replaces [WithSegmentSize].
//
// During encoding, the primitive form is used. During decoding, the
// constructed form is rejected.
func RequirePrimitiveStrings(v bool) asn1.Option { return options.PrimitiveStrings(v) }

// WithSegmentSize returns an option that sets the segment size n for BIT
// STRING, OCTET STRING and restricted character string values. A value of at
// most n octets uses the primitive form. A longer value uses the constructed
// form, with primitive segments of n octets. Only the last segment can be
// shorter. Rec. ITU-T X.690, section 9.2 requires a segment size of 1000 for
// CER. The option replaces [RequirePrimitiveStrings]. If n is 0, strings can
// use all forms.
//
// During encoding, longer values are split into segments. During decoding,
// other forms are rejected.
func WithSegmentSize(n int) asn1.Option {
	if n < 0 || n == 1 {
		panic("ber: invalid segment size")
	}
	return options.WithSegmentSize(n)
}
