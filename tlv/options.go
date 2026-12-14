// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
)

// RequireMinimalLength returns an option that requires length octets with the
// minimum number of octets. Rec. ITU-T X.690, sections 9.1 and 10.1 require
// this for CER and DER.
//
// During encoding, longer length octets of copied data values are shortened.
// If this changes the length of a containing data value, an error occurs.
// During decoding, longer length octets are rejected.
func RequireMinimalLength(v bool) asn1.Option {
	if v {
		return options.FlagTLVMinimalLength | options.True
	}
	return options.FlagTLVMinimalLength | options.False
}

// RequireDefiniteLength returns an option that requires the definite form of
// length octets for constructed data values. Rec. ITU-T X.690, section 10.1
// requires this for DER. If v is true, the option sets
// [RequireIndefiniteLength] to false.
//
// During encoding, the indefinite form produces an error. During decoding, the
// indefinite form is rejected.
func RequireDefiniteLength(v bool) asn1.Option {
	if v {
		return options.FlagTLVDefiniteLength | options.True
	}
	return options.FlagTLVDefiniteLength | options.False
}

// RequireIndefiniteLength returns an option that requires the indefinite form
// of length octets for constructed data values. Rec. ITU-T X.690, section 9.1
// requires this for CER. If v is true, the option sets [RequireDefiniteLength]
// to false.
//
// During encoding, constructed data values are converted to the indefinite
// form. During decoding, the definite form is rejected for constructed data
// values.
func RequireIndefiniteLength(v bool) asn1.Option {
	if v {
		return options.FlagTLVIndefiniteLength | options.True
	}
	return options.FlagTLVIndefiniteLength | options.False
}
