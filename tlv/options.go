// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
)

// RequireMinimalLength returns an option that requires length octets with the
// minimum number of octets. Rec. ITU-T X.690, 9.1 and 10.1 require this for CER
// and DER.
func RequireMinimalLength(v bool) asn1.Option {
	if v {
		return options.FlagTLVMinimalLength | options.True
	}
	return options.FlagTLVMinimalLength | options.False
}

// RequireDefiniteLength returns an option that requires the definite form of
// length octets for constructed data values. Rec. ITU-T X.690, 10.1 requires
// this for DER. An Encoder cannot convert the indefinite form. If v is true,
// the option sets RequireIndefiniteLength to false.
func RequireDefiniteLength(v bool) asn1.Option {
	if v {
		return options.FlagTLVDefiniteLength | options.True
	}
	return options.FlagTLVDefiniteLength | options.False
}

// RequireIndefiniteLength returns an option that requires the indefinite form
// of length octets for constructed data values. Rec. ITU-T X.690, 9.1 requires
// this for CER. If v is true, the option sets RequireDefiniteLength to false.
func RequireIndefiniteLength(v bool) asn1.Option {
	if v {
		return options.FlagTLVIndefiniteLength | options.True
	}
	return options.FlagTLVIndefiniteLength | options.False
}
