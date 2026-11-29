// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package options

// The flags of the tlv package. The functions in [codello.dev/asn1/tlv] set
// them.
const (
	FlagTLVMinimalLength    Flag = asn1FlagsEnd << iota // length values must be encoded in the minimal form
	FlagTLVDefiniteLength                               // constructed data values use the definite form
	FlagTLVIndefiniteLength                             // constructed data values use the indefinite form

	tlvFlagsEnd // the first flag of the next area
)
