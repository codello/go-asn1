// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package der implements the ASN.1 Distinguished Encoding Rules (DER). The
// Distinguished Encoding Rules are defined in [Rec. ITU-T X.690].
//
// DER is a subset of BER. The functions of this package are the same as the
// functions of the [ber] package, with [ber.DER] applied first. Options
// that the caller gives override [ber.DER].
//
// [Rec. ITU-T X.690]: https://www.itu.int/rec/T-REC-X.690
package der

import (
	"io"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// withPreset returns opts with [ber.DER] as the first option. The result uses
// buf if possible, so that a caller can keep it on the stack.
func withPreset(buf *[4]asn1.Option, opts []asn1.Option) []asn1.Option {
	return append(append(buf[:0], ber.DER), opts...)
}

// Marshal returns the DER encoding of v. See [ber.Marshal] for details.
func Marshal(v any, opts ...asn1.Option) ([]byte, error) {
	var buf [4]asn1.Option
	return ber.Marshal(v, withPreset(&buf, opts)...)
}

// MarshalWrite writes the DER encoding of v to w. See [ber.MarshalWrite] for
// details.
func MarshalWrite(w io.Writer, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return ber.MarshalWrite(w, v, withPreset(&buf, opts)...)
}

// MarshalEncode writes the DER encoding of v to e. See [ber.MarshalEncode] for
// details.
func MarshalEncode(e *tlv.Encoder, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return ber.MarshalEncode(e, v, withPreset(&buf, opts)...)
}

// Unmarshal decodes the DER-encoded data value in b into the value pointed to
// by v. See [ber.Unmarshal] for details.
func Unmarshal(b []byte, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return ber.Unmarshal(b, v, withPreset(&buf, opts)...)
}

// UnmarshalRead decodes the DER-encoded data value from r into the value
// pointed to by v. See [ber.UnmarshalRead] for details.
func UnmarshalRead(r io.Reader, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return ber.UnmarshalRead(r, v, withPreset(&buf, opts)...)
}

// UnmarshalDecode decodes the next DER-encoded data value from d into the value
// pointed to by v. See [ber.UnmarshalDecode] for details.
func UnmarshalDecode(d *tlv.Decoder, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return ber.UnmarshalDecode(d, v, withPreset(&buf, opts)...)
}

// UnmarshalDecodeAll decodes the remaining DER-encoded data values of the
// current constructed data value of d into the slice or array pointed to by v.
// See [ber.UnmarshalDecodeAll] for details.
func UnmarshalDecodeAll(d *tlv.Decoder, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return ber.UnmarshalDecodeAll(d, v, withPreset(&buf, opts)...)
}
