// Package coer implements the ASN.1 Canonical Octet Encoding Rules
// (CANONICAL-OER / COER). The Canonical Octet Encoding Rules are defined in
// [Rec. ITU-T X.696].
//
// COER is a subset of BASIC-OER. The functions of this package are the same as
// the functions of the [oer] package, with [oer.Canonical] applied first.
// Options that the caller gives override [oer.Canonical].
//
// [Rec. ITU-T X.696]: https://www.itu.int/rec/T-REC-X.696
package coer

import (
	"io"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

// withPreset returns opts with [oer.Canonical] as the first option. The result
// uses buf if possible, so that a caller can keep it on the stack.
func withPreset(buf *[4]asn1.Option, opts []asn1.Option) []asn1.Option {
	return append(append(buf[:0], oer.Canonical), opts...)
}

// Marshal returns the COER encoding of v. See [oer.Marshal] for details.
func Marshal(v any, opts ...asn1.Option) ([]byte, error) {
	var buf [4]asn1.Option
	return oer.Marshal(v, withPreset(&buf, opts)...)
}

// MarshalWrite writes the COER encoding of v to w. See [oer.MarshalWrite] for
// details.
func MarshalWrite(w io.Writer, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return oer.MarshalWrite(w, v, withPreset(&buf, opts)...)
}

// Unmarshal decodes the COER-encoded data value in b into the value pointed to
// by v. See [oer.Unmarshal] for details.
func Unmarshal(b []byte, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return oer.Unmarshal(b, v, withPreset(&buf, opts)...)
}

// UnmarshalRead decodes the COER-encoded data value from r into the value
// pointed to by v. See [oer.UnmarshalRead] for details.
func UnmarshalRead(r io.Reader, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return oer.UnmarshalRead(r, v, withPreset(&buf, opts)...)
}

// UnmarshalDecode decodes one COER-encoded data value from r into the value
// pointed to by v. See [oer.UnmarshalDecode] for details.
func UnmarshalDecode(r io.Reader, v any, opts ...asn1.Option) error {
	var buf [4]asn1.Option
	return oer.UnmarshalDecode(r, v, withPreset(&buf, opts)...)
}
