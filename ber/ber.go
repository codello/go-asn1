// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package ber implements the ASN.1 Basic Encoding Rules (BER). The Basic
// Encoding Rules are defined in [Rec. ITU-T X.690].
// See also “[A Layman's Guide to a Subset of ASN.1, BER, and DER]”.
//
// See the package documentation of the asn1 package for details how Go types
// translate to ASN.1 types. Types following that specification can be encoded
// into and decoded from a stream of binary data using the Basic Encoding Rules
// using this package. The following limitations apply:
//
//   - When decoding an ASN.1 INTEGER type into a Go integer, the size of the
//     integer is limited by the size of the Go type. This limitation does not apply
//     to [*math/big.Int].
//   - When decoding an ASN.1 REAL type into a Go float64 or float32, the size of
//     the value is limited by the size of the Go type. When using [*math/big.Float],
//     the size limitations of that type apply.
//   - When decoding binary data into a pre-allocated byte slice, the data will
//     overwrite existing data in the slice.
//   - When decoding binary data into a byte array, the number of bytes in the
//     data value must match the length of the array exactly.
//   - When decoding a constructed encoding into an array, the number of data values
//     in the sequence must match the length of the array exactly.
//   - Decoding into a nil interface{} will decode known types as their
//     corresponding Go values. Unrecognized types will be stored as [RawValue].
//     Decoding into a non-nil interface decodes into a value of its dynamic type
//     and stores that value in the interface.
//
// [Rec. ITU-T X.690]: https://www.itu.int/rec/T-REC-X.690
// [A Layman's Guide to a Subset of ASN.1, BER, and DER]: http://luca.ntop.org/Teaching/Appunti/asn1.html
package ber

import (
	"bytes"
	"io"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

// A Flag accepts any data and is set to true if present. A flag cannot be
// encoded into BER. In most cases, a Flag should be used on an optional type.
type Flag bool

// ASN1Schema implements [asn1.SchemaDefiner]. A Flag is natively an open type.
func (Flag) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

// maxDepth is the maximum nesting depth of data values. It prevents a stack
// overflow from recursive Go types and from cyclic values.
const maxDepth = 10000

// A RawValue is the encoding of one complete data value: its header, its
// contents and, if it uses the indefinite-length format, its end-of-contents
// marker. During decoding, a RawValue receives the exact bytes of the input and
// the TLV structure of the data value is validated. During encoding, the bytes
// are written unchanged. Encoding fails if the RawValue is not valid, if its TLV
// structure does not satisfy the options, or if the field has an IMPLICIT tag
// that is different from the tag in the RawValue.
//
// Only the TLV structure of a RawValue is validated. The contents of primitive
// values are not validated. For example, a RawValue can contain a BOOLEAN value
// that [DER] does not permit.
type RawValue []byte

// ASN1Schema implements [asn1.SchemaDefiner]. A RawValue is natively an open type.
func (RawValue) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

// Header returns the header of the data value in v and the number of bytes of
// the header. Header does not validate the rest of v.
func (v RawValue) Header() (tlv.Header, int, error) {
	d := tlv.NewDecoder(bytes.NewReader(v))
	h, _, err := d.ReadHeader()
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return tlv.Header{}, 0, err
	}
	return h, int(d.InputOffset()), nil
}

// IsValid reports whether v is the encoding of exactly one data value with a
// valid TLV structure. IsValid does not validate the contents of primitive
// values.
func (v RawValue) IsValid() bool {
	_, _, _, err := tlvinternal.ValidateRawValue(v, asn1.Options{}) //nolint:dogsled // The blank identifiers are the header, which is split to prevent an import cycle.
	return err == nil
}
