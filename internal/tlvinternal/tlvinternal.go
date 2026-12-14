// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package tlvinternal gives the packages of this module access to unexported
// functionality of package tlv. Package tlv sets the variables during its
// initialization.
package tlvinternal

import "codello.dev/asn1"

// FinishPrimitive advances c, a *tlv.Decoder or *tlv.Encoder, past its current
// primitive data value, if all of its bytes have been read or written.
// Otherwise, FinishPrimitive returns an error. If the current data value is not
// primitive, FinishPrimitive has no effect. FinishPrimitive does not read from
// the input or write to the output.
var FinishPrimitive func(c any) error

// ExpectHeader sets the expected header of the next data value that e, a
// *tlv.Encoder, writes. If the next header written by e is different, e returns
// an error and does not write the header. The expectation is removed when e
// successfully writes the header. If the arguments are zero values,
// ExpectHeader removes the expectation.
var ExpectHeader func(e any, tag asn1.Tag, constructed bool, length int)

// ValidateRawValue validates that b is the encoding of one data value with a
// valid TLV structure that satisfies o. If b is valid ValidateRawValue returns
// the header of the data value. Otherwise, it returns an error. It does not
// validate the contents of primitive values.
var ValidateRawValue func(b []byte, o asn1.Options) (tag asn1.Tag, constructed bool, length int, err error)

// WriteRawValue writes b to e, a *tlv.Encoder without validation. b must be
// valid according to [ValidateRawValue] and have the header given by the other
// arguments.
var WriteRawValue func(e any, b []byte, tag asn1.Tag, constructed bool, length int) error

// SetOptions sets the options of c, a *tlv.Decoder or *tlv.Encoder, to o and
// returns the previous options.
var SetOptions func(c any, o asn1.Options) asn1.Options
