// Copyright 2025 Kim Wittenburg. All rights reserved.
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
// writes the header. If the arguments are zero values, ExpectHeader removes the
// expectation.
var ExpectHeader func(e any, tag asn1.Tag, constructed bool, length int)
