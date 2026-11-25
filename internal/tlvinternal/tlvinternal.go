// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package tlvinternal gives the packages of this module access to unexported
// functionality of package tlv. Package tlv sets the variables during its
// initialization.
package tlvinternal

// FinishPrimitive advances d, a *tlv.Decoder, past its current primitive data
// value, if all of its bytes have been read. Otherwise, FinishPrimitive returns
// an error. If the current data value is not primitive, FinishPrimitive has no
// effect. FinishPrimitive does not read from the input.
var FinishPrimitive func(d any) error
