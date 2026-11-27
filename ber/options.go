// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"codello.dev/asn1"
	"codello.dev/asn1/internal"
)

// An Option configures the encoding or decoding of a data value. The options
// of a call apply to the top-level data value. They have the same effect as
// the corresponding struct tags. If options conflict, a later option overrides
// an earlier one.
type Option = internal.Option

// Implicit returns an Option that uses IMPLICIT tagging with tag. The tag
// replaces the tag of the data value. The tag must not be [asn1.TagReserved].
func Implicit(tag asn1.Tag) Option { return internal.ImplicitOption(tag) }

// Explicit returns an Option that uses EXPLICIT tagging with tag. The data
// value is wrapped in a constructed data value with tag. The tag must not be
// [asn1.TagReserved].
func Explicit(tag asn1.Tag) Option { return internal.ExplicitOption(tag) }

// Nullable returns an Option that allows the data value to be NULL. A nullable
// data value cannot have an IMPLICIT tag.
func Nullable() Option { return internal.NullableOption() }
