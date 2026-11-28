// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import "codello.dev/asn1/internal/options"

// An Option configures the encoding or decoding of data values. Subpackages in
// this module can provide options relevant to their encoding rules. If options
// conflict, a later option overrides an earlier one. A function ignores the
// options that do not apply to it.
type Option = options.Option

// A ValueOption is an [Option] that applies only to the top-level data value of
// a call, not to nested data values. A ValueOption has the same effect as the
// corresponding struct tag.
type ValueOption = options.ValueOption

// Options contains options to configure the defails of encoding rules. All
// packages in this module share the [Options] type, but each package only
// respects the options that are relevant to its encoding rules.
type Options = options.Options

// Implicit returns a ValueOption that uses IMPLICIT tagging with tag. The tag
// replaces the tag of the data value. If tag is [TagReserved], Implicit panics.
func Implicit(tag Tag) ValueOption {
	if tag == TagReserved {
		panic("asn1: Implicit with reserved tag")
	}
	return options.Implicit(uint16(tag))
}

// Explicit returns a ValueOption that uses EXPLICIT tagging with tag. The data
// value is wrapped in a constructed data value with tag. If tag is
// [TagReserved], Explicit panics.
func Explicit(tag Tag) ValueOption {
	if tag == TagReserved {
		panic("asn1: Explicit with reserved tag")
	}
	return options.Explicit(uint16(tag))
}

// Nullable returns a ValueOption that allows the data value to be NULL. A
// nullable data value cannot have an IMPLICIT tag.
func Nullable() ValueOption { return options.Nullable }

// GetOption returns the value of an option in opts, and reports whether the
// option is set in opts. setter is the function that sets the corresponding
// option, for example [codello.dev/asn1/tlv.RequireMinimalLength]. If setter
// does not make an option, GetOption panics.
func GetOption[T any](opts Options, setter func(T) Option) (T, bool) {
	return options.Get(opts, setter)
}
