// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import "codello.dev/asn1/internal/options"

// An Option configures the encoding or decoding of data values. Subpackages in
// this module provide options relevant to their encoding rules. If options
// conflict, a later option overrides an earlier one. A function ignores the
// options that do not apply to it.
type Option = options.Option

// A TypeOption is an [Option] that derives a new ASN.1 type from an existing
// one. In [Schema.With], [Component.With], and [ReflectSchema], options are
// applied sequentially to derive the schema or component. In encoding or
// decoding calls, a TypeOption modifies the type of top-level data values.
type TypeOption = options.TypeOption

// Options contains a set of options to configure the details of encoding rules.
// All packages in this module share the [Options] type, but each package only
// considers the options that are relevant to its encoding rules.
type Options = options.Options

// JoinOptions combines opts into a single [Options] value. If options conflict,
// a later option overrides an earlier one. JoinOptions ignores nil options and
// [TypeOption] values.
func JoinOptions(opts ...Option) Options {
	return options.New(opts...)
}

// Implicit returns a TypeOption that uses IMPLICIT tagging with tag. The tag
// replaces the outermost tag of the type. If tag is [TagReserved], Implicit
// panics.
func Implicit(tag Tag) TypeOption {
	if tag == TagReserved {
		panic("asn1: Implicit with reserved tag")
	}
	return options.Implicit(uint16(tag))
}

// Explicit returns a TypeOption that uses EXPLICIT tagging with tag. The tag is
// added in front of the tags of the type. If tag is [TagReserved], Explicit
// panics.
func Explicit(tag Tag) TypeOption {
	if tag == TagReserved {
		panic("asn1: Explicit with reserved tag")
	}
	return options.Explicit(uint16(tag))
}

// WithSchema returns a [TypeOption] that uses the given [Schema] s for a single
// data value. s must be a resolved schema. If s is nil, WithSchema panics.
//
// Encoding rules cache Schemas by their pointer, so callers should only use
// fixed [*Schema] values (for example from [SchemaFor] or package-level
// variables) rather than constructing a new composite schema on every call.
//
// WithSchema cannot be used with Schema.With, Component.With, or ReflectSchema.
func WithSchema(s *Schema) TypeOption {
	if s == nil {
		panic("asn1: WithSchema with nil schema")
	}
	return options.WithSchema(s)
}

// WithConstraints returns a [TypeOption] that applies ASN.1 constraints to a
// single type. Multiple WithConstraints options (or multiple arguments) are
// applied in serial order as in ASN.1 notation, so a later constraint removes
// the extensibility of earlier ones.
//
// WithConstraints panics if a constraint is invalid or if merging yields an
// empty constraint.
func WithConstraints(c Constraints, more ...Constraints) TypeOption {
	if err := c.validateSelf(); err != nil {
		panic("asn1: " + err.Error())
	}
	merged := c.clone()
	for _, next := range more {
		var err error
		if merged, err = merged.Merge(next); err != nil {
			panic("asn1: " + err.Error())
		}
	}
	return options.WithConstraints(merged, func(a, b any) (any, error) {
		return a.(Constraints).Merge(b.(Constraints))
	})
}

// SkipValidation returns an [Option] that skips calls to
// [Validator.ASN1Validate] during encoding and decoding. Data constraints in
// [Schema.Constraints] and [Component.Constraints] are always checked.
func SkipValidation(v bool) Option {
	if v {
		return options.FlagASN1SkipValidation | options.True
	}
	return options.FlagASN1SkipValidation | options.False
}

// GetOption returns the value of an option in opts, and reports whether the
// option is set in opts. setter is the function that sets the corresponding
// option, for example [codello.dev/asn1/tlv.RequireMinimalLength]. If setter
// is not a valid option from this module, GetOption panics.
func GetOption[T any](opts Options, setter func(T) Option) (T, bool) {
	return options.Get(opts, setter)
}
