// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package options

// The flags of the asn1 package.
const (
	FlagReserved     Flag = 1 << iota // the LSB stores the value of a flag
	FlagASN1Explicit                  // the tag is EXPLICIT
	FlagASN1Nullable

	asn1FlagsEnd // the first flag of the next area
)

// Tag returns the tag of the Implicit or Explicit option. If o does not contain
// the option, Tag returns 0.
func Tag(o Options) uint16 { return o.asn1Tag }

// Implicit returns an Option that sets an IMPLICIT tag.
func Implicit(tag uint16) ValueOption { return implicitTag(tag) }

type implicitTag uint16

func (implicitTag) valueOption() {}

func (t implicitTag) apply(o Options) Options {
	o.asn1Tag = uint16(t)
	return FlagASN1Explicit.apply(o)
}

// Explicit returns an Option that sets an EXPLICIT tag.
func Explicit(tag uint16) ValueOption { return explicitTag(tag) }

type explicitTag uint16

func (explicitTag) valueOption() {}

func (t explicitTag) apply(o Options) Options {
	o.asn1Tag = uint16(t)
	return (FlagASN1Explicit | True).apply(o)
}

// Nullable is the Option that allows NULL.
var Nullable ValueOption = nullable{}

type nullable struct{}

func (nullable) valueOption() {}

func (nullable) apply(o Options) Options { return (FlagASN1Nullable | True).apply(o) }
