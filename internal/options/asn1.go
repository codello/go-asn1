// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package options

// The flags of the asn1 package.
const (
	FlagReserved Flag = 1 << iota // the LSB stores the value of a flag

	asn1FlagsEnd // the first flag of the next area
)

// A ValueOption is an [Option] that applies to a single data value. It does not
// change an [Options] set.
type ValueOption interface {
	Option
	applyValue(v ValueOptions) ValueOptions
}

// ValueOptions contains the options of a single data value.
type ValueOptions struct {
	Tag      uint16 // the tag of the Implicit or Explicit option, or 0
	Explicit bool
	Nullable bool
}

// NewValueOptions returns the options of a single data value that opts give. It
// ignores other options.
func NewValueOptions[O Option](opts ...O) ValueOptions {
	var v ValueOptions
	for _, opt := range opts {
		if vo, ok := any(opt).(ValueOption); ok {
			v = vo.applyValue(v)
		}
	}
	return v
}

// Implicit returns an Option that sets an IMPLICIT tag. See
// [codello.dev/asn1.Implicit].
func Implicit(tag uint16) ValueOption { return implicitTag(tag) }

type implicitTag uint16

func (implicitTag) apply(o Options) Options { return o }

func (t implicitTag) applyValue(v ValueOptions) ValueOptions {
	v.Tag, v.Explicit = uint16(t), false
	return v
}

// Explicit returns an Option that sets an EXPLICIT tag. See
// [codello.dev/asn1.Explicit].
func Explicit(tag uint16) ValueOption { return explicitTag(tag) }

type explicitTag uint16

func (explicitTag) apply(o Options) Options { return o }

func (t explicitTag) applyValue(v ValueOptions) ValueOptions {
	v.Tag, v.Explicit = uint16(t), true
	return v
}

// Nullable is the Option that allows NULL. See [codello.dev/asn1.Nullable].
var Nullable ValueOption = nullable{}

type nullable struct{}

func (nullable) apply(o Options) Options { return o }

func (nullable) applyValue(v ValueOptions) ValueOptions {
	v.Nullable = true
	return v
}
