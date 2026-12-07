// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package options

// The flags of the asn1 package.
const (
	FlagReserved Flag = 1 << iota // the LSB stores the value of a flag

	asn1FlagsEnd // the first flag of the next area
)

// A TypeOption is an [Option] that modifies a single ASN.1 type. It does not
// change an [Options] set.
type TypeOption interface {
	Option
	applyType(v TypeOptions) TypeOptions
}

// TypeOptions contains the options of a single ASN.1 type.
type TypeOptions struct {
	Tag      uint16 // the tag of the Implicit or Explicit option, or 0
	Explicit bool
	Nullable bool
	Schema   any // *asn1.Schema from WithSchema, or nil
}

// NewTypeOptions returns the options of a single ASN.1 type that opts give. It
// ignores other options.
func NewTypeOptions[O Option](opts ...O) TypeOptions {
	var v TypeOptions
	for _, opt := range opts {
		if vo, ok := any(opt).(TypeOption); ok {
			v = vo.applyType(v)
		}
	}
	return v
}

// WithSchema returns a TypeOption that sets the schema for a single data value.
// See [codello.dev/asn1.WithSchema].
func WithSchema(s any) TypeOption { return schemaOption{s: s} }

type schemaOption struct{ s any }

func (schemaOption) apply(o Options) Options { return o }

func (s schemaOption) applyType(v TypeOptions) TypeOptions {
	v.Schema = s.s
	return v
}

// Implicit returns an Option that sets an IMPLICIT tag. See
// [codello.dev/asn1.Implicit].
func Implicit(tag uint16) TypeOption { return implicitTag(tag) }

type implicitTag uint16

func (implicitTag) apply(o Options) Options { return o }

func (t implicitTag) applyType(v TypeOptions) TypeOptions {
	v.Tag, v.Explicit = uint16(t), false
	return v
}

// Explicit returns an Option that sets an EXPLICIT tag. See
// [codello.dev/asn1.Explicit].
func Explicit(tag uint16) TypeOption { return explicitTag(tag) }

type explicitTag uint16

func (explicitTag) apply(o Options) Options { return o }

func (t explicitTag) applyType(v TypeOptions) TypeOptions {
	v.Tag, v.Explicit = uint16(t), true
	return v
}

// Nullable is the Option that allows NULL. See [codello.dev/asn1.Nullable].
var Nullable TypeOption = nullable{}

type nullable struct{}

func (nullable) apply(o Options) Options { return o }

func (nullable) applyType(v TypeOptions) TypeOptions {
	v.Nullable = true
	return v
}
