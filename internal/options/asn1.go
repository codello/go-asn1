// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package options

// Flags of the asn1 package.
const (
	FlagReserved           Flag = 1 << iota // the LSB stores the value of a flag
	FlagASN1SkipValidation                  // skip Validator.ASN1Validate calls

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
	Tag         uint16 // the tag of the Implicit or Explicit option, or 0
	Explicit    bool
	Schema      any // *asn1.Schema from WithSchema, or nil
	Constraints any // asn1.Constraints from WithConstraints, error on invalid merge, or nil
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

// Implicit returns a TypeOption that sets an IMPLICIT tag. See
// [codello.dev/asn1.Implicit].
func Implicit(tag uint16) TypeOption { return implicitTag(tag) }

type implicitTag uint16

func (implicitTag) apply(o Options) Options { return o }

func (t implicitTag) applyType(v TypeOptions) TypeOptions {
	v.Tag, v.Explicit = uint16(t), false
	return v
}

// Explicit returns a TypeOption that sets an EXPLICIT tag. See
// [codello.dev/asn1.Explicit].
func Explicit(tag uint16) TypeOption { return explicitTag(tag) }

type explicitTag uint16

func (explicitTag) apply(o Options) Options { return o }

func (t explicitTag) applyType(v TypeOptions) TypeOptions {
	v.Tag, v.Explicit = uint16(t), true
	return v
}

// WithConstraints returns a TypeOption that applies constraints to a single
// ASN.1 type. merge combines two constraint values in serial order. See
// [codello.dev/asn1.WithConstraints].
func WithConstraints(c any, merge func(a, b any) (any, error)) TypeOption {
	return constraintsOption{c: c, merge: merge}
}

type constraintsOption struct {
	c     any
	merge func(a, b any) (any, error)
}

func (constraintsOption) apply(o Options) Options { return o }

func (c constraintsOption) applyType(v TypeOptions) TypeOptions {
	switch prev := v.Constraints.(type) {
	case nil:
		v.Constraints = c.c
	case error:
	default:
		if c.merge == nil {
			v.Constraints = c.c
			return v
		}
		merged, err := c.merge(prev, c.c)
		if err != nil {
			v.Constraints = err
		} else {
			v.Constraints = merged
		}
	}
	return v
}
