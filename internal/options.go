// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package internal contains the struct tag parsing and the encoding options
// that the asn1 packages share. It is not part of the public API.
package internal

import (
	"errors"

	"codello.dev/asn1"
)

// Option is the common type of the options of the encoding packages. An Option
// is a value type, so that passing options does not allocate. The zero Option
// has no effect.
type Option struct {
	kind optionKind
	tag  asn1.Tag
}

type optionKind uint8

const (
	_ optionKind = iota
	implicitOption
	explicitOption
	nullableOption
)

// ImplicitOption returns an Option that sets an IMPLICIT tag.
func ImplicitOption(tag asn1.Tag) Option { return Option{implicitOption, tag} }

// ExplicitOption returns an Option that sets an EXPLICIT tag.
func ExplicitOption(tag asn1.Tag) Option { return Option{explicitOption, tag} }

// NullableOption returns an Option that allows NULL values.
func NullableOption() Option { return Option{kind: nullableOption} }

// Apply applies opts to p in order. A later option overrides an earlier one.
// Apply returns an error if the resulting parameter set is invalid. See
// [FieldParameters.Validate].
func (p *FieldParameters) Apply(opts ...Option) error {
	for _, o := range opts {
		switch o.kind {
		case implicitOption, explicitOption:
			if o.tag == 0 {
				return errors.New("tag [UNIVERSAL 0] is reserved")
			}
			p.Tag, p.Explicit = o.tag, o.kind == explicitOption
		case nullableOption:
			p.Nullable = true
		}
	}
	return p.Validate()
}
