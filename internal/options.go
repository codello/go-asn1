// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package internal contains the struct tag parsing that the asn1 packages
// share. It is not part of the public API.
package internal

import (
	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
)

// NewFieldParameters returns the parameters that the [options.ValueOption]
// values in opts give. It ignores other options. NewFieldParameters returns an
// error if the parameters are invalid. See [FieldParameters.Validate].
func NewFieldParameters[O options.Option](opts ...O) (FieldParameters, error) {
	v := options.NewValueOptions(opts...)
	p := FieldParameters{Tag: asn1.Tag(v.Tag), Explicit: v.Explicit, Nullable: v.Nullable}
	return p, p.Validate()
}
