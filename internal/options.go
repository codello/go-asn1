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

// Apply applies the options for a single data value in o to p. Apply returns
// an error if the resulting parameter set is invalid. See
// [FieldParameters.Validate].
func (p *FieldParameters) Apply(o options.Options) error {
	if tag := options.Tag(o); tag != 0 {
		p.Tag = asn1.Tag(tag)
		p.Explicit = options.Test(o, options.FlagASN1Explicit)
	}
	if options.Test(o, options.FlagASN1Nullable) {
		p.Nullable = true
	}
	return p.Validate()
}
