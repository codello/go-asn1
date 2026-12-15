// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"testing"

	"codello.dev/asn1"
)

func TestTag(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		tag        asn1.Tag
		wantClass  asn1.Class
		wantNumber uint
		wantString string
	}{
		"Reserved":        {asn1.TagReserved, asn1.ClassUniversal, 0, "[UNIVERSAL 0]"},
		"Universal":       {asn1.TagInteger, asn1.ClassUniversal, 2, "[UNIVERSAL 2]"},
		"Application":     {asn1.ClassApplication | 5, asn1.ClassApplication, 5, "[APPLICATION 5]"},
		"ContextSpecific": {asn1.ClassContextSpecific | 12, asn1.ClassContextSpecific, 12, "[12]"},
		"Private":         {asn1.ClassPrivate | 7, asn1.ClassPrivate, 7, "[PRIVATE 7]"},
		"MaxTag":          {asn1.ClassPrivate | asn1.MaxTag, asn1.ClassPrivate, asn1.MaxTag, "[PRIVATE 16383]"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.tag.Class(); got != tt.wantClass {
				t.Errorf("Class() = %v, want %v", got, tt.wantClass)
			}
			if got := tt.tag.Number(); got != tt.wantNumber {
				t.Errorf("Number() = %d, want %d", got, tt.wantNumber)
			}
			if got := tt.tag.String(); got != tt.wantString {
				t.Errorf("String() = %q, want %q", got, tt.wantString)
			}
		})
	}
}
