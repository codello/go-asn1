// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func TestGetOption(t *testing.T) {
	t.Parallel()
	opts := tlv.NewDecoder(nil, tlv.RequireMinimalLength(true)).Options()
	if v, ok := asn1.GetOption(opts, tlv.RequireMinimalLength); !v || !ok {
		t.Errorf("GetOption(RequireMinimalLength) = %t, %t, want true, true", v, ok)
	}
	if v, ok := asn1.GetOption(opts, tlv.RequireDefiniteLength); v || ok {
		t.Errorf("GetOption(RequireDefiniteLength) = %t, %t, want false, false", v, ok)
	}
}

func TestGetOption_Allocs(t *testing.T) { //nolint:paralleltest // testing.AllocsPerRun panics in a parallel test.
	opts := tlv.NewDecoder(nil, tlv.RequireMinimalLength(true)).Options()
	allocs := testing.AllocsPerRun(10, func() { asn1.GetOption(opts, tlv.RequireMinimalLength) })
	if allocs != 0 {
		t.Errorf("GetOption allocates %v times, want 0", allocs)
	}
}
