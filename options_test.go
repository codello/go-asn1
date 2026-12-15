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
	tests := map[string]struct {
		opts   []asn1.Option
		setter func(bool) asn1.Option
		want   bool
		wantOK bool
	}{
		"SetTrue": {
			opts:   []asn1.Option{tlv.RequireMinimalLength(true)},
			setter: tlv.RequireMinimalLength,
			want:   true,
			wantOK: true,
		},
		"SetFalse": {
			opts:   []asn1.Option{tlv.RequireMinimalLength(false)},
			setter: tlv.RequireMinimalLength,
			want:   false,
			wantOK: true,
		},
		"Override": {
			opts:   []asn1.Option{tlv.RequireMinimalLength(true), tlv.RequireMinimalLength(false)},
			setter: tlv.RequireMinimalLength,
			want:   false,
			wantOK: true,
		},
		"Unset": {
			opts:   []asn1.Option{tlv.RequireMinimalLength(true)},
			setter: tlv.RequireDefiniteLength,
			want:   false,
			wantOK: false,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := tlv.NewDecoder(nil, tt.opts...).Options()
			if v, ok := asn1.GetOption(opts, tt.setter); v != tt.want || ok != tt.wantOK {
				t.Errorf("GetOption() = %t, %t, want %t, %t", v, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestOptions_Panic(t *testing.T) {
	t.Parallel()
	var zeroOpts asn1.Options
	tests := map[string]func(){
		"ImplicitReserved": func() { asn1.Implicit(asn1.TagReserved) },
		"ExplicitReserved": func() { asn1.Explicit(asn1.TagReserved) },
		"WithSchemaNil":    func() { asn1.WithSchema(nil) },
		"GetOptionInvalid": func() { asn1.GetOption(zeroOpts, func(bool) asn1.Option { return nil }) },
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("expected panic")
				}
			}()
			fn()
		})
	}
}
