// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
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

func TestGetOption_UnknownOption(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("GetOption did not panic")
		}
	}()
	// A set is an Option, but not a single option.
	asn1.GetOption(asn1.Options{}, func(bool) asn1.Option { return asn1.Options{} })
}

func TestImplicitExplicit_Reserved(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(asn1.Tag) asn1.TypeOption{"Implicit": asn1.Implicit, "Explicit": asn1.Explicit} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("%s(TagReserved) did not panic", name)
				}
			}()
			f(asn1.TagReserved)
		})
	}
}

func TestWithSchema(t *testing.T) {
	t.Parallel()
	s1 := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	s2 := &asn1.Schema{Builtin: asn1.BuiltinUTF8String}

	if opts := options.New(asn1.WithSchema(s1)); opts != (asn1.Options{}) {
		t.Errorf("WithSchema modified Options: %+v", opts)
	}
	to := options.NewTypeOptions(asn1.WithSchema(s1), asn1.Implicit(asn1.ClassContextSpecific|1))
	if to.Schema != s1 {
		t.Errorf("Schema = %v, want %v", to.Schema, s1)
	}
	if to.Tag != uint16(asn1.ClassContextSpecific|1) {
		t.Errorf("Tag = %v, want [1]", asn1.Tag(to.Tag))
	}
	to2 := options.NewTypeOptions(asn1.WithSchema(s1), asn1.WithSchema(s2))
	if to2.Schema != s2 {
		t.Errorf("later WithSchema did not override: got %v, want %v", to2.Schema, s2)
	}
}

func TestWithSchema_Panics(t *testing.T) {
	t.Parallel()
	s := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	cases := map[string]func(){
		"nil":            func() { asn1.WithSchema(nil) },
		"Schema.With":    func() { _ = s.With(asn1.WithSchema(s)) },
		"Component.With": func() { _ = (asn1.Component{Schema: s}).With(asn1.WithSchema(s)) },
		"ReflectSchema":  func() { _ = asn1.ReflectSchema[int](asn1.WithSchema(s)) },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic", name)
				}
			}()
			fn()
		})
	}
}
