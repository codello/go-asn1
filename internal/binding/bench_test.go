// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package binding_test

import (
	"reflect"
	"testing"

	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
)

func BenchmarkCache_BindEncode(b *testing.B) {
	type S struct {
		A int
		B bool
		C string
	}
	var c binding.Cache[struct{}]
	rv := reflect.ValueOf(&S{A: 1, B: true, C: "x"})
	if _, err := c.BindEncode(rv, options.TypeOptions{}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.BindEncode(rv, options.TypeOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCache_BindDecode(b *testing.B) {
	type S struct {
		A int
		B bool
		C string
	}
	var c binding.Cache[struct{}]
	var s S
	rv := reflect.ValueOf(&s)
	if _, _, err := c.BindDecode(rv, options.TypeOptions{}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := c.BindDecode(rv, options.TypeOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScalar_GetSet(b *testing.B) {
	var c binding.Cache[struct{}]

	b.Run("Int", func(b *testing.B) {
		x := 42
		rv := reflect.ValueOf(&x).Elem()
		bnd, err := c.BindType(rv.Type(), nil)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			val, err := bnd.Get(rv)
			if err != nil {
				b.Fatal(err)
			}
			if err := bnd.Set(rv, val); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("String", func(b *testing.B) {
		x := "hello"
		rv := reflect.ValueOf(&x).Elem()
		bnd, err := c.BindType(rv.Type(), nil)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			val, err := bnd.Get(rv)
			if err != nil {
				b.Fatal(err)
			}
			if err := bnd.Set(rv, val); err != nil {
				b.Fatal(err)
			}
		}
	})
}
