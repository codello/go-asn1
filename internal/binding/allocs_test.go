// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !race

package binding_test

import (
	"reflect"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
)

func assertZeroAllocs(t *testing.T, f func()) {
	t.Helper()
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}
	if n := testing.AllocsPerRun(100, f); n != 0 {
		t.Errorf("allocs = %v, want 0", n)
	}
}

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	type S struct {
		A int
		B bool
		C string
	}
	var c binding.Cache[struct{}]

	t.Run("BindEncode", func(t *testing.T) {
		rv := reflect.ValueOf(&S{A: 1, B: true, C: "x"})
		if _, err := c.BindEncode(rv, options.TypeOptions{}); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if _, err := c.BindEncode(rv, options.TypeOptions{}); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("BindDecode", func(t *testing.T) {
		var s S
		rv := reflect.ValueOf(&s)
		if _, _, err := c.BindDecode(rv, options.TypeOptions{}); err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			if _, _, err := c.BindDecode(rv, options.TypeOptions{}); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("ScalarGetSet", func(t *testing.T) {
		x := 42
		rv := reflect.ValueOf(&x).Elem()
		bnd, err := c.BindType(rv.Type(), nil)
		if err != nil {
			t.Fatal(err)
		}
		assertZeroAllocs(t, func() {
			val, err := bnd.Get(rv)
			if err != nil {
				t.Fatal(err)
			}
			if err := bnd.Set(rv, val); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("ValueBoxUnbox", func(t *testing.T) {
		s := "hello"
		bs := []byte{1, 2, 3}
		assertZeroAllocs(t, func() {
			_ = binding.BoolValue(true).Bool()
			_ = binding.Int64Value(42).Int64()
			_ = binding.Uint64Value(42).Uint64()
			_ = binding.Float64Value(1.5).Float64()
			_ = binding.StringValue(s).Str()
			_ = binding.BytesValue(bs).Bytes()
		})
	})

	t.Run("ChoiceTags", func(t *testing.T) {
		type inner struct {
			asn1.Choice
			A *int `asn1:"tag:0"`
			B *int `asn1:"tag:1"`
		}
		type outer struct {
			asn1.Choice
			Inner *inner
			C     *int `asn1:"tag:2"`
		}
		bnd, err := c.BindType(reflect.TypeFor[outer](), nil)
		if err != nil {
			t.Fatal(err)
		}
		u := bnd.DefaultUse()
		assertZeroAllocs(t, func() {
			_ = u.MatchesTag(asn1.ClassContextSpecific | 2)
			_ = u.MinAcceptedTag()
		})
	})
}
