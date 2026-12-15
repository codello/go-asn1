// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"fmt"
	"math"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func ExampleCombinedLength() {
	fmt.Println(tlv.CombinedLength(42, tlv.LengthIndefinite))
	fmt.Println(tlv.CombinedLength(math.MaxInt, 2))

	// Output:
	// -1
	// -1
}

func ExampleMinLength() {
	fmt.Println(tlv.MinLength(42, tlv.LengthIndefinite))

	// Output: 42
}

func TestCombinedLength(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		in   []int
		want int
	}{
		"Empty":      {nil, 0},
		"Single":     {[]int{5}, 5},
		"Sum":        {[]int{3, 4, 5}, 12},
		"Indefinite": {[]int{3, tlv.LengthIndefinite, 5}, tlv.LengthIndefinite},
		"Overflow":   {[]int{math.MaxInt, 1}, tlv.LengthIndefinite},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tlv.CombinedLength(tt.in...); got != tt.want {
				t.Errorf("CombinedLength(%v) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

func TestMinLength(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		a, b, want int
	}{
		"SmallerFirst":   {2, 5, 2},
		"SmallerSecond":  {5, 2, 2},
		"Equal":          {4, 4, 4},
		"FirstIndef":     {tlv.LengthIndefinite, 4, 4},
		"SecondIndef":    {4, tlv.LengthIndefinite, 4},
		"BothIndef":      {tlv.LengthIndefinite, tlv.LengthIndefinite, tlv.LengthIndefinite},
		"InvalidNeg":     {-5, -2, tlv.LengthIndefinite},
		"InvalidNegZero": {-5, 0, 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tlv.MinLength(tt.a, tt.b); got != tt.want {
				t.Errorf("MinLength(%d, %d) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestHeader_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		h    tlv.Header
		want string
	}{
		"EndOfContents": {tlv.EndOfContents, "EndOfContents"},
		"Primitive":     {tlv.Header{Tag: asn1.TagInteger, Length: 2}, "[UNIVERSAL 2]/p:2"},
		"Constructed":   {tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, "[UNIVERSAL 16]/c:-1"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.h.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHeaderSize(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		h    tlv.Header
		want int
	}{
		"Smallest":     {tlv.Header{}, 2},
		"MediumTag":    {tlv.Header{Tag: 50}, 3},
		"LargeTag":     {tlv.Header{Tag: 5726}, 4},
		"Indefinite":   {tlv.Header{Length: tlv.LengthIndefinite}, 2},
		"MediumLength": {tlv.Header{Length: 200}, 3},
		"LargeLength":  {tlv.Header{Length: 256}, 4},
		"HugeLength":   {tlv.Header{Length: 70000}, 5},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tlv.HeaderSize(tc.h); got != tc.want {
				t.Errorf("HeaderSize(%s) = %d, want %d", tc.h, got, tc.want)
			}
		})
	}
}
