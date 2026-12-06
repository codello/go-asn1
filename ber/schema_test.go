// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"math/big"
	"strconv"
	"testing"
	"time"

	"codello.dev/asn1"
)

// schemaTagTest returns a test that the schema of T has the tags that Marshal
// writes for v.
func schemaTagTest[T any](v T) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		s, err := asn1.SchemaFor[T]()
		if err != nil {
			t.Fatalf("SchemaFor() error = %v", err)
		}
		b, err := Marshal(v)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		h, _, err := RawValue(b).Header()
		if err != nil {
			t.Fatalf("Header() error = %v", err)
		}
		if tags := s.Tags(); len(tags) != 1 || tags[0] != h.Tag {
			t.Errorf("schema tags = %v, want %v", tags, h.Tag)
		}
	}
}

// TestSchema tests that the schema has the tags that Marshal writes.
func TestSchema(t *testing.T) {
	t.Parallel()
	now := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []func(t *testing.T){
		schemaTagTest(true),
		schemaTagTest(1),
		schemaTagTest(uint8(1)),
		schemaTagTest(big.NewInt(1)),
		schemaTagTest(asn1.Enumerated(1)),
		schemaTagTest(1.5),
		schemaTagTest(big.NewFloat(1.5)),
		schemaTagTest(asn1.BitString{}),
		schemaTagTest([]byte{1}),
		schemaTagTest([2]byte{}),
		schemaTagTest(asn1.Null{}),
		schemaTagTest(asn1.ObjectIdentifier{1, 2}),
		schemaTagTest(asn1.RelativeOID{1}),
		schemaTagTest("a"),
		schemaTagTest(asn1.UTF8String("a")),
		schemaTagTest(asn1.NumericString("1")),
		schemaTagTest(asn1.PrintableString("a")),
		schemaTagTest(asn1.IA5String("a")),
		schemaTagTest(asn1.VisibleString("a")),
		schemaTagTest(asn1.UniversalString("a")),
		schemaTagTest(asn1.BMPString("a")),
		schemaTagTest(now),
		schemaTagTest(asn1.Time(now)),
		schemaTagTest(asn1.UTCTime(now)),
		schemaTagTest(asn1.GeneralizedTime(now)),
		schemaTagTest(asn1.Date(time.Date(2020, 1, 2, 0, 0, 0, 0, asn1.LocalTime))),
		schemaTagTest(asn1.TimeOfDay(time.Date(1, 1, 1, 3, 4, 5, 0, asn1.LocalTime))),
		schemaTagTest(asn1.DateTime(now)),
		schemaTagTest(time.Second),
		schemaTagTest(asn1.Duration(time.Second)),
		schemaTagTest([]int{1}),
		schemaTagTest([1]int{1}),
		schemaTagTest(asn1.SetOf[int]{1}),
		schemaTagTest(struct{ A int }{1}),
	}
	for i, test := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			test(t)
		})
	}
}
