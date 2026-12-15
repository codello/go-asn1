// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"reflect"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

type (
	extensionPair struct {
		A int
		_ asn1.Extensible
		B bool
		_ asn1.Extensible
		C string
	}
	extensionGroup struct {
		B bool
		C int `asn1:"optional"`
	}
	groupStruct struct {
		A int
		_ asn1.Extensible
		G *extensionGroup `asn1:"group"`
		_ asn1.Extensible
		D string
	}
	recursiveList struct {
		Value int
		Next  *recursiveList `asn1:"optional"`
	}
	recursiveTree struct {
		Value    int
		Children []recursiveTree
	}
)

func TestStruct(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		type unexportedBase struct{ A int }
		type ExportedBase struct{ A int }
		type inlineSub struct{ C int }
		tests := map[string]struct {
			val  any
			data []byte
		}{
			"Simple": {struct{ A, B int }{5, 6}, []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06}},
			"Explicit": {struct {
				A int `asn1:"explicit,tag:2"`
			}{2}, []byte{0x30, 0x05, 0xA2, 0x03, 0x02, 0x01, 0x02}},
			"OptionalNil": {struct {
				B *string `asn1:"optional"`
				A int
			}{nil, 6}, []byte{0x30, 0x03, 0x02, 0x01, 0x06}},
			"TagOverride": {struct {
				A string `asn1:"universal,tag:18"`
			}{"1234"}, []byte{0x30, 0x06, 0x12, 0x04, '1', '2', '3', '4'}},
			"Extensible": {struct {
				A int
				asn1.Extensible
			}{A: 1}, []byte{0x30, 0x03, 0x02, 0x01, 0x01}},
			"ExtensionPair": {extensionPair{A: 1, B: true, C: "x"}, []byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x'}},
			"GroupAbsent":   {groupStruct{A: 1, D: "x"}, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 'x'}},
			"GroupPresent":  {groupStruct{A: 1, G: &extensionGroup{B: true}, D: "x"}, []byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00, 0x0C, 0x01, 'x'}},
			"Inline": {struct {
				A int
				B inlineSub `asn1:"inline"`
			}{1, inlineSub{2}}, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}},
			"InlinePointer": {struct {
				A int
				B *inlineSub `asn1:"inline"`
			}{1, &inlineSub{2}}, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}},
			"EmbeddedUnexported": {struct {
				unexportedBase
				B bool
			}{unexportedBase{5}, true}, []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}},
			"EmbeddedPointer": {struct {
				*ExportedBase
				B bool
			}{&ExportedBase{5}, true}, []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := ber.Marshal(tt.val)
				if err != nil || !bytes.Equal(got, tt.data) {
					t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, tt.data)
				}
				dst := reflectNew(tt.val)
				if err := ber.Unmarshal(tt.data, dst); err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				if gotVal := reflect.ValueOf(dst).Elem().Interface(); !reflect.DeepEqual(gotVal, tt.val) {
					t.Errorf("Unmarshal() = %+v, want %+v", gotVal, tt.val)
				}
			})
		}
	})

	t.Run("DecodeEdgeCases", func(t *testing.T) {
		t.Parallel()
		two := 2
		type optionalExplicit struct {
			A int  `asn1:"optional,explicit,tag:0"`
			B *int `asn1:"optional,explicit,tag:1"`
			C int
			D int `asn1:"optional,explicit,tag:2"`
		}
		tests := map[string]struct {
			data    []byte
			want    any
			wantErr error
		}{
			"NonConstructed": {[]byte{0x10, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, struct{ A, B int }{}, &ber.SyntaxError{}},
			"Mismatch":       {[]byte{0x30, 0x03, 0x02, 0x01, 0x01}, struct{ A, B string }{}, &ber.StructuralError{}},
			"TagOverrideMismatch": {[]byte{0x30, 0x06, 0x13, 0x04, '1', '2', '3', '4'}, struct {
				A string `asn1:"universal,tag:18"`
			}{}, &ber.StructuralError{}},
			"OptionalAbsent": {[]byte{0x30, 0x03, 0x02, 0x01, 0x01}, struct {
				A string `asn1:"optional"`
				B int
			}{B: 1}, nil},
			"OptionalExplicitAll": {[]byte{0x30, 0x12, 0xA0, 0x03, 0x02, 0x01, 0x01, 0xA1, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03, 0xA2, 0x03, 0x02, 0x01, 0x04},
				optionalExplicit{1, &two, 3, 4}, nil},
			"OptionalExplicitFirstAbsent": {[]byte{0x30, 0x08, 0xA1, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03},
				optionalExplicit{B: &two, C: 3}, nil},
			"OptionalExplicitAllAbsent": {[]byte{0x30, 0x03, 0x02, 0x01, 0x03}, optionalExplicit{C: 3}, nil},
			"OptionalExplicitInnerMismatch": {[]byte{0x30, 0x08, 0xA0, 0x03, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x03},
				optionalExplicit{}, &ber.StructuralError{}},
			"ForbidExtra": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, struct{ A int }{}, &ber.StructuralError{}},
			"AllowExtra": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03}, struct {
				A int
				asn1.Extensible
			}{A: 1}, nil},
			"AllowExtraConstructed": {[]byte{0x30, 0x0A, 0x02, 0x01, 0x01, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00}, struct {
				A int
				asn1.Extensible
			}{A: 1}, nil},
			"ExtensionAdditionAbsent":     {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 'x'}, extensionPair{A: 1, C: "x"}, nil},
			"UnknownExtension":            {[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x04, 0x01, 0xAA, 0x0C, 0x01, 'x'}, extensionPair{A: 1, B: true, C: "x"}, nil},
			"UnknownExtensionOnly":        {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x04, 0x01, 0xAA, 0x0C, 0x01, 'x'}, extensionPair{A: 1, C: "x"}, nil},
			"UnknownExtensionConstructed": {[]byte{0x30, 0x0D, 0x02, 0x01, 0x01, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x0C, 0x01, 'x'}, extensionPair{A: 1, C: "x"}, nil},
			"MissingRootAfterExtensions":  {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF}, extensionPair{}, &ber.StructuralError{}},
			"TooManyAfterExtensions":      {[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x', 0x02, 0x01, 0x02}, extensionPair{}, &ber.StructuralError{}},
			"UnknownExtensionBeforeOptional": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x04, 0x01, 0xAA, 0x02, 0x01, 0x02}, struct {
				A int
				_ asn1.Extensible
				_ asn1.Extensible
				B string `asn1:"optional"`
				C int
			}{A: 1, C: 2}, nil},
			"LeadingExtensionMarker": {[]byte{0x30, 0x06, 0x04, 0x01, 0xAA, 0x02, 0x01, 0x02}, struct {
				_ asn1.Extensible
				A bool
				_ asn1.Extensible
				B int
			}{B: 2}, nil},
			"GroupFull":            {[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x07, 0x0C, 0x01, 'x'}, groupStruct{A: 1, G: &extensionGroup{B: true, C: 7}, D: "x"}, nil},
			"GroupWithoutOptional": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x'}, groupStruct{A: 1, G: &extensionGroup{B: true}, D: "x"}, nil},
			"GroupIncomplete":      {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x07, 0x0C, 0x01, 'x'}, groupStruct{}, &ber.StructuralError{}},
			"GroupAtEnd": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x07}, struct {
				A int
				asn1.Extensible
				G *extensionGroup `asn1:"group"`
			}{}, &ber.StructuralError{}},
			"UnknownExtensionAfterGroup": {[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x04, 0x01, 0xAA, 0x0C, 0x01, 'x'}, groupStruct{A: 1, G: &extensionGroup{B: true}, D: "x"}, nil},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				target := reflectNew(tt.want)
				err := ber.Unmarshal(tt.data, target)
				if tt.wantErr != nil {
					if !errors.As(err, reflect.New(reflect.TypeOf(tt.wantErr)).Interface()) {
						t.Fatalf("Unmarshal() error = %v, want %T", err, tt.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				if got := reflect.ValueOf(target).Elem().Interface(); !reflect.DeepEqual(got, tt.want) {
					t.Errorf("Unmarshal() = %+v, want %+v", got, tt.want)
				}
			})
		}
	})

	t.Run("NilEmbeddedAndInlineErrors", func(t *testing.T) {
		t.Parallel()
		type Base struct{ A int }
		type unexp struct{ A int }
		if _, err := ber.Marshal(struct {
			A int
			B *Base `asn1:"inline"`
		}{A: 1}); err == nil {
			t.Error("Marshal(nil inline pointer) succeeded, want error")
		}
		if _, err := ber.Marshal(struct {
			*Base
			B bool
		}{nil, true}); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal(nil embedded pointer) error = %v, want EncodeError", err)
		}
		type outerUnexp struct {
			*unexp
			B bool
		}
		data := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
		if err := ber.Unmarshal(data, new(outerUnexp)); !errors.As(err, new(*asn1.InvalidDecodeError)) {
			t.Errorf("Unmarshal(nil unexported embedded) error = %v, want InvalidDecodeError", err)
		}
		v := outerUnexp{unexp: &unexp{}}
		if err := ber.Unmarshal(data, &v); err != nil || v.A != 5 || !v.B {
			t.Errorf("Unmarshal(prealloc unexported embedded) = (%+v, %v)", v, err)
		}
	})
}

func TestSliceArrayAndSeq(t *testing.T) {
	t.Parallel()
	t.Run("SliceArrayDecode", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			data    []byte
			target  any
			want    any
			wantErr error
		}{
			"IntegerSlice":   {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}, new([]int), &[]int{0x15, 0x02}, nil},
			"IntegerArray":   {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}, new([2]int), &[2]int{0x15, 0x02}, nil},
			"TooManyValues":  {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}, new([1]int), nil, &ber.StructuralError{}},
			"TooFewValues":   {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}, new([3]int), nil, &ber.StructuralError{}},
			"NonConstructed": {[]byte{0x10, 0x03, 0x02, 0x01, 0x15}, new([]int), nil, &ber.SyntaxError{}},
			"Empty":          {[]byte{0x30, 0x00}, new([]int), &[]int{}, nil},
			"Mixed":          {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x01, 0x01, 0x00}, new([]any), &[]any{0x15, false}, nil},
			"TypeMismatch":   {[]byte{0x30, 0x03, 0x01, 0x01, 0x00}, new([1]int), nil, &ber.StructuralError{}},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				err := ber.Unmarshal(tt.data, tt.target)
				if tt.wantErr != nil {
					if !errors.As(err, reflect.New(reflect.TypeOf(tt.wantErr)).Interface()) {
						t.Fatalf("Unmarshal() error = %v, want %T", err, tt.wantErr)
					}
					return
				}
				if err != nil || !reflect.DeepEqual(tt.target, tt.want) {
					t.Errorf("Unmarshal() = (%v, %v), want (%v, nil)", tt.target, err, tt.want)
				}
			})
		}
	})

	t.Run("DefinedSetOfIsSequenceOf", func(t *testing.T) {
		t.Parallel()
		type setOf asn1.SetOf[int]
		got, err := ber.Marshal(setOf{1})
		if want := []byte{0x30, 0x03, 0x02, 0x01, 0x01}; err != nil || !bytes.Equal(got, want) {
			t.Errorf("Marshal(defined SetOf) = (% X, %v), want % X", got, err, want)
		}
	})

	t.Run("IterSeq", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  any
			want []byte
		}{
			"Values": {slices.Values([]int{1, 2}), []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00}},
			"Nil":    {iter.Seq[int](nil), []byte{0x30, 0x80, 0x00, 0x00}},
			"Implicit": {struct {
				S iter.Seq[bool] `asn1:"tag:1"`
			}{slices.Values([]bool{true})}, []byte{0x30, 0x80, 0xA1, 0x80, 0x01, 0x01, 0xFF, 0x00, 0x00, 0x00, 0x00}},
			"Nested": {struct{ A []struct{ S iter.Seq[int] } }{[]struct{ S iter.Seq[int] }{{slices.Values([]int{1})}}},
				[]byte{0x30, 0x80, 0x30, 0x80, 0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
			"SeqOfSeq": {slices.Values([]iter.Seq[int]{slices.Values([]int{1})}),
				[]byte{0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00}},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := ber.Marshal(tc.val)
				if err != nil || !bytes.Equal(got, tc.want) {
					t.Errorf("Marshal() = (% X, %v), want % X", got, err, tc.want)
				}
			})
		}

		// Iterator is invoked exactly once and streams before a later error.
		calls := 0
		if _, err := ber.Marshal(iter.Seq[int](func(yield func(int) bool) { calls++; yield(1) })); err != nil || calls != 1 {
			t.Errorf("Marshal(Seq) calls = %d, err = %v", calls, err)
		}
		var buf bytes.Buffer
		err := ber.MarshalWrite(&buf, iter.Seq[any](func(yield func(any) bool) { _ = yield(1) && yield(make(chan int)) }))
		if !errors.As(err, new(*asn1.UnsupportedTypeError)) || !bytes.Equal(buf.Bytes(), []byte{0x30, 0x80, 0x02, 0x01, 0x01}) {
			t.Errorf("MarshalWrite(streaming Seq) = (% X, %v)", buf.Bytes(), err)
		}
	})
}

func TestPointersAndInterfaces(t *testing.T) {
	t.Parallel()

	t.Run("Pointers", func(t *testing.T) {
		t.Parallel()
		type pointers struct {
			A **int
			B []*int
		}
		one, two := 1, 2
		pOne := &one
		val := pointers{&pOne, []*int{&one, &two}}
		data := []byte{0x30, 0x0B, 0x02, 0x01, 0x01, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}
		got, err := ber.Marshal(val)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("Marshal() = (% X, %v), want % X", got, err, data)
		}
		var v pointers
		if err = ber.Unmarshal(data, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if v.A == nil || *v.A == nil || **v.A != 1 || len(v.B) != 2 || *v.B[0] != 1 || *v.B[1] != 2 {
			t.Errorf("Unmarshal() = %+v, want %+v", v, val)
		}
		if _, err := ber.Marshal(struct{ A *int }{}); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal(nil ptr) error = %v, want EncodeError", err)
		}
		var opt struct {
			A *string `asn1:"optional"`
			B int
		}
		if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x05}, &opt); err != nil || opt.A != nil || opt.B != 5 {
			t.Errorf("optional pointer not matched = (%+v, %v)", opt, err)
		}
	})

	t.Run("Interface", func(t *testing.T) {
		t.Parallel()
		if got, err := ber.Marshal(struct{ A any }{5}); err != nil || !bytes.Equal(got, []byte{0x30, 0x03, 0x02, 0x01, 0x05}) {
			t.Errorf("Marshal(any(5)) = (% X, %v)", got, err)
		}
		if _, err := ber.Marshal(struct{ A any }{}); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal(nil any) error = %v, want EncodeError", err)
		}
		// Null inside any round-trips.
		if got, err := ber.Marshal(struct{ A any }{asn1.Null{}}); err != nil || !bytes.Equal(got, []byte{0x30, 0x02, 0x05, 0x00}) {
			t.Errorf("Marshal(any(Null)) = (% X, %v)", got, err)
		}
		var vNull struct{ A any }
		if err := ber.Unmarshal([]byte{0x30, 0x02, 0x05, 0x00}, &vNull); err != nil || vNull.A != (asn1.Null{}) {
			t.Errorf("Unmarshal(Null into any) = (%#v, %v)", vNull.A, err)
		}
		// Pointer inside any.
		var i int
		vPtr := struct{ A any }{&i}
		if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x05}, &vPtr); err != nil || i != 5 {
			t.Errorf("Unmarshal(any(*int)) = (%d, %v)", i, err)
		}
		// Non-pointer value keeps its dynamic type (and rejects mismatched tags).
		vVal := struct{ A any }{int8(5)}
		if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x07}, &vVal); err != nil || vVal.A != int8(7) {
			t.Errorf("Unmarshal(any(int8)) = (%#v, %v)", vVal.A, err)
		}
		if err := ber.Unmarshal([]byte{0x30, 0x03, 0x04, 0x01, 0x07}, &vVal); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(mismatch into any(int8)) = %v, want StructuralError", err)
		}
		// Nil concrete pointer inside any is allocated.
		vNilPtr := struct{ A any }{(*int)(nil)}
		if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x07}, &vNilPtr); err != nil {
			t.Fatalf("Unmarshal(any((*int)(nil))) error = %v", err)
		} else if p, ok := vNilPtr.A.(*int); !ok || p == nil || *p != 7 {
			t.Errorf("Unmarshal(any((*int)(nil))) = %#v, want *7", vNilPtr.A)
		}
		// Decoding twice into same struct reuses dynamic type cleanly.
		var vTwice struct{ A any }
		for _, want := range []int{5, 7} {
			if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, byte(want)}, &vTwice); err != nil || vTwice.A != want {
				t.Errorf("Unmarshal twice = (%#v, %v), want %d", vTwice.A, err, want)
			}
		}
		// Non-empty interface: populated succeeds, nil fails.
		vStr := struct{ A fmt.Stringer }{asn1.ObjectIdentifier{1, 2}}
		if err := ber.Unmarshal([]byte{0x30, 0x04, 0x06, 0x02, 0x2A, 0x03}, &vStr); err != nil || !reflect.DeepEqual(vStr.A, asn1.ObjectIdentifier{1, 2, 3}) {
			t.Errorf("Unmarshal(Stringer) = (%v, %v)", vStr.A, err)
		}
		if err := ber.Unmarshal([]byte{0x30, 0x04, 0x06, 0x02, 0x2A, 0x03}, new(struct{ A fmt.Stringer })); !errors.As(err, new(*asn1.InvalidDecodeError)) {
			t.Errorf("Unmarshal(nil Stringer) error = %v, want InvalidDecodeError", err)
		}
	})

	t.Run("SelfReference", func(t *testing.T) {
		t.Parallel()
		var v any
		v = &v
		if _, err := ber.Marshal(v); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal(self-ref) error = %v, want EncodeError", err)
		}
		if err := ber.Unmarshal([]byte{0x02, 0x01, 0x05}, v); err != nil || v != 5 {
			t.Errorf("Unmarshal(self-ref) = (%v, %v), want (5, nil)", v, err)
		}
	})
}

func TestRecursiveAndCycles(t *testing.T) {
	t.Parallel()
	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			val  any
			data []byte
		}{
			"Pointer": {&recursiveList{1, &recursiveList{2, nil}}, []byte{0x30, 0x08, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x02}},
			"Slice":   {&recursiveTree{1, []recursiveTree{{2, []recursiveTree{}}}}, []byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x30, 0x07, 0x30, 0x05, 0x02, 0x01, 0x02, 0x30, 0x00}},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := ber.Marshal(tt.val)
				if err != nil || !bytes.Equal(got, tt.data) {
					t.Fatalf("Marshal() = (% X, %v), want % X", got, err, tt.data)
				}
				v := reflect.New(reflect.TypeOf(tt.val).Elem())
				if err = ber.Unmarshal(tt.data, v.Interface()); err != nil || !reflect.DeepEqual(v.Interface(), tt.val) {
					t.Errorf("Unmarshal() = (%+v, %v), want %+v", v.Interface(), err, tt.val)
				}
			})
		}
	})

	t.Run("Cycles", func(t *testing.T) {
		t.Parallel()
		type setNode struct{ Children asn1.SetOf[*setNode] }
		type seqNode struct{ Children iter.Seq[*seqNode] }

		listCycle := &recursiveList{}
		listCycle.Next = listCycle
		setCycle := &setNode{}
		setCycle.Children = asn1.SetOf[*setNode]{setCycle}
		seqCycle := &seqNode{}
		seqCycle.Children = func(yield func(*seqNode) bool) { yield(seqCycle) }

		tests := map[string]struct {
			val  any
			opts []asn1.Option
		}{
			"Pointer":     {listCycle, nil},
			"SortedSetOf": {setCycle, []asn1.Option{ber.RequireSortedSetOf(true)}},
			"IterSeq":     {seqCycle, nil},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if _, err := ber.Marshal(tt.val, tt.opts...); !errors.As(err, new(*ber.EncodeError)) {
					t.Errorf("Marshal() error = %v, want EncodeError", err)
				}
			})
		}
	})
}

func TestInvalidTypes(t *testing.T) {
	t.Parallel()
	type badTag struct {
		A int `asn1:"optinal"`
	}
	type nestedBadTag struct{ B badTag }

	t.Run("Encode", func(t *testing.T) {
		t.Parallel()
		for name, v := range map[string]any{
			"Map":          map[int]struct{}{1: {}},
			"Chan":         make(chan int),
			"BadStructTag": &badTag{},
			"NestedBadTag": &nestedBadTag{},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if _, err := ber.Marshal(v); !errors.As(err, new(*asn1.UnsupportedTypeError)) {
					t.Errorf("Marshal() error = %v, want UnsupportedTypeError", err)
				}
			})
		}
	})

	t.Run("Decode", func(t *testing.T) {
		t.Parallel()
		data := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
		for name, v := range map[string]any{
			"Nil":                nil,
			"NilPointer":         (*string)(nil),
			"NonPointer":         "",
			"NilInterface":       new(ber.Unmarshaler),
			"Channel":            new(chan int),
			"Map":                new(map[string]string),
			"IterSeq":            new(iter.Seq[int]),
			"NestedNilInterface": &struct{ A ber.Unmarshaler }{},
			"NestedChannel":      &struct{ C chan int }{},
			"NestedMap":          &struct{ M map[string]string }{},
			"BadStructTag":       &badTag{},
			"NestedBadTag":       &nestedBadTag{},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if err := ber.Unmarshal(data, v); !errors.As(err, new(*asn1.InvalidDecodeError)) {
					t.Errorf("Unmarshal() error = %v, want InvalidDecodeError", err)
				}
			})
		}
	})
}
