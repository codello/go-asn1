// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"errors"
	"io"
	"math/big"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func TestUnmarshal_InvalidDecodePlain(t *testing.T) {
	t.Parallel()
	data := []byte{0x13, 0x0b, 0x54, 0x65, 0x73, 0x74, 0x20, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}
	tests := map[string]struct {
		value any
	}{
		"Nil":          {nil},
		"NilPointer":   {(*string)(nil)},
		"NonPointer":   {""},
		"NilInterface": {new(Unmarshaler)},
		"Channel":      {new(chan int)},
		"Map":          {new(map[string]string)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := Unmarshal(data, tt.value)
			if !errors.As(err, new(*InvalidDecodeError)) {
				t.Errorf("Unmarshal() error = %v, wantErr InvalidDecodeError", err)
			}
		})
	}
}

func TestUnmarshal_InvalidDecodeNested(t *testing.T) {
	t.Parallel()
	data := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	tests := map[string]struct {
		value any
	}{
		"NilInterface": {&struct{ A Unmarshaler }{}},
		"Channel":      {&struct{ C chan int }{}},
		"Map":          {&struct{ M map[string]string }{}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := Unmarshal(data, tt.value)
			if !errors.As(err, new(*InvalidDecodeError)) {
				t.Errorf("Unmarshal() error = %v, wantErr InvalidDecodeError", err)
			}
		})
	}
}

func TestUnmarshal_Any(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data []byte
		want any
	}{
		"PrintableString": {[]byte{0x13, 0x0b, 0x54, 0x65, 0x73, 0x74, 0x20, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, "Test User 1"},
		"UTCTime":         {[]byte{0x17, 0x0d, 0x39, 0x31, 0x30, 0x35, 0x30, 0x36, 0x32, 0x33, 0x34, 0x35, 0x34, 0x30, 0x5a}, time.Date(1991, 05, 06, 23, 45, 40, 0, time.UTC)},
		"Boolean":         {[]byte{0x01, 0x01, 0x15}, true},
		"Integer":         {[]byte{0x02, 0x01, 0x15}, 0x15},
		"BitString":       {[]byte{0x03, 0x81, 0x04, 0x06, 0x6e, 0x5d, 0xc0}, asn1.BitString{Bytes: []byte{0b01101110, 0b01011101, 0b11000000}, BitLength: 18}},
		"OID":             {[]byte{0x06, 0x05, 0x28, 0xC2, 0x7B, 0x02, 0x01}, asn1.ObjectIdentifier{1, 0, 8571, 2, 1}},
		"TagOctetString":  {[]byte{0x04, 0x08, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}, []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}},
		"Null":            {[]byte{0x05, 0x81, 0x00}, asn1.Null{}},
		"RawValue":        {[]byte{0x48, 0x04, 0x01, 0x02, 0x03, 0x04}, RawValue{0x48, 0x04, 0x01, 0x02, 0x03, 0x04}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got any
			err := Unmarshal(tc.data, &got)
			if err != nil {
				t.Fatalf("Unmarshal() error = %v, want %v", err, nil)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Unmarshal() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUnmarshal_SliceArray(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data    []byte
		target  any // must be pointer type
		want    any // must be pointer type
		wantErr any
	}{
		"IntegerSlice":   {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}, new([]int), &[]int{0x15, 0x02}, nil},
		"IntegerArray":   {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}, new([2]int), &[2]int{0x15, 0x02}, nil},
		"TooManyValues":  {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}, new([1]int), nil, &StructuralError{}},
		"TooFewValues":   {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}, new([3]int), nil, &StructuralError{}},
		"NonConstructed": {[]byte{0x10, 0x03, 0x02, 0x01, 0x15}, new([]int), nil, &SyntaxError{}},
		"Empty":          {[]byte{0x30, 0x00}, new([]int), &[]int{}, nil},
		"Mixed":          {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x01, 0x01, 0x00}, new([]any), &[]any{0x15, false}, nil},
		"TypeMismatch":   {[]byte{0x30, 0x03, 0x01, 0x01, 0x00}, new([1]int), nil, &StructuralError{}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := Unmarshal(tt.data, tt.target)
			if tt.wantErr == nil && err != nil {
				t.Fatalf("Unmarshal() error = %v, want %v", err, nil)
			} else if tt.wantErr != nil {
				if errors.As(err, reflect.New(reflect.TypeOf(tt.wantErr)).Interface()) {
					return
				}
				t.Fatalf("Unmarshal() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(tt.target, tt.want) {
				t.Errorf("Unmarshal() = %v, want %v", tt.target, tt.want)
			}
		})
	}
}

// extensionPair is a SEQUENCE with a pair of extension markers.
type extensionPair struct {
	A int
	_ asn1.Extensible
	B bool
	_ asn1.Extensible
	C string
}

// extensionGroup is an extension addition group.
type extensionGroup struct {
	B bool
	C int `asn1:"optional"`
}

// groupStruct is a SEQUENCE with an extension addition group.
type groupStruct struct {
	A int
	_ asn1.Extensible
	G *extensionGroup `asn1:"group"`
	_ asn1.Extensible
	D string
}

func TestUnmarshal_Struct(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data    []byte
		want    any // also defines type for unmarshalling
		wantErr any
	}{
		"Simple":         {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, struct{ A, B int }{1, 2}, nil},
		"NonConstructed": {[]byte{0x10, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, struct{ A, B int }{}, &SyntaxError{}},
		"Mismatch":       {[]byte{0x30, 0x03, 0x02, 0x01, 0x01}, struct{ A, B string }{}, &StructuralError{}},
		"Optional": {[]byte{0x30, 0x03, 0x02, 0x01, 0x01}, struct {
			A string `asn1:"optional"`
			B int
		}{B: 1}, nil},
		"ForbidExtra": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, struct{ A int }{A: 1}, &StructuralError{}},
		"AllowExtra": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03}, struct {
			A int
			asn1.Extensible
		}{A: 1}, nil},
		"AllowExtraConstructed": {[]byte{0x30, 0x0A, 0x02, 0x01, 0x01, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00}, struct {
			A int
			asn1.Extensible
		}{A: 1}, nil},
		"ExtensionAddition": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x'},
			extensionPair{A: 1, B: true, C: "x"}, nil},
		"ExtensionAdditionAbsent": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 'x'},
			extensionPair{A: 1, C: "x"}, nil},
		"UnknownExtension": {[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x04, 0x01, 0xAA, 0x0C, 0x01, 'x'},
			extensionPair{A: 1, B: true, C: "x"}, nil},
		"UnknownExtensionOnly": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x04, 0x01, 0xAA, 0x0C, 0x01, 'x'},
			extensionPair{A: 1, C: "x"}, nil},
		"UnknownExtensionConstructed": {[]byte{0x30, 0x0D, 0x02, 0x01, 0x01, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x0C, 0x01, 'x'},
			extensionPair{A: 1, C: "x"}, nil},
		"MissingRootAfterExtensions": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF},
			extensionPair{}, &StructuralError{}},
		"TooManyAfterExtensions": {[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x', 0x02, 0x01, 0x02},
			extensionPair{}, &StructuralError{}},
		"UnknownExtensionBeforeOptional": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x04, 0x01, 0xAA, 0x02, 0x01, 0x02},
			struct {
				A int
				_ asn1.Extensible
				_ asn1.Extensible
				B string `asn1:"optional"`
				C int
			}{A: 1, C: 2}, nil},
		"LeadingExtensionMarker": {[]byte{0x30, 0x06, 0x04, 0x01, 0xAA, 0x02, 0x01, 0x02},
			struct {
				_ asn1.Extensible
				A bool
				_ asn1.Extensible
				B int
			}{B: 2}, nil},
		"Group": {[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x07, 0x0C, 0x01, 'x'},
			groupStruct{A: 1, G: &extensionGroup{B: true, C: 7}, D: "x"}, nil},
		"GroupWithoutOptional": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x'},
			groupStruct{A: 1, G: &extensionGroup{B: true}, D: "x"}, nil},
		"GroupAbsent": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 'x'},
			groupStruct{A: 1, D: "x"}, nil},
		"GroupIncomplete": {[]byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x07, 0x0C, 0x01, 'x'},
			groupStruct{}, &StructuralError{}},
		"GroupAtEnd": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x07},
			struct {
				A int
				asn1.Extensible
				G *extensionGroup `asn1:"group"`
			}{A: 1}, &StructuralError{}},
		"UnknownExtensionAfterGroup": {[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x04, 0x01, 0xAA, 0x0C, 0x01, 'x'},
			groupStruct{A: 1, G: &extensionGroup{B: true}, D: "x"}, nil},
		"Inline": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, struct {
			A int
			B struct{ C int } `asn1:"inline"`
		}{A: 1, B: struct{ C int }{C: 2}}, nil},
		"InlinePointer": {[]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, struct {
			A int
			B *struct{ C int } `asn1:"inline"`
		}{A: 1, B: &struct{ C int }{C: 2}}, nil},
		"Nullable": {[]byte{0x30, 0x05, 0x05, 0x00, 0x02, 0x01, 0x05}, struct {
			A *string `asn1:"nullable"`
			B int
		}{nil, 5}, nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target := reflect.New(reflect.TypeOf(tt.want))
			err := Unmarshal(tt.data, target.Interface())
			if tt.wantErr == nil && err != nil {
				t.Fatalf("Unmarshal() error = %v, want %v", err, nil)
			} else if tt.wantErr != nil {
				if errors.As(err, reflect.New(reflect.TypeOf(tt.wantErr)).Interface()) {
					return
				}
				t.Fatalf("Unmarshal() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(target.Elem().Interface(), tt.want) {
				t.Errorf("Unmarshal() = %v, want %v", target.Elem().Interface(), tt.want)
			}
		})
	}
}

func TestUnmarshal_IndefiniteLength(t *testing.T) {
	t.Parallel()
	type test struct{ A, B int }
	testCodec(t, nil, nil, map[string]testCase[test]{
		// Unmarshal
		"Simple": {val: test{1, 2}, data: []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00}},
	})
}

// testUnmarshaler is a custom Unmarshaler. It reads n data values and stores
// the tag of the first one.
type testUnmarshaler struct {
	n   int
	Tag asn1.Tag
}

func (u *testUnmarshaler) UnmarshalBER(d *tlv.Decoder) error {
	for i := range u.n {
		h, r, err := d.ReadRawValue()
		if err != nil {
			return err
		}
		if i == 0 {
			u.Tag = h.Tag
		}
		if _, err = io.Copy(io.Discard, r); err != nil {
			return err
		}
	}
	return nil
}

// testMatcher is a custom Unmarshaler that only matches BOOLEAN values.
type testMatcher struct{ testUnmarshaler }

func (*testMatcher) MatchBER(tag asn1.Tag) bool { return tag == asn1.TagBoolean }

func TestUnmarshal_Unmarshaler(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data    []byte
		n       int
		wantTag asn1.Tag
		wantErr bool
	}{
		"Primitive":         {[]byte{0x02, 0x01, 0x15}, 1, asn1.TagInteger, false},
		"Constructed":       {[]byte{0x30, 0x03, 0x02, 0x01, 0x15}, 1, asn1.TagSequence, false},
		"ReadsNothing":      {[]byte{0x02, 0x01, 0x15}, 0, 0, true},
		"ReadsTwoValues":    {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x15}, 2, 0, true},
		"ImplicitTagIsKept": {[]byte{0x80, 0x01, 0x15}, 1, asn1.ClassContextSpecific | 0, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var data []byte
			if tc.n == 2 {
				// the custom type reads two values within a SEQUENCE
				data = tc.data
				v := &struct{ A testUnmarshaler }{testUnmarshaler{n: 2}}
				if err := Unmarshal(data, v); err == nil {
					t.Errorf("Unmarshal() error = nil, want error")
				}
				return
			}
			u := &testUnmarshaler{n: tc.n}
			err := Unmarshal(tc.data, u)
			if tc.wantErr {
				if err == nil {
					t.Errorf("Unmarshal() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if u.Tag != tc.wantTag {
				t.Errorf("Unmarshal() tag = %s, want %s", u.Tag, tc.wantTag)
			}
		})
	}
}

func TestUnmarshal_Matcher(t *testing.T) {
	t.Parallel()
	type target struct {
		A *testMatcher `asn1:"optional"`
		B int
	}
	t.Run("Absent", func(t *testing.T) {
		t.Parallel()
		var v target
		if err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x15}, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if v.A != nil || v.B != 0x15 {
			t.Errorf("Unmarshal() = %+v, want A = nil, B = 21", v)
		}
	})
	t.Run("Present", func(t *testing.T) {
		t.Parallel()
		v := target{A: &testMatcher{testUnmarshaler{n: 1}}}
		if err := Unmarshal([]byte{0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x15}, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if v.A == nil || v.A.Tag != asn1.TagBoolean || v.B != 0x15 {
			t.Errorf("Unmarshal() = %+v, want A with BOOLEAN, B = 21", v)
		}
	})
}

func TestUnmarshal_Options(t *testing.T) {
	t.Parallel()
	ctx0 := asn1.ClassContextSpecific | 0
	tests := map[string]struct {
		data []byte
		opts []Option
		want any
	}{
		"Implicit":            {[]byte{0x80, 0x01, 0x15}, []Option{Implicit(ctx0)}, 0x15},
		"Explicit":            {[]byte{0xA0, 0x03, 0x02, 0x01, 0x15}, []Option{Explicit(ctx0)}, 0x15},
		"ImplicitConstructed": {[]byte{0xA0, 0x06, 0x04, 0x01, 0xAA, 0x04, 0x01, 0xBB}, []Option{Implicit(ctx0)}, []byte{0xAA, 0xBB}},
		"LaterOptionWins":     {[]byte{0x80, 0x01, 0x15}, []Option{Explicit(ctx0), Implicit(ctx0)}, 0x15},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target := reflect.New(reflect.TypeOf(tc.want))
			if err := Unmarshal(tc.data, target.Interface(), tc.opts...); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if got := target.Elem().Interface(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Unmarshal() = %v, want %v", got, tc.want)
			}
		})
	}
	t.Run("TagMismatch", func(t *testing.T) {
		t.Parallel()
		var i int
		if err := Unmarshal([]byte{0x81, 0x01, 0x15}, &i, Implicit(ctx0)); !errors.As(err, new(*StructuralError)) {
			t.Errorf("Unmarshal() error = %v, want StructuralError", err)
		}
	})
}

func TestUnmarshal_InvalidOptions(t *testing.T) {
	t.Parallel()
	ctx0 := asn1.ClassContextSpecific | 0
	tests := map[string][]Option{
		"ImplicitReserved": {Implicit(asn1.TagReserved)},
		"ExplicitReserved": {Explicit(asn1.TagReserved)},
		"NullableImplicit": {Nullable(), Implicit(ctx0)},
		"ImplicitNullable": {Implicit(ctx0), Nullable()},
		"Overridden":       {Implicit(asn1.TagReserved), Explicit(ctx0)},
	}
	for name, opts := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var i int
			if err := Unmarshal([]byte{0xA0, 0x03, 0x02, 0x01, 0x15}, &i, opts...); err == nil {
				t.Error("Unmarshal() error = nil, want error")
			}
			d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x00}))
			if err := UnmarshalDecodeAll(d, new([]int), opts...); err == nil {
				t.Error("UnmarshalDecodeAll() error = nil, want error")
			}
		})
	}
}

func TestUnmarshalDecode(t *testing.T) {
	t.Parallel()
	d := tlv.NewDecoder(bytes.NewReader([]byte{0x02, 0x01, 0x01, 0x02, 0x01, 0x02}))
	for _, want := range []int{1, 2} {
		var got int
		if err := UnmarshalDecode(d, &got); err != nil {
			t.Fatalf("UnmarshalDecode() error = %v", err)
		}
		if got != want {
			t.Errorf("UnmarshalDecode() = %d, want %d", got, want)
		}
	}
	var i int
	if err := UnmarshalDecode(d, &i); err != io.EOF {
		t.Errorf("UnmarshalDecode() at the end error = %v, want %v", err, io.EOF)
	}
}

func TestUnmarshalDecodeAll(t *testing.T) {
	t.Parallel()
	t.Run("TopLevel", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x02, 0x01, 0x01, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x02, 0x01, 0x03}))
		var got []any
		if err := UnmarshalDecodeAll(d, &got); err != nil {
			t.Fatalf("UnmarshalDecodeAll() error = %v", err)
		}
		if want := []any{1, RawValue{0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00}, 3}; !reflect.DeepEqual(got, want) {
			t.Errorf("UnmarshalDecodeAll() = %v, want %v", got, want)
		}
	})
	t.Run("ReadsEndOfContents", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x05, 0x00}))
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatalf("d.ReadHeader() error = %v", err)
		}
		var got []int
		if err := UnmarshalDecodeAll(d, &got); err != nil {
			t.Fatalf("UnmarshalDecodeAll() error = %v", err)
		}
		if want := []int{1, 2}; !reflect.DeepEqual(got, want) {
			t.Errorf("UnmarshalDecodeAll() = %v, want %v", got, want)
		}
		// the decoder continues after the SEQUENCE
		if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
			t.Errorf("d.ReadHeader() = %v, %v, want %v", h, err, asn1.TagNull)
		}
	})
}

func TestUnmarshal_ErrorOffset(t *testing.T) {
	t.Parallel()
	// the second INTEGER is not minimally encoded
	err := Unmarshal([]byte{0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x01}, new([]int))
	var se *SyntaxError
	if !errors.As(err, &se) {
		t.Fatalf("Unmarshal() error = %v, want SyntaxError", err)
	}
	if se.Tag != asn1.TagInteger || se.ByteOffset != 5 {
		t.Errorf("Unmarshal() error at %s, offset %d, want %s, offset 5", se.Tag, se.ByteOffset, asn1.TagInteger)
	}
}

func TestUnmarshal_TagMismatchOffset(t *testing.T) {
	t.Parallel()
	// the second element is a BOOLEAN, not an INTEGER
	err := Unmarshal([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF}, new([]int))
	ste, ok := errors.AsType[*StructuralError](err)
	if !ok {
		t.Fatalf("Unmarshal() error = %v, want StructuralError", err)
	}
	if ste.Tag != asn1.TagBoolean || ste.ByteOffset != 5 {
		t.Errorf("Unmarshal() error at %s, offset %d, want %s, offset 5", ste.Tag, ste.ByteOffset, asn1.TagBoolean)
	}
}

func TestUnmarshal_ExtraData(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data   []byte
		target any
	}{
		"AfterPrimitive":   {[]byte{0x02, 0x01, 0x15, 0x02, 0x01, 0x15}, new(int)},
		"AfterConstructed": {[]byte{0x30, 0x03, 0x02, 0x01, 0x15, 0x05, 0x00}, new([]int)},
		"IncompleteHeader": {[]byte{0x02, 0x01, 0x15, 0x02}, new(int)},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := Unmarshal(tc.data, tc.target)
			if err == nil {
				t.Fatalf("Unmarshal() error = nil, want error")
			}
			// the error is about the extra data, not about its contents
			if errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, new(*tlv.SyntaxError)) {
				t.Errorf("Unmarshal() error = %v, want an error for extra data", err)
			}
		})
	}
}

// matchedStruct is decoded by the built-in struct decoder, but uses its own
// tag for matching.
type matchedStruct struct{ A int }

func (*matchedStruct) MatchBER(tag asn1.Tag) bool { return tag == asn1.ClassApplication|1 }

func TestUnmarshal_MatcherBuiltIn(t *testing.T) {
	t.Parallel()
	type target struct {
		M matchedStruct `asn1:"optional"`
		B int
	}
	t.Run("Absent", func(t *testing.T) {
		t.Parallel()
		var v target
		// a SEQUENCE matches the intrinsic tag of a struct, but not the Matcher
		if err := Unmarshal([]byte{0x30, 0x08, 0x30, 0x03, 0x02, 0x01, 0x07, 0x02, 0x01, 0x15}, &v); err == nil {
			t.Fatalf("Unmarshal() error = nil, want error for the unmatched SEQUENCE")
		}
		if err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x15}, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if v.M.A != 0 || v.B != 0x15 {
			t.Errorf("Unmarshal() = %+v, want M absent, B = 21", v)
		}
	})
	t.Run("Present", func(t *testing.T) {
		t.Parallel()
		var v target
		if err := Unmarshal([]byte{0x30, 0x08, 0x61, 0x03, 0x02, 0x01, 0x07, 0x02, 0x01, 0x15}, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if v.M.A != 7 || v.B != 0x15 {
			t.Errorf("Unmarshal() = %+v, want M.A = 7, B = 21", v)
		}
	})
}

// testList is a custom SEQUENCE OF that reads its own header and then all its
// elements.
type testList struct{ items []int }

func (l *testList) UnmarshalBER(d *tlv.Decoder) error {
	if _, _, err := d.ReadHeader(); err != nil {
		return err
	}
	return UnmarshalDecodeAll(d, &l.items)
}

func TestUnmarshalDecodeAll_Unmarshaler(t *testing.T) {
	t.Parallel()
	var l testList
	if err := Unmarshal([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00}, &l); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if want := []int{1, 2}; !reflect.DeepEqual(l.items, want) {
		t.Errorf("Unmarshal() = %v, want %v", l.items, want)
	}
}

// partialUnmarshaler reads only the first byte of a primitive data value.
type partialUnmarshaler struct{}

func (partialUnmarshaler) UnmarshalBER(d *tlv.Decoder) error {
	_, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	_, err = r.ReadByte()
	return err
}

func TestUnmarshalDecode_FinishesValue(t *testing.T) {
	t.Parallel()
	t.Run("PartialRead", func(t *testing.T) {
		t.Parallel()
		// the error is reported by the call that decodes the data value
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x04, 0x02, 0xAA, 0xBB}))
		if err := UnmarshalDecode(d, new(partialUnmarshaler)); err == nil {
			t.Errorf("UnmarshalDecode() error = nil, want error")
		}
	})
	t.Run("State", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x02, 0x01, 0x15, 0x05, 0x00}))
		var i int
		if err := UnmarshalDecode(d, &i); err != nil {
			t.Fatalf("UnmarshalDecode() error = %v", err)
		}
		if d.StackDepth() != 0 || d.InputOffset() != 3 {
			t.Errorf("d.StackDepth(), d.InputOffset() = %d, %d, want 0, 3", d.StackDepth(), d.InputOffset())
		}
	})
}

// valueMatcher has MatchBER on the value receiver and UnmarshalBER on the
// pointer receiver.
type valueMatcher struct{ testUnmarshaler }

func (valueMatcher) MatchBER(tag asn1.Tag) bool { return tag == asn1.TagBoolean }

func TestUnmarshal_MatcherValueReceiver(t *testing.T) {
	t.Parallel()
	type target struct {
		A valueMatcher `asn1:"optional"`
		B int
	}
	t.Run("Absent", func(t *testing.T) {
		t.Parallel()
		v := target{A: valueMatcher{testUnmarshaler{n: 1}}}
		if err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x15}, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if v.A.Tag != 0 || v.B != 0x15 {
			t.Errorf("Unmarshal() = %+v, want A absent, B = 21", v)
		}
	})
	t.Run("Present", func(t *testing.T) {
		t.Parallel()
		v := target{A: valueMatcher{testUnmarshaler{n: 1}}}
		if err := Unmarshal([]byte{0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x15}, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if v.A.Tag != asn1.TagBoolean || v.B != 0x15 {
			t.Errorf("Unmarshal() = %+v, want A with BOOLEAN, B = 21", v)
		}
	})
}

// bmpName is a string type that matches BMPString instead of UTF8String.
type bmpName string

func (bmpName) MatchBER(tag asn1.Tag) bool { return tag == asn1.TagBMPString }

func TestUnmarshal_MatcherSelectsType(t *testing.T) {
	t.Parallel()
	// The tag of the data value selects the decoding: BMPString, not UTF8String.
	var got bmpName
	if err := Unmarshal([]byte{0x1E, 0x02, 0x00, 0x41}, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if got != "A" {
		t.Errorf("Unmarshal() = %q, want %q", got, "A")
	}
}

func TestUnmarshal_EmbeddedUnexported(t *testing.T) {
	t.Parallel()
	type base struct{ A int }
	type outer struct {
		base
		B bool
	}
	data := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
	got, err := Marshal(outer{base{5}, true})
	if err != nil || !bytes.Equal(got, data) {
		t.Errorf("Marshal() = (% X, %v), want (% X, nil)", got, err, data)
	}
	var v outer
	if err := Unmarshal(data, &v); err != nil {
		t.Fatalf("Unmarshal() returned an unexpected error: %q", err)
	}
	if want := (outer{base{5}, true}); v != want {
		t.Errorf("Unmarshal() = %+v, want %+v", v, want)
	}
}

func TestUnmarshal_EmbeddedPointer(t *testing.T) {
	t.Parallel()
	type Base struct{ A int }
	type outer struct {
		*Base
		B bool
	}
	data := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
	got, err := Marshal(outer{&Base{5}, true})
	if err != nil || !bytes.Equal(got, data) {
		t.Errorf("Marshal() = (% X, %v), want (% X, nil)", got, err, data)
	}
	if _, err = Marshal(outer{nil, true}); !errors.As(err, new(*EncodeError)) {
		t.Errorf("Marshal() with nil pointer error = %v, want EncodeError", err)
	}
	var v outer
	if err = Unmarshal(data, &v); err != nil {
		t.Fatalf("Unmarshal() returned an unexpected error: %q", err)
	}
	if v.Base == nil || v.A != 5 || !v.B {
		t.Errorf("Unmarshal() = %+v, want {A: 5, B: true}", v)
	}
}

func TestUnmarshal_EmbeddedPointerUnexported(t *testing.T) {
	t.Parallel()
	type base struct{ A int }
	type outer struct {
		*base
		B bool
	}
	data := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
	if err := Unmarshal(data, new(outer)); !errors.As(err, new(*InvalidDecodeError)) {
		t.Errorf("Unmarshal() into nil pointer error = %v, want InvalidDecodeError", err)
	}
	v := outer{base: &base{}}
	if err := Unmarshal(data, &v); err != nil {
		t.Fatalf("Unmarshal() returned an unexpected error: %q", err)
	}
	if v.A != 5 || !v.B {
		t.Errorf("Unmarshal() = %+v, want {A: 5, B: true}", v)
	}
}

func TestUnmarshalRead_AfterError(t *testing.T) {
	t.Parallel()
	// The reader returns the last bytes together with io.EOF. The first call
	// fails before the decoder returns that error.
	var i int
	if err := UnmarshalRead(iotest.DataErrReader(bytes.NewReader([]byte{0x02, 0x02, 0x00, 0x05})), &i); err == nil {
		t.Fatalf("UnmarshalRead() with non-minimal INTEGER returned no error")
	}
	if err := UnmarshalRead(iotest.DataErrReader(bytes.NewReader([]byte{0x02, 0x01, 0x07})), &i); err != nil || i != 7 {
		t.Errorf("UnmarshalRead() = %v, i = %d, want nil, 7", err, i)
	}
}

func TestUnmarshal_WrongLength(t *testing.T) { //nolint:paralleltest // Other tests that run at the same time change runtime.MemStats.TotalAlloc.
	// Each data value has a length of 2^40 in its header and is truncated after
	// one byte. Decoding must not allocate memory for the length in the header.
	header := func(tag ...byte) []byte {
		return append(tag, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00)
	}
	tests := map[string]struct {
		data []byte
		val  any
	}{
		"BigInt":    {header(0x02), new(big.Int)},
		"Real":      {header(0x09), new(float64)},
		"BigReal":   {header(0x09), new(big.Float)},
		"BitString": {header(0x03), new(asn1.BitString)},
		"String":    {header(0x0C), new(string)},
		"Bytes":     {header(0x04), new([]byte)},
		"Time":      {header(0x0E), new(asn1.Time)},
		"Date":      {header(0x1F, 0x1F), new(asn1.Date)},
		"RawValue":  {header(0x04), new(RawValue)},
		"OID":       {header(0x06), new(asn1.ObjectIdentifier)},
		"RelOID":    {header(0x0D), new(asn1.RelativeOID)},
	}
	for name, tt := range tests { //nolint:paralleltest // The subtests measure runtime.MemStats.TotalAlloc.
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := Unmarshal(tt.data, tt.val)
			runtime.ReadMemStats(&after)
			if err == nil {
				t.Errorf("Unmarshal() returned no error")
			}
			if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
				t.Errorf("Unmarshal() allocated %d bytes", n)
			}
		})
	}
}

// tree is a recursive type with no limit on its depth.
type tree struct {
	Kids []tree
}

func TestUnmarshal_MaxDepth(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		depth   int
		wantErr bool
	}{
		"AtLimit":   {maxDepth, false},
		"OverLimit": {maxDepth + 1, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The innermost value is an empty SEQUENCE OF tree.
			data := slices.Concat(bytes.Repeat([]byte{0x30, 0x80}, tt.depth-1), []byte{0x30, 0x00},
				bytes.Repeat([]byte{0x00, 0x00}, tt.depth-1))
			var v tree
			err := Unmarshal(data, &v)
			if _, ok := errors.AsType[*SyntaxError](err); ok != tt.wantErr {
				t.Errorf("Unmarshal() error = %v, want SyntaxError: %v", err, tt.wantErr)
			}
		})
	}
}
