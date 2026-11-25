// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package internal

import (
	"reflect"
	"testing"
)

func TestStructFields(t *testing.T) {
	type Embedded struct{ A, B int }
	tests := map[string]struct {
		value any
		want  int
	}{
		"Simple": {struct{ A, B int }{}, 2},
		"Ignored": {struct {
			A int
			B int `asn1:"-"`
			C string
		}{}, 2},
		"Embedded": {
			struct {
				X string
				Embedded
			}{}, 3,
		},
		"NonExported": {
			struct {
				a int
				B int
			}{}, 1,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := len(StructFields(reflect.TypeOf(tt.value))); got != tt.want {
				t.Errorf("len(StructFields()) = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStructFields_Index(t *testing.T) {
	type Embedded struct{ A, B int }
	type outer struct {
		X string
		Embedded
	}
	v := reflect.ValueOf(outer{"x", Embedded{1, 2}})
	var got []any
	for _, f := range StructFields(v.Type()) {
		got = append(got, v.FieldByIndex(f.Index).Interface())
	}
	if want := []any{"x", 1, 2}; !reflect.DeepEqual(got, want) {
		t.Errorf("fields = %v, want %v", got, want)
	}
}
