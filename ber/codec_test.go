// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"codello.dev/asn1"
)

type recursiveList struct {
	Value int
	Next  *recursiveList `asn1:"optional"`
}

type recursiveTree struct {
	Value    int
	Children []recursiveTree
}

func TestCodec_RecursiveTypes(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		val  any
		data []byte
	}{
		"Pointer": {
			&recursiveList{1, &recursiveList{2, nil}},
			[]byte{0x30, 0x08, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x02},
		},
		"Slice": {
			&recursiveTree{1, []recursiveTree{{2, []recursiveTree{}}}},
			[]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x30, 0x07, 0x30, 0x05, 0x02, 0x01, 0x02, 0x30, 0x00},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(tt.val)
			if err != nil || !bytes.Equal(got, tt.data) {
				t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, tt.data)
			}
			v := reflect.New(reflect.TypeOf(tt.val).Elem())
			if err = Unmarshal(tt.data, v.Interface()); err != nil {
				t.Fatalf("Unmarshal() returned an unexpected error: %q", err)
			}
			if !reflect.DeepEqual(v.Interface(), tt.val) {
				t.Errorf("Unmarshal() = %+v, want %+v", v.Interface(), tt.val)
			}
		})
	}
}

func TestCodec_Pointers(t *testing.T) {
	t.Parallel()
	type pointers struct {
		A **int
		B []*int
	}
	one, two := 1, 2
	pOne := &one
	val := pointers{&pOne, []*int{&one, &two}}
	data := []byte{0x30, 0x0B, 0x02, 0x01, 0x01, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}
	got, err := Marshal(val)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, data)
	}
	var v pointers
	if err = Unmarshal(data, &v); err != nil {
		t.Fatalf("Unmarshal() returned an unexpected error: %q", err)
	}
	if v.A == nil || *v.A == nil || **v.A != 1 || len(v.B) != 2 || *v.B[0] != 1 || *v.B[1] != 2 {
		t.Errorf("Unmarshal() = %+v, want %+v", v, val)
	}
}

func TestCodec_NilPointer(t *testing.T) {
	t.Parallel()
	_, err := Marshal(struct{ A *int }{})
	if _, ok := errors.AsType[*EncodeError](err); !ok {
		t.Errorf("Marshal() with nil pointer error = %v, want EncodeError", err)
	}
}

func TestCodec_OptionalPointerNotMatched(t *testing.T) {
	t.Parallel()
	// The INTEGER does not match A, so A stays nil.
	var v struct {
		A *string `asn1:"optional"`
		B int
	}
	if err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x05}, &v); err != nil {
		t.Fatalf("Unmarshal() returned an unexpected error: %q", err)
	}
	if v.A != nil || v.B != 5 {
		t.Errorf("Unmarshal() = {A: %v, B: %d}, want {A: nil, B: 5}", v.A, v.B)
	}
}

func TestCodec_Interface(t *testing.T) {
	t.Parallel()
	t.Run("Marshal", func(t *testing.T) {
		t.Parallel()
		got, err := Marshal(struct{ A any }{5})
		if want := []byte{0x30, 0x03, 0x02, 0x01, 0x05}; err != nil || !bytes.Equal(got, want) {
			t.Errorf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
	})
	t.Run("MarshalNil", func(t *testing.T) {
		t.Parallel()
		_, err := Marshal(struct{ A any }{})
		if _, ok := errors.AsType[*EncodeError](err); !ok {
			t.Errorf("Marshal() with nil interface error = %v, want EncodeError", err)
		}
	})
	t.Run("UnmarshalPointer", func(t *testing.T) {
		t.Parallel()
		// The interface holds a pointer, so the value is decoded into its target.
		var i int
		v := struct{ A any }{&i}
		if err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x05}, &v); err != nil || i != 5 {
			t.Errorf("Unmarshal() = %v, i = %d, want nil, 5", err, i)
		}
	})
	t.Run("UnmarshalNonPointer", func(t *testing.T) {
		t.Parallel()
		// The dynamic type is kept.
		v := struct{ A any }{int8(5)}
		if err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x07}, &v); err != nil || v.A != int8(7) {
			t.Errorf("Unmarshal() = %v, A = %#v, want nil, int8(7)", err, v.A)
		}
	})
	t.Run("UnmarshalNonPointerMismatch", func(t *testing.T) {
		t.Parallel()
		v := struct{ A any }{5}
		err := Unmarshal([]byte{0x30, 0x03, 0x04, 0x01, 0x07}, &v)
		if _, ok := errors.AsType[*StructuralError](err); !ok {
			t.Errorf("Unmarshal() error = %v, want StructuralError", err)
		}
	})
	t.Run("UnmarshalNilPointer", func(t *testing.T) {
		t.Parallel()
		v := struct{ A any }{(*int)(nil)}
		err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x07}, &v)
		if p, ok := v.A.(*int); err != nil || !ok || p == nil || *p != 7 {
			t.Errorf("Unmarshal() = %v, A = %#v, want nil, pointer to 7", err, v.A)
		}
	})
	t.Run("UnmarshalTwice", func(t *testing.T) {
		t.Parallel()
		var v struct{ A any }
		for _, want := range []int{5, 7} {
			if err := Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, byte(want)}, &v); err != nil || v.A != want {
				t.Errorf("Unmarshal() = %v, A = %#v, want nil, %d", err, v.A, want)
			}
		}
	})
	t.Run("UnmarshalNonEmptyInterface", func(t *testing.T) {
		t.Parallel()
		v := struct{ A fmt.Stringer }{asn1.ObjectIdentifier{1, 2}}
		err := Unmarshal([]byte{0x30, 0x04, 0x06, 0x02, 0x2A, 0x03}, &v)
		if want := (asn1.ObjectIdentifier{1, 2, 3}); err != nil || !reflect.DeepEqual(v.A, want) {
			t.Errorf("Unmarshal() = %v, A = %v, want nil, %v", err, v.A, want)
		}
	})
	t.Run("UnmarshalNilNonEmptyInterface", func(t *testing.T) {
		t.Parallel()
		var v struct{ A fmt.Stringer }
		err := Unmarshal([]byte{0x30, 0x04, 0x06, 0x02, 0x2A, 0x03}, &v)
		if _, ok := errors.AsType[*asn1.InvalidDecodeError](err); !ok {
			t.Errorf("Unmarshal() error = %v, want InvalidDecodeError", err)
		}
	})
}

func TestCodec_InterfaceNull(t *testing.T) {
	t.Parallel()
	got, err := Marshal(struct{ A any }{asn1.Null{}})
	want := []byte{0x30, 0x02, 0x05, 0x00}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
	}
	var v struct{ A any }
	if err = Unmarshal(want, &v); err != nil || v.A != (asn1.Null{}) {
		t.Errorf("Unmarshal() = (%v, %v), want (asn1.Null{}, nil)", v.A, err)
	}
	t.Run("Nil", func(t *testing.T) {
		t.Parallel()
		if _, err := Marshal(struct{ A any }{}); !errors.As(err, new(*EncodeError)) {
			t.Errorf("Marshal() error = %v, want EncodeError", err)
		}
	})
}

func TestCodec_SelfReference(t *testing.T) {
	t.Parallel()
	var v any
	v = &v
	_, err := Marshal(v)
	if _, ok := errors.AsType[*EncodeError](err); !ok {
		t.Errorf("Marshal() error = %v, want EncodeError", err)
	}
	if err = Unmarshal([]byte{0x02, 0x01, 0x05}, v); err != nil || v != 5 {
		t.Errorf("Unmarshal() = %v, v = %v, want nil, 5", err, v)
	}
}
