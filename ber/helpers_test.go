// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"errors"
	"math/big"
	"reflect"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// errTest is a sentinel error used across BER test cases.
var errTest = errors.New("test error")

// testCase describes a single marshal and/or unmarshal test case for type T.
type testCase[T any] struct {
	val     T
	data    []byte
	opts    []asn1.Option
	wantErr error
}

// testCodec runs common cases in both directions, plus direction-specific cases.
func testCodec[T any](t *testing.T, common, marshal, unmarshal map[string]testCase[T]) {
	t.Helper()
	t.Run("Marshal", func(t *testing.T) {
		t.Parallel()
		t.Helper()
		testMarshal(t, common)
		testMarshal(t, marshal)
	})
	t.Run("Unmarshal", func(t *testing.T) {
		t.Parallel()
		t.Helper()
		testUnmarshal(t, common)
		testUnmarshal(t, unmarshal)
	})
}

func testMarshal[T any](t *testing.T, tests map[string]testCase[T]) {
	t.Helper()
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			t.Helper()
			got, err := ber.Marshal(tc.val, tc.opts...)
			if tc.wantErr != nil {
				if !errors.As(err, reflect.New(reflect.TypeOf(tc.wantErr)).Interface()) {
					t.Errorf("Marshal() error = %v, want %T", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Errorf("Marshal() = % X, want % X", got, tc.data)
			}
		})
	}
}

func testUnmarshal[T any](t *testing.T, tests map[string]testCase[T]) {
	t.Helper()
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			t.Helper()
			target := reflect.New(reflect.TypeFor[T]())
			err := ber.Unmarshal(tc.data, target.Interface(), tc.opts...)
			if tc.wantErr != nil {
				if !errors.As(err, reflect.New(reflect.TypeOf(tc.wantErr)).Interface()) && !errors.Is(err, tc.wantErr) {
					t.Errorf("Unmarshal() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			got := target.Elem().Interface()
			switch want := any(tc.val).(type) {
			case *big.Int:
				if gotInt, ok := got.(*big.Int); ok && want.Cmp(gotInt) == 0 {
					return
				}
			case *big.Float:
				if gotFloat, ok := got.(*big.Float); ok && want.Cmp(gotFloat) == 0 {
					return
				}
			}
			if !reflect.DeepEqual(got, tc.val) {
				t.Errorf("Unmarshal() = %v, want %v", got, tc.val)
			}
		})
	}
}

// timeData builds a primitive TLV with tag bytes h and ASCII content s.
func timeData(s string, h ...byte) []byte {
	return append(append(h, byte(len(s))), s...)
}

// octetString returns the primitive encoding of an OCTET STRING of n 'a' bytes.
func octetString(n int) []byte {
	b, err := ber.Marshal(bytes.Repeat([]byte{'a'}, n))
	if err != nil {
		panic(err)
	}
	return b
}

// reflectNew returns a pointer to a new zero value of v's dynamic type.
func reflectNew(v any) any {
	return reflect.New(reflect.TypeOf(v)).Interface()
}

// marshalerFunc implements ber.Marshaler with an open ASN.1 schema.
type marshalerFunc func(opts asn1.Options) (tlv.Header, ber.DataValue, error)

func (marshalerFunc) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

func (f marshalerFunc) MarshalBER(opts asn1.Options) (tlv.Header, ber.DataValue, error) {
	return f(opts)
}

// writeEmpty writes h with empty contents (plus EndOfContents if constructed).
func writeEmpty(e *tlv.Encoder, h tlv.Header) error {
	if _, err := e.WriteHeader(h); err != nil {
		return err
	}
	if h.Constructed {
		_, err := e.WriteHeader(tlv.EndOfContents)
		return err
	}
	return nil
}

// unmarshalerFunc implements ber.Unmarshaler with an open ASN.1 schema.
type unmarshalerFunc func(d *tlv.Decoder) error

func (*unmarshalerFunc) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

func (f *unmarshalerFunc) UnmarshalBER(d *tlv.Decoder) error { return (*f)(d) }
