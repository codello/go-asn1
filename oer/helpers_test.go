package oer_test

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"reflect"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

// testCase describes a value of type T and its encoding.
type testCase[T any] struct {
	val     T
	data    []byte
	opts    []asn1.Option
	wantErr any // target for errors.As
}

// testCodec tests each case with Marshal and Unmarshal.
func testCodec[T any](t *testing.T, tests map[string]testCase[T]) {
	t.Helper()
	testEncode(t, tests)
	testDecode(t, tests)
}

func testEncode[T any](t *testing.T, tests map[string]testCase[T]) {
	t.Helper()
	for name, tc := range tests {
		t.Run("Encode/"+name, func(t *testing.T) {
			t.Parallel()
			got, err := oer.Marshal(tc.val, tc.opts...)
			if tc.wantErr != nil {
				if !errors.As(err, tc.wantErr) {
					t.Errorf("Marshal() error = %v, want %T", err, tc.wantErr)
				}
				return
			}
			if err != nil || !bytes.Equal(got, tc.data) {
				t.Errorf("Marshal() = (% X, %v), want % X", got, err, tc.data)
			}
		})
	}
}

func testDecode[T any](t *testing.T, tests map[string]testCase[T]) {
	t.Helper()
	for name, tc := range tests {
		t.Run("Decode/"+name, func(t *testing.T) {
			t.Parallel()
			var got T
			err := oer.Unmarshal(tc.data, &got, tc.opts...)
			if tc.wantErr != nil {
				if !errors.As(err, tc.wantErr) {
					t.Errorf("Unmarshal() error = %v, want %T", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			var equal bool
			switch want := any(tc.val).(type) {
			case float64: // NaN and negative zero
				got := any(got).(float64)
				equal = math.Float64bits(got) == math.Float64bits(want) || math.IsNaN(got) && math.IsNaN(want)
			case *big.Int:
				equal = any(got).(*big.Int).Cmp(want) == 0
			case *big.Float:
				got := any(got).(*big.Float)
				equal = got.Cmp(want) == 0 && got.Signbit() == want.Signbit()
			default:
				equal = reflect.DeepEqual(got, tc.val)
			}
			if !equal {
				t.Errorf("Unmarshal() = %v, want %v", got, tc.val)
			}
		})
	}
}

// withSchema returns options for a built-in type with constraints.
func withSchema(builtin asn1.Builtin, c asn1.Constraints) []asn1.Option {
	return []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: builtin, Constraints: &c})}
}

// withValue returns options for an INTEGER (lower..upper). A nil bound is MIN
// or MAX.
func withValue(lower, upper any) []asn1.Option {
	return withSchema(asn1.BuiltinInteger, asn1.Constraints{Value: asn1.Bounds{Lower: lower, Upper: upper}})
}

// sizeRange returns the constraint SIZE (lower..upper).
func sizeRange(lower, upper int) asn1.Constraints {
	return asn1.Constraints{Size: asn1.Bounds{Lower: lower, Upper: upper}}
}

// prefixed returns s with a short length determinant.
func prefixed(s string) []byte {
	return append([]byte{byte(len(s))}, s...)
}
