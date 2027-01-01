package ber_test

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"reflect"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// errTest is a sentinel error used across BER test cases.
var errTest = errors.New("test error")

// testCase describes a value of type T and its encoding. If T is an interface
// type, the dynamic type of val is the type to decode into.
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
			got, err := ber.Marshal(tc.val, tc.opts...)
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
			dst := reflect.New(reflect.TypeOf(tc.val))
			err := ber.Unmarshal(tc.data, dst.Interface(), tc.opts...)
			if tc.wantErr != nil {
				if !errors.As(err, tc.wantErr) {
					t.Errorf("Unmarshal() error = %v, want %T", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			got := dst.Elem().Interface()
			var equal bool
			switch want := any(tc.val).(type) {
			case float64: // NaN and negative zero
				equal = math.Float64bits(got.(float64)) == math.Float64bits(want)
			case *big.Int:
				equal = got.(*big.Int).Cmp(want) == 0
			case *big.Float:
				got := got.(*big.Float)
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
