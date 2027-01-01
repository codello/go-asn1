package cer_test

import (
	"bytes"
	"io"
	"reflect"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/cer"
	"codello.dev/asn1/tlv"
)

// The rules in which CER differs from DER (Rec. ITU-T X.690, section 9).
func TestRules(t *testing.T) {
	t.Parallel()
	type sequence struct{ A bool }
	type choice struct {
		asn1.Choice
		X *bool `asn1:"tag:0"`
		Y *bool `asn1:"tag:5"`
	}
	type set struct {
		asn1.Set
		A bool `asn1:"tag:3"`
		C choice
	}
	octets := func(n int) []byte { return bytes.Repeat([]byte{0xAB}, n) }

	tests := map[string]struct {
		v    any
		data []byte
		ber  []byte // an encoding of v that CER does not permit
	}{
		"Length": {
			v:    sequence{true},
			data: []byte{0x30, 0x80, 0x01, 0x01, 0xFF, 0x00, 0x00},
			ber:  []byte{0x30, 0x03, 0x01, 0x01, 0xFF},
		},
		"String": {
			v: octets(1500),
			data: slices.Concat([]byte{0x24, 0x80},
				[]byte{0x04, 0x82, 0x03, 0xE8}, octets(1000),
				[]byte{0x04, 0x82, 0x01, 0xF4}, octets(500),
				[]byte{0x00, 0x00}),
			ber: append([]byte{0x04, 0x82, 0x05, 0xDC}, octets(1500)...),
		},
		"Set": {
			v:    set{A: true, C: choice{Y: new(false)}},
			data: []byte{0x31, 0x80, 0x85, 0x01, 0x00, 0x83, 0x01, 0xFF, 0x00, 0x00},
			ber:  []byte{0x31, 0x80, 0x83, 0x01, 0xFF, 0x85, 0x01, 0x00, 0x00, 0x00},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := cer.Marshal(tt.v); err != nil || !bytes.Equal(got, tt.data) {
				t.Errorf("Marshal() = (% X, %v), want % X", got, err, tt.data)
			}
			dst := reflect.New(reflect.TypeOf(tt.v))
			if err := cer.Unmarshal(tt.data, dst.Interface()); err != nil || !reflect.DeepEqual(dst.Elem().Interface(), tt.v) {
				t.Errorf("Unmarshal() = (%v, %v), want %v", dst.Elem(), err, tt.v)
			}
			if err := cer.Unmarshal(tt.ber, reflect.New(reflect.TypeOf(tt.v)).Interface()); err == nil {
				t.Error("Unmarshal() of a BER encoding succeeded, want error")
			}
		})
	}
}

func TestUnmarshal_OverrideOptions(t *testing.T) {
	t.Parallel()
	definite := []byte{0x30, 0x03, 0x01, 0x01, 0xFF}
	if err := cer.Unmarshal(definite, new(struct{ A bool }), tlv.RequireIndefiniteLength(false)); err != nil {
		t.Errorf("Unmarshal(RequireIndefiniteLength(false)) error = %v", err)
	}
}

// Each function uses the CER options.
func TestFunctions(t *testing.T) {
	t.Parallel()
	value := struct{ A bool }{true}
	want := []byte{0x30, 0x80, 0x01, 0x01, 0xFF, 0x00, 0x00}
	for name, marshal := range map[string]func(*bytes.Buffer) error{
		"MarshalWrite":  func(b *bytes.Buffer) error { return cer.MarshalWrite(b, value) },
		"MarshalEncode": func(b *bytes.Buffer) error { return cer.MarshalEncode(tlv.NewEncoder(b), value) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got bytes.Buffer
			if err := marshal(&got); err != nil || !bytes.Equal(got.Bytes(), want) {
				t.Errorf("wrote (% X, %v), want % X", got.Bytes(), err, want)
			}
		})
	}
	for name, unmarshal := range map[string]func(io.Reader) error{
		"UnmarshalRead":      func(r io.Reader) error { return cer.UnmarshalRead(r, new(bool)) },
		"UnmarshalDecode":    func(r io.Reader) error { return cer.UnmarshalDecode(tlv.NewDecoder(r), new(bool)) },
		"UnmarshalDecodeAll": func(r io.Reader) error { return cer.UnmarshalDecodeAll(tlv.NewDecoder(r), new([]bool)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := unmarshal(bytes.NewReader([]byte{0x01, 0x01, 0xFF})); err != nil {
				t.Errorf("error = %v", err)
			}
			// BER accepts all non-zero octets as TRUE.
			if err := unmarshal(bytes.NewReader([]byte{0x01, 0x01, 0x01})); err == nil {
				t.Error("decoding of a BER value succeeded, want error")
			}
		})
	}
}
