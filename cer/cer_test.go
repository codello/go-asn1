// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cer_test

import (
	"bytes"
	"io"
	"reflect"
	"testing"

	"codello.dev/asn1/cer"
	"codello.dev/asn1/tlv"
)

func TestMarshal(t *testing.T) {
	t.Parallel()
	long := bytes.Repeat([]byte{0xAB}, 2500)
	longCER := []byte{0x24, 0x80}
	for _, n := range []int{1000, 1000, 500} {
		longCER = append(longCER, 0x04, 0x82, byte(n>>8), byte(n))
		longCER = append(longCER, bytes.Repeat([]byte{0xAB}, n)...)
	}
	longCER = append(longCER, 0x00, 0x00)

	tests := map[string]struct {
		v    any
		want []byte
	}{
		"Sequence":    {struct{ A, B bool }{true, false}, []byte{0x30, 0x80, 0x01, 0x01, 0xFF, 0x01, 0x01, 0x00, 0x00, 0x00}},
		"ShortString": {[]byte{1, 2}, []byte{0x04, 0x02, 1, 2}},
		"LongString":  {long, longCER},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := cer.Marshal(tt.v)
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Fatalf("Marshal() = (%x, %v), want %x", got, err, tt.want)
			}
			dst := reflect.New(reflect.TypeOf(tt.v))
			if err := cer.Unmarshal(got, dst.Interface()); err != nil || !reflect.DeepEqual(dst.Elem().Interface(), tt.v) {
				t.Errorf("Unmarshal() = (%v, %v), want %v", dst.Elem(), err, tt.v)
			}
		})
	}
}

func TestUnmarshal(t *testing.T) {
	t.Parallel()
	long := bytes.Repeat([]byte{0xAB}, 1001)
	tests := map[string]struct {
		b       []byte
		v       any
		wantErr bool
	}{
		"Indefinite":          {[]byte{0x30, 0x80, 0x01, 0x01, 0xFF, 0x00, 0x00}, new(struct{ A bool }), false},
		"Definite":            {[]byte{0x30, 0x03, 0x01, 0x01, 0xFF}, new(struct{ A bool }), true},
		"TrueByte":            {[]byte{0x01, 0x01, 0x01}, new(bool), true},
		"LongPrimitiveString": {append([]byte{0x04, 0x82, 0x03, 0xE9}, long...), new([]byte), true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := cer.Unmarshal(tt.b, tt.v)
			if (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal() error = %v, wantErr %v", err, tt.wantErr)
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
