// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cer_test

import (
	"bytes"
	"slices"
	"testing"

	"codello.dev/asn1/ber"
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
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Marshal() = %x, want %x", got, tt.want)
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

func TestRoundTripAndStream(t *testing.T) {
	t.Parallel()
	type value struct {
		Data  []byte
		Items []string
	}
	in := value{bytes.Repeat([]byte{0x42}, 3000), []string{"a", "b"}}
	b, err := cer.Marshal(in)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var out value
	if err := cer.Unmarshal(b, &out); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !bytes.Equal(out.Data, in.Data) || !slices.Equal(out.Items, in.Items) {
		t.Errorf("Unmarshal() = %v, want %v", out, in)
	}
	// BER decoding accepts CER.
	if err := ber.Unmarshal(b, new(value)); err != nil {
		t.Errorf("ber.Unmarshal() error = %v", err)
	}

	// Streaming wrappers and caller option overrides.
	var buf bytes.Buffer
	if err := cer.MarshalWrite(&buf, struct{ A int }{5}); err != nil {
		t.Fatalf("MarshalWrite() error = %v", err)
	}
	var s struct{ A int }
	if err := cer.UnmarshalRead(&buf, &s); err != nil || s.A != 5 {
		t.Fatalf("UnmarshalRead() = (%+v, %v), want {A:5}", s, err)
	}
	buf.Reset()
	e := tlv.NewEncoder(&buf)
	if err := cer.MarshalEncode(e, 1); err != nil {
		t.Fatalf("MarshalEncode(1) error = %v", err)
	}
	if err := cer.MarshalEncode(e, 2); err != nil {
		t.Fatalf("MarshalEncode(2) error = %v", err)
	}
	d := tlv.NewDecoder(bytes.NewReader(buf.Bytes()))
	var first int
	if err := cer.UnmarshalDecode(d, &first); err != nil || first != 1 {
		t.Fatalf("UnmarshalDecode() = (%d, %v), want 1", first, err)
	}
	var rest []int
	if err := cer.UnmarshalDecodeAll(d, &rest); err != nil || !slices.Equal(rest, []int{2}) {
		t.Fatalf("UnmarshalDecodeAll() = (%v, %v), want [2]", rest, err)
	}
	// Caller option overrides CER preset.
	if err := cer.Unmarshal([]byte{0x30, 0x03, 0x01, 0x01, 0xFF}, new(struct{ A bool }), tlv.RequireIndefiniteLength(false)); err != nil {
		t.Errorf("Unmarshal(override) error = %v", err)
	}
}
