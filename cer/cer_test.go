// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cer

import (
	"bytes"
	"testing"

	"codello.dev/asn1/ber"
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
		"Sequence": {struct{ A, B bool }{true, false},
			[]byte{0x30, 0x80, 0x01, 0x01, 0xFF, 0x01, 0x01, 0x00, 0x00, 0x00}},
		"ShortString": {[]byte{1, 2}, []byte{0x04, 0x02, 1, 2}},
		"LongString":  {long, longCER},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(tt.v)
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
			err := Unmarshal(tt.b, tt.v)
			if (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	type value struct {
		Data  []byte
		Items []string
	}
	in := value{bytes.Repeat([]byte{0x42}, 3000), []string{"a", "b"}}
	b, err := Marshal(in)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var out value
	if err := Unmarshal(b, &out); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !bytes.Equal(out.Data, in.Data) || len(out.Items) != 2 {
		t.Errorf("Unmarshal() = %v, want %v", out, in)
	}
	// BER decoding accepts CER.
	if err := ber.Unmarshal(b, new(value)); err != nil {
		t.Errorf("ber.Unmarshal() error = %v", err)
	}
}
