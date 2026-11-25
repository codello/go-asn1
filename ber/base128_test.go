// Copyright 2025 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func Test_decodeBase128(t *testing.T) {
	tests := map[string]struct {
		data       []byte
		extraBytes int
		want       uint
		wantErr    error
	}{
		"SingleByte": {[]byte{0x05}, 0, 5, nil},
		"MultiByte":  {[]byte{0x85, 0x01, 0x00}, 1, 641, nil},
		"EOF":        {nil, 0, 0, io.EOF},
		"Truncated":  {[]byte{0x81, 0x80}, 0, 0, &SyntaxError{}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r := bytes.NewReader(tt.data)
			got, err := decodeBase128(r)
			if _, ok := tt.wantErr.(*SyntaxError); ok {
				if !errors.As(err, new(*SyntaxError)) {
					t.Fatalf("decodeBase128() error = %v, wantErr %v", err, tt.wantErr)
				}
			} else if !errors.Is(err, tt.wantErr) {
				t.Fatalf("decodeBase128() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if got != tt.want {
				t.Errorf("decodeBase128() got = %v, want %v", got, tt.want)
			}
			if r.Len() != tt.extraBytes {
				t.Errorf("decodeBase128() extra bytes = %d, want %d", r.Len(), tt.extraBytes)
			}
		})
	}

	// test syntax errors
	tests2 := map[string][]byte{
		"NonMinimal": {0x80, 0x85, 0x01},
		"Overflow":   {0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}, // assumes uint size of 8 bytes (64 bit architecture)
	}
	for name, tt := range tests2 {
		t.Run(name, func(t *testing.T) {
			_, err := decodeBase128(bytes.NewReader(tt))
			if !errors.As(err, new(*SyntaxError)) {
				t.Errorf("decodeBase128() error = %v, want SyntaxError", err)
			}
		})
	}
}
