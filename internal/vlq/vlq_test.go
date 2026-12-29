// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vlq_test

import (
	"bytes"
	"errors"
	"io"
	"math"
	"testing"

	"codello.dev/asn1/internal/vlq"
)

func TestRead(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data    []byte
		want    uint64
		wantErr error
	}{
		"Zero":          {data: []byte{0x00}, want: 0},
		"SingleByteMax": {data: []byte{0x7f}, want: 127},
		"TwoBytesMin":   {data: []byte{0x81, 0x00}, want: 128},
		"MultiByte":     {data: []byte{0x85, 0x01}, want: 641},
		"LeadingZeros":  {data: []byte{0x80, 0x80, 0x85, 0x01}, want: 641},
		"MaxUint64":     {data: []byte{0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, want: math.MaxUint64},
		"EOF":           {data: nil, wantErr: io.EOF},
		"UnexpectedEOF": {data: []byte{0x81, 0x80}, wantErr: io.ErrUnexpectedEOF},
		"Overflow":      {data: []byte{0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}, wantErr: vlq.ErrOverflow},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := vlq.Read[uint64](bytes.NewReader(tt.data))
			if err != tt.wantErr || err == nil && got != tt.want {
				t.Errorf("Read(% x) = (%d, %v), want (%d, %v)", tt.data, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestRead_StopsAtEnd(t *testing.T) {
	t.Parallel()
	r := bytes.NewReader([]byte{0x85, 0x01, 0x00})
	if _, err := vlq.Read[uint64](r); err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if r.Len() != 1 {
		t.Errorf("Read() left %d bytes, want 1", r.Len())
	}
}

// The size of the type parameter limits the value.
func TestRead_Uint8(t *testing.T) {
	t.Parallel()
	if got, err := vlq.Read[uint8](bytes.NewReader([]byte{0x81, 0x7f})); err != nil || got != math.MaxUint8 {
		t.Errorf("Read(81 7f) = (%d, %v), want 255", got, err)
	}
	if got, err := vlq.Read[uint8](bytes.NewReader([]byte{0x82, 0x00})); err != vlq.ErrOverflow {
		t.Errorf("Read(82 00) = (%d, %v), want %v", got, err, vlq.ErrOverflow)
	}
}

func TestReadMinimal(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		data    []byte
		want    uint64
		wantErr error
	}{
		{[]byte{0x00}, 0, nil},
		{[]byte{0x85, 0x01}, 641, nil},
		{[]byte{0x80, 0x85, 0x01}, 0, vlq.ErrNotMinimal},
	} {
		if got, err := vlq.ReadMinimal[uint64](bytes.NewReader(tt.data)); got != tt.want || err != tt.wantErr {
			t.Errorf("ReadMinimal(% x) = (%d, %v), want (%d, %v)", tt.data, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestWrite(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		value uint64
		want  []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7f}},
		{128, []byte{0x81, 0x00}},
		{641, []byte{0x85, 0x01}},
		{math.MaxUint64, []byte{0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}},
	} {
		if got := vlq.Size(tt.value); got != len(tt.want) {
			t.Errorf("Size(%d) = %d, want %d", tt.value, got, len(tt.want))
		}
		var buf bytes.Buffer
		if n, err := vlq.Write(&buf, tt.value); n != len(tt.want) || err != nil || !bytes.Equal(buf.Bytes(), tt.want) {
			t.Errorf("Write(%d) = (%d, %v) with output % x, want % x", tt.value, n, err, buf.Bytes(), tt.want)
		}
		if got, want := vlq.Append([]byte{0xff}, tt.value), append([]byte{0xff}, tt.want...); !bytes.Equal(got, want) {
			t.Errorf("Append(ff, %d) = % x, want % x", tt.value, got, want)
		}
	}
}

// limitedByteWriter accepts n bytes before returning errWriteLimit.
type limitedByteWriter struct{ n int }

var errWriteLimit = errors.New("write limit reached")

func (w *limitedByteWriter) WriteByte(byte) error {
	if w.n == 0 {
		return errWriteLimit
	}
	w.n--
	return nil
}

func TestWrite_Error(t *testing.T) {
	t.Parallel()
	for accepted := range 2 {
		n, err := vlq.Write(&limitedByteWriter{accepted}, uint(300))
		if err != errWriteLimit || n != accepted {
			t.Errorf("Write() with %d accepted bytes = (%d, %v), want (%d, %v)", accepted, n, err, accepted, errWriteLimit)
		}
	}
}
