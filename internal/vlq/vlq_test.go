// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vlq_test

import (
	"bytes"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"testing"

	"codello.dev/asn1/internal/vlq"
)

type readTestCase[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64] struct {
	data       []byte
	extraBytes int
	want       T
	wantErr    error
}

func runReadTests[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](
	t *testing.T,
	read func(io.ByteReader) (T, error),
	tests map[string]readTestCase[T],
) {
	t.Helper()
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := bytes.NewReader(tc.data)
			got, err := read(r)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("read(%# x) error = %v, want %v", tc.data, err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if got != tc.want {
				t.Errorf("read(%# x) = %v, want %v", tc.data, got, tc.want)
			}
			if r.Len() != tc.extraBytes {
				t.Errorf("read(%# x) left %d bytes, want %d", tc.data, r.Len(), tc.extraBytes)
			}
		})
	}
}

type writeTestCase[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64] struct {
	value T
	want  []byte
}

func runWriteTests[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](t *testing.T, tests []writeTestCase[T]) {
	t.Helper()
	for _, tc := range tests {
		t.Run(strconv.FormatUint(uint64(tc.value), 10), func(t *testing.T) {
			t.Parallel()
			if got := vlq.Size(tc.value); got != len(tc.want) {
				t.Errorf("Size(%d) = %d, want %d", tc.value, got, len(tc.want))
			}
			var buf bytes.Buffer
			n, err := vlq.Write(&buf, tc.value)
			if err != nil {
				t.Fatalf("Write(%d) error = %v", tc.value, err)
			}
			if n != len(tc.want) || !slices.Equal(buf.Bytes(), tc.want) {
				t.Errorf("Write(%d) = (%d, %# x), want (%d, %# x)", tc.value, n, buf.Bytes(), len(tc.want), tc.want)
			}
			if got := vlq.Append([]byte{0xFF}, tc.value); !slices.Equal(got[1:], tc.want) || got[0] != 0xFF {
				t.Errorf("Append(0xFF, %d) = %# x, want 0xff %# x", tc.value, got, tc.want)
			}
		})
	}
}

func TestRead(t *testing.T) {
	t.Parallel()
	runReadTests(t, vlq.Read[uint64], map[string]readTestCase[uint64]{
		"Zero":          {data: []byte{0x00}, want: 0},
		"SingleByteMax": {data: []byte{0x7f}, want: 127},
		"TwoBytesMin":   {data: []byte{0x81, 0x00}, want: 128},
		"MultiByte":     {data: []byte{0x85, 0x01, 0x00}, extraBytes: 1, want: 641},
		"LeadingZeros":  {data: []byte{0x80, 0x80, 0x85, 0x01}, want: 641},
		"MaxUint64":     {data: []byte{0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, want: math.MaxUint64},
		"EOF":           {data: nil, wantErr: io.EOF},
		"UnexpectedEOF": {data: []byte{0x81, 0x80}, wantErr: io.ErrUnexpectedEOF},
		"Overflow":      {data: []byte{0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}, wantErr: vlq.ErrOverflow},
	})
}

func TestRead_Uint8(t *testing.T) {
	t.Parallel()
	runReadTests(t, vlq.Read[uint8], map[string]readTestCase[uint8]{
		"SingleByte": {data: []byte{0x05}, want: 5},
		"MaxUint8":   {data: []byte{0x81, 0x7f}, want: math.MaxUint8},
		"Overflow":   {data: []byte{0x82, 0x00}, wantErr: vlq.ErrOverflow},
	})
}

func TestReadMinimal(t *testing.T) {
	t.Parallel()
	runReadTests(t, vlq.ReadMinimal[uint64], map[string]readTestCase[uint64]{
		"Zero":       {data: []byte{0x00}, want: 0},
		"MultiByte":  {data: []byte{0x85, 0x01}, want: 641},
		"NonMinimal": {data: []byte{0x80, 0x85, 0x01}, wantErr: vlq.ErrNotMinimal},
	})
}

func TestWrite(t *testing.T) {
	t.Parallel()
	runWriteTests(t, []writeTestCase[uint64]{
		{0, []byte{0x00}},
		{127, []byte{0x7f}},
		{128, []byte{0x81, 0x00}},
		{641, []byte{0x85, 0x01}},
		{math.MaxUint64, []byte{0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}},
	})
}

func TestWrite_Uint8(t *testing.T) {
	t.Parallel()
	runWriteTests(t, []writeTestCase[uint8]{
		{0, []byte{0x00}},
		{200, []byte{0x81, 0x48}},
		{math.MaxUint8, []byte{0x81, 0x7f}},
	})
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
