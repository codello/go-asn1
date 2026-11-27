// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"testing"
	"testing/iotest"

	"codello.dev/asn1"
)

// testDataReader implements an [io.Reader] for testing the [Decoder] type. It
// reads data from a slice. The slice can contain values of types byte, int, and
// error. The Read method produces the provided bytes (or ints converted to
// bytes) and errors in the provided order.
type testDataReader struct {
	data []any
}

// Read implements [io.Reader] by producing bytes and errors from r.data.
func (r *testDataReader) Read(p []byte) (n int, err error) {
	for n < len(p) && len(r.data) > 0 && err == nil {
		switch v := r.data[0].(type) {
		case byte:
			p[n] = v
			n++
		case int:
			p[n] = byte(v)
			n++
		case error:
			err = v
		default:
			panic(fmt.Sprintf("invalid data value: %v", v))
		}
		r.data = r.data[1:]
	}
	if len(r.data) == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

// TestReadHeader tests the general reading behavior. Each test case consists of
// an input sequence, an output sequence and an expected offset.
//
//   - The input sequence is as slice of bytes (or integers) and errors. These
//     are the bytes and errors produced by the underlying reader of the [Decoder].
//   - The output sequence is a sequence of values of types [Header], []byte, and
//     error. These are the headers, values and errors produced by subsequent
//     [Decoder.ReadHeader] calls. A value of type []byte is processed together with
//     the [Header] that immediately precedes it.
//   - The expected offset is the expected [Decoder.InputOffset] after the output
//     sequence has been processed.
func TestDecoder_ReadHeader(t *testing.T) {
	t.Parallel()
	// noError can be used in the input array to assert the error of the previous operation
	var noError error
	// otherError can be used in the want array to match any non-nil, non-EOF, non-syntax error
	var otherError = errors.New("any error")
	// errTransient simulates a transient error
	var errTransient = errors.New("transient error")

	tt := map[string]struct {
		input  []any
		want   []any
		offset int64
	}{
		"SingleValue": {[]any{0x02, 0x01, 0x15},
			[]any{Header{asn1.TagInteger, false, 1}, []byte{0x15}, noError, io.EOF},
			3},
		"MultipleValues": {[]any{0x02, 0x01, 0x15, 0x02, 0x01, 0x03},
			[]any{Header{asn1.TagInteger, false, 1}, []byte{0x15}, Header{asn1.TagInteger, false, 1}, []byte{0x03}, noError, io.EOF},
			6},
		"EmptyConstructed": {[]any{0x30, 0x00},
			[]any{Header{asn1.TagSequence, true, 0}, EndOfContents, io.EOF},
			2},
		"EmptyConstructedIndefinite": {[]any{0x30, 0x80, 0x00, 0x00},
			[]any{Header{asn1.TagSequence, true, LengthIndefinite}, EndOfContents, io.EOF},
			4},
		"Constructed": {[]any{0x30, 0x03, 0x02, 0x01, 0x15},
			[]any{Header{asn1.TagSequence, true, 3}, Header{asn1.TagInteger, false, 1}, []byte{0x15}, EndOfContents, io.EOF},
			5},
		"ConstructedIndefinite": {[]any{0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00},
			[]any{Header{asn1.TagSequence, true, LengthIndefinite}, Header{asn1.TagInteger, false, 1}, []byte{0x15}, EndOfContents, io.EOF},
			7},
		"IndefiniteInDefinite": {[]any{0x30, 0x07, 0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00},
			[]any{Header{asn1.TagSequence, true, 7}, Header{asn1.TagSequence, true, LengthIndefinite}, Header{asn1.TagInteger, false, 1}, []byte{0x15}, EndOfContents, EndOfContents, io.EOF},
			9},
		"IndefiniteInDefiniteNoEnd": {[]any{0x30, 0x05, 0x30, 0x80, 0x02, 0x01, 0x15},
			[]any{Header{asn1.TagSequence, true, 5}, Header{asn1.TagSequence, true, LengthIndefinite}, Header{asn1.TagInteger, false, 1}, []byte{0x15}, noError, &SyntaxError{}},
			7},
		"Complex": {[]any{0x31, 14, 0x02, 0x01, 0x04, 0x01, 0x01, 0xFF, 0x16, 0x06, 77, 65, 71, 71, 73, 69},
			[]any{Header{asn1.TagSet, true, 14}, Header{asn1.TagInteger, false, 1}, []byte{0x04}, Header{asn1.TagBoolean, false, 1}, []byte{0xFF}, Header{asn1.TagIA5String, false, 6}, []byte("MAGGIE"), EndOfContents, io.EOF},
			16},

		// Unexpected/Invalid End-of-Contents
		"UnexpectedEOC": {[]any{0x30, 0x03, 0x00, 0x00, 0x00},
			[]any{Header{asn1.TagSequence, true, 3}, errUnexpectedEOC, errUnexpectedEOC},
			2},
		"InvalidEOC": {[]any{0x30, 0x80, 0x00, 0x01, 0x00},
			[]any{Header{asn1.TagSequence, true, LengthIndefinite}, errInvalidEOC, errInvalidEOC},
			2},

		// Testing Tag and Length Values
		"LargeTag": {[]any{0x1F, 0x84, 0x01, 0x00},
			[]any{Header{0x0201, false, 0}, []byte{}, noError, io.EOF},
			4},
		"NonMinimalTag": {[]any{0x1F, 0x80, 0x05, 0x00},
			[]any{&SyntaxError{}},
			0},
		"ShortTagInLongForm": {[]any{0x1F, 0x05, 0x00},
			[]any{&SyntaxError{}},
			0},
		"EndOfContentsInLongForm": {[]any{0x30, 0x80, 0x1F, 0x00, 0x00},
			[]any{Header{asn1.TagSequence, true, LengthIndefinite}, &SyntaxError{}},
			2},
		"ReservedLength": {[]any{0x04, 0xFF},
			[]any{&SyntaxError{}},
			0},
		"LargePaddedLength": {[]any{0x04, 0x84, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03},
			[]any{Header{asn1.TagOctetString, false, 3}, []byte{0x01, 0x02, 0x03}, noError, io.EOF},
			9},

		// Structural Errors
		"ChildExceedsParent": {[]any{0x30, 0x03, 0x02, 0x02, 0x15, 0x15},
			[]any{Header{asn1.TagSequence, true, 3}, &SyntaxError{}},
			2},

		// Reader Errors
		"TransientError": {[]any{0x30, errTransient, 0x04, 0x02, 0x81, errTransient, 0x01, 0x15},
			[]any{errTransient, Header{asn1.TagSequence, true, 4}, errTransient, Header{asn1.TagInteger, false, 1}, []byte{0x15}, EndOfContents, io.EOF},
			6},
		"MultipleTransientErrors": {[]any{errTransient, errTransient, 0x30, 0x03, errTransient, 0x02, 0x01, 0x15},
			[]any{errTransient, errTransient, Header{asn1.TagSequence, true, 3}, errTransient, Header{asn1.TagInteger, false, 1}, []byte{0x15}, EndOfContents, io.EOF, io.EOF},
			5},
		"TransientErrorLengthLeadingZeros": {[]any{0x04, 0x83, 0x00, 0x00, errTransient, 0x02, 0xAA, 0xBB},
			[]any{errTransient, Header{asn1.TagOctetString, false, 2}, []byte{0xAA, 0xBB}, noError, io.EOF},
			7},
		"UnexpectedEOF": {[]any{0x30, 0x03, 0x02, 0x01},
			[]any{Header{asn1.TagSequence, true, 3}, Header{asn1.TagInteger, false, 1}, []byte{}, io.ErrUnexpectedEOF},
			4},
	}
	for name, tc := range tt {
		isError := func(err any) bool {
			_, ok := err.(error)
			return ok
		}
		isBytes := func(bs any) bool {
			_, ok := bs.([]byte)
			return ok
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(&testDataReader{tc.input})
			var val *ValueReader
			var err error
			var got any
			for i := range tc.want {
				switch want := tc.want[i].(type) {
				case error:
					var op string
					if i > 0 && isBytes(tc.want[i-1]) {
						// expected error during last value read
						// err is already set
						op = "ValueReader.Read"
					} else {
						// expect error during next ReadHeader()
						got, _, err = d.ReadHeader()
						op = "d.ReadHeader"
					}

					if err == nil {
						t.Fatalf("%s(): got %q, wanted %q", op, got, want)
					}
					var ok bool
					if err == io.EOF {
						ok = want == io.EOF
					} else if errors.Is(err, want) {
						ok = true
					} else if _, isSyntax := errors.AsType[*SyntaxError](err); isSyntax {
						_, ok = errors.AsType[*SyntaxError](want)
					} else {
						ok = want == otherError
					}
					if !ok {
						t.Fatalf("%s(): got %q, wanted %q", op, err, want)
					}

					err = nil

				case Header:
					var h Header
					h, val, err = d.ReadHeader()
					if err != nil {
						t.Fatalf("d.ReadHeader(): returned an unexpected error %q, want %s", err, want)
					}
					if !reflect.DeepEqual(h, want) {
						t.Fatalf("d.ReadHeader() = %s, want %s", h, want)
					}

				case []byte:
					if val == nil {
						t.Fatalf("d.ReadHeader(): returned no value, wanted non-nil *ValueReader")
					}
					got, err = io.ReadAll(val)
					if i+1 >= len(tc.want) || !isError(tc.want[i+1]) {
						// no errors assertion given, implied no error
						if err != nil {
							t.Fatalf("ValueReader.Read() produced an unexpected error: %q", err)
						}
					}
					if !bytes.Equal(got.([]byte), want) {
						t.Fatalf("ValueReader.Read() = %q, want %q", got, want)
					}

				case nil:
					// nil can be used after []byte to assert following ReadHeader errors.

				default:
					t.Fatalf("unexpected type in test case: %T", tc.want[i])
				}
			}
			if d.InputOffset() != tc.offset {
				t.Errorf("d.InputOffset() = %d, want %d", d.InputOffset(), tc.offset)
			}
		})
	}
}

func TestDecoder_PeekHeader(t *testing.T) {
	t.Parallel()
	data := []byte{0x30, 0x07, 0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00}
	d := NewDecoder(bytes.NewReader(data))
	for i := 3; i >= 0; i-- {
		h, err := d.PeekHeader()
		if i == 0 {
			h, _, err = d.ReadHeader()
		}
		if err != nil {
			t.Fatalf("d.PeekHeader() [%d]: got %v, want nil", i, err)
		}
		if h != (Header{asn1.TagSequence, true, 7}) {
			t.Errorf("d.PeekHeader() [%d]: got %v, want %v", i, h, Header{asn1.TagSequence, true, 7})
		}
		if i > 0 && d.InputOffset() != 0 {
			t.Errorf("d.InputOffset() [%d] = %d, want 0", i, d.InputOffset())
		}
	}
	if d.InputOffset() != 2 {
		t.Errorf("d.InputOffset() = %d, want 2", d.InputOffset())
	}
}

func TestDecoder_PeekHeaderLastEmptyChild(t *testing.T) {
	t.Parallel()
	// The header of the last child fills its parent exactly.
	for name, data := range map[string][]byte{
		"Primitive":   {0x30, 0x02, 0x05, 0x00},
		"Constructed": {0x30, 0x02, 0x30, 0x00},
		"LongForm":    {0x30, 0x03, 0x04, 0x81, 0x00},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(data))
			if _, _, err := d.ReadHeader(); err != nil {
				t.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
			}
			want, err := d.PeekHeader()
			if err != nil {
				t.Fatalf("d.PeekHeader() returned an unexpected error: %q", err)
			}
			if h, _, err := d.ReadHeader(); err != nil || h != want {
				t.Fatalf("d.ReadHeader() = (%v, %v), want (%v, nil)", h, err, want)
			}
			if d.InputOffset() != int64(len(data)) {
				t.Errorf("d.InputOffset() = %d, want %d", d.InputOffset(), len(data))
			}
		})
	}
}

func TestDecoder_Skip(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		input  []byte
		read   int
		err    error
		offset int64
	}{
		"Primitive": {[]byte{0x02, 0x01, 0x15},
			1, nil, 3},
		"Constructed": {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x16},
			1, nil, 8},
		"Indefinite": {[]byte{0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00},
			1, nil, 7},

		"InnerPrimitive": {[]byte{0x30, 0x03, 0x02, 0x01, 0x15, 0x02, 0x01, 0x16},
			2, nil, 5},

		"UnexpectedEOC": {[]byte{0x30, 0x08, 0x02, 0x01, 0x15, 0x00, 0x00, 0x02, 0x01, 0x16},
			1, errUnexpectedEOC, 5},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(tc.input))
			for range tc.read {
				_, _, err := d.ReadHeader()
				if err != nil {
					t.Fatalf("d.ReadHeader() returned an unexpected error: %s", err)
				}
			}
			err := d.Skip()
			if !errors.Is(err, tc.err) {
				t.Errorf("d.Skip() produced an unexpected error: %s, expected %s", err, tc.err)
			}
			if d.InputOffset() != tc.offset {
				t.Errorf("d.InputOffset() = %d, want %d", d.InputOffset(), tc.offset)
			}
		})
	}
}

func TestDecoder_Stack(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		input  []byte
		want   Header
		depth  int
		offset int64
	}{
		"Root": {[]byte{},
			Header{0, true, LengthIndefinite}, 0, 0},
		"RootAfterValue": {[]byte{0x02, 0x01, 0x15},
			Header{0, true, LengthIndefinite}, 0, 3},
		"SingleValue": {[]byte{0x02, 0x01},
			Header{asn1.TagInteger, false, 1}, 1, 2},
		"NestedConstructed": {[]byte{0x30, 0x05, 0x30, 0x03, 0x24, 0x01},
			Header{asn1.TagOctetString, true, 1}, 3, 6},
		"InvalidLength": {[]byte{0x30, 0x05, 0x04, 0x80, 0x01, 0x00, 0x00},
			Header{asn1.TagSequence, true, 5}, 1, 2},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(tc.input))
			var err error
			var val *ValueReader
			for err == nil {
				_, val, err = d.ReadHeader()
				if err == nil && val != nil {
					_, err = val.Discard(val.Len())
				}
			}
			if d.StackDepth() != tc.depth {
				t.Errorf("d.StackDepth() = %d, want %d", d.StackDepth(), tc.depth)
			}
			if h, _ := d.StackIndex(d.StackDepth()); h != tc.want {
				t.Errorf("d.StackIndex(...) = %s, want %s", h, tc.want)
			}
			if d.InputOffset() != tc.offset {
				t.Errorf("d.InputOffset() = %d, want %d", d.InputOffset(), tc.offset)
			}
		})
	}
}

func TestValueReader_ReadOrDiscard(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		input   []byte
		consume func(*ValueReader) error
		wantErr bool // from the next ReadHeader
	}{
		"ReadAll": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *ValueReader) error {
			_, err := io.ReadAll(v)
			return err
		}, false},
		"ReadByte": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *ValueReader) error {
			_, err := v.ReadByte()
			if err == nil {
				_, err = v.ReadByte()
			}
			return err
		}, false},
		"Discard": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *ValueReader) error {
			_, err := v.Discard(2)
			return err
		}, false},
		"PartialReadDiscard": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *ValueReader) error {
			if _, err := v.ReadByte(); err != nil {
				return err
			}
			_, err := v.Discard(v.Len())
			return err
		}, false},
		"EmptyValue": {[]byte{0x04, 0x00, 0x02, 0x01, 0x15}, func(*ValueReader) error {
			return nil
		}, false},
		"PartialRead": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *ValueReader) error {
			_, err := v.ReadByte()
			return err
		}, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(tc.input))
			_, val, err := d.ReadHeader()
			if err != nil {
				t.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
			}
			if err = tc.consume(val); err != nil {
				t.Fatalf("consuming the value returned an unexpected error: %q", err)
			}
			h, _, err := d.ReadHeader()
			if tc.wantErr {
				if err == nil {
					t.Errorf("d.ReadHeader() = %s, want error", h)
				}
				return
			}
			if err != nil {
				t.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
			}
			if want := (Header{asn1.TagInteger, false, 1}); h != want {
				t.Errorf("d.ReadHeader() = %s, want %s", h, want)
			}
		})
	}
}

func TestValueReader_DecoderState(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		input  []byte
		depth  int   // stack depth of the primitive value
		offset int64 // data value offset of the primitive value
	}{
		"TopLevel":      {[]byte{0x04, 0x02, 0xAA, 0xBB}, 1, 0},
		"Nested":        {[]byte{0x30, 0x04, 0x04, 0x02, 0xAA, 0xBB}, 2, 2},
		"EmptyTopLevel": {[]byte{0x04, 0x00}, 1, 0},
		"EmptyNested":   {[]byte{0x30, 0x02, 0x04, 0x00}, 2, 2},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(tc.input))
			var val *ValueReader
			var err error
			for val == nil && err == nil {
				_, val, err = d.ReadHeader()
			}
			if err != nil {
				t.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
			}
			check := func(when string) {
				t.Helper()
				if d.StackDepth() != tc.depth {
					t.Errorf("%s: d.StackDepth() = %d, want %d", when, d.StackDepth(), tc.depth)
				}
				if d.DataValueOffset() != tc.offset {
					t.Errorf("%s: d.DataValueOffset() = %d, want %d", when, d.DataValueOffset(), tc.offset)
				}
			}
			check("after ReadHeader")
			if _, err = io.ReadAll(val); err != nil {
				t.Fatalf("reading the value returned an unexpected error: %q", err)
			}
			check("after reading all bytes")
		})
	}
}

func TestDecoder_ReadRawValue(t *testing.T) {
	t.Parallel()
	// next is a value after the value under test.
	next := []byte{0x02, 0x01, 0x15}
	tests := map[string][]byte{
		"Primitive":             {0x04, 0x02, 0xAA, 0xBB},
		"EmptyPrimitive":        {0x04, 0x00},
		"LengthLeadingZeros":    {0x04, 0x83, 0x00, 0x00, 0x02, 0xAA, 0xBB},
		"Constructed":           {0x30, 0x06, 0x02, 0x01, 0x15, 0x04, 0x01, 0xAA},
		"EmptyConstructed":      {0x30, 0x00},
		"ConstructedIndefinite": {0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00},
		"Nested": {0x30, 0x80, 0x30, 0x80, 0x04, 0x81, 0x01, 0xAA, 0x00, 0x00,
			0x30, 0x02, 0x05, 0x00, 0x00, 0x00},
	}
	consumers := map[string]func(*RawReader) ([]byte, error){
		"ReadAll": func(r *RawReader) ([]byte, error) {
			return io.ReadAll(r)
		},
		"ReadByte": func(r *RawReader) ([]byte, error) {
			var got []byte
			for {
				b, err := r.ReadByte()
				if err == io.EOF {
					return got, nil
				} else if err != nil {
					return got, err
				}
				got = append(got, b)
			}
		},
		"Discard": func(r *RawReader) ([]byte, error) {
			for {
				if _, err := r.Discard(1); err == io.EOF {
					return nil, nil
				} else if err != nil {
					return nil, err
				}
			}
		},
	}
	for name, data := range tests {
		for cName, consume := range consumers {
			t.Run(name+"/"+cName, func(t *testing.T) {
				t.Parallel()
				d := NewDecoder(bytes.NewReader(append(bytes.Clone(data), next...)))
				_, r, err := d.ReadRawValue()
				if err != nil {
					t.Fatalf("d.ReadRawValue() returned an unexpected error: %q", err)
				}
				got, err := consume(r)
				if err != nil {
					t.Fatalf("reading the value returned an unexpected error: %q", err)
				}
				if cName != "Discard" && !bytes.Equal(got, data) {
					t.Errorf("value = % X, want % X", got, data)
				}
				h, _, err := d.ReadHeader()
				if err != nil {
					t.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
				}
				if want := (Header{asn1.TagInteger, false, 1}); h != want {
					t.Errorf("d.ReadHeader() = %s, want %s", h, want)
				}
			})
		}
	}
}

func TestDecoder_ReadRawValue_Nested(t *testing.T) {
	t.Parallel()
	data := []byte{0x30, 0x80, 0x02, 0x01, 0x15, 0x04, 0x01, 0xAA, 0x00, 0x00}
	d := NewDecoder(bytes.NewReader(data))
	if _, _, err := d.ReadHeader(); err != nil {
		t.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
	}
	for _, want := range []struct {
		h    Header
		data []byte
	}{{Header{asn1.TagInteger, false, 1}, data[2:5]}, {Header{asn1.TagOctetString, false, 1}, data[5:8]}} {
		h, r, err := d.ReadRawValue()
		if err != nil {
			t.Fatalf("d.ReadRawValue() returned an unexpected error: %q", err)
		}
		if h != want.h {
			t.Errorf("d.ReadRawValue() = %s, want %s", h, want.h)
		}
		if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, want.data) {
			t.Errorf("value = % X, %v, want % X, nil", got, err, want.data)
		}
	}
	if _, r, err := d.ReadRawValue(); err == nil {
		t.Errorf("d.ReadRawValue() = %v, want error at end-of-contents", r)
	}
}

func TestDecoder_ReadRawValue_NotReadCompletely(t *testing.T) {
	t.Parallel()
	d := NewDecoder(bytes.NewReader([]byte{0x30, 0x03, 0x02, 0x01, 0x15, 0x02, 0x01, 0x15}))
	_, r, err := d.ReadRawValue()
	if err != nil {
		t.Fatalf("d.ReadRawValue() returned an unexpected error: %q", err)
	}
	if _, err = r.Discard(3); err != nil {
		t.Fatalf("r.Discard(3) returned an unexpected error: %q", err)
	}
	if h, _, err := d.ReadHeader(); err == nil {
		t.Errorf("d.ReadHeader() = %s, want error", h)
	}
}

func TestDecoder_ReadRawValue_InvalidStructure(t *testing.T) {
	t.Parallel()
	// the nested value exceeds its parent
	d := NewDecoder(bytes.NewReader([]byte{0x30, 0x03, 0x04, 0x05, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}))
	_, r, err := d.ReadRawValue()
	if err != nil {
		t.Fatalf("d.ReadRawValue() returned an unexpected error: %q", err)
	}
	if got, err := io.ReadAll(r); err == nil {
		t.Errorf("io.ReadAll(r) = % X, want error", got)
	}
}

func TestDecoder_ReadRawValue_TransientError(t *testing.T) {
	t.Parallel()
	errTransient := errors.New("transient error")
	want := []byte{0x30, 0x80, 0x04, 0x82, 0x00, 0x01, 0xAA, 0x00, 0x00}
	d := NewDecoder(&testDataReader{[]any{0x30, errTransient, 0x80, 0x04, 0x82, 0x00, errTransient, 0x01, 0xAA, 0x00, errTransient, 0x00}})
	if _, _, err := d.ReadRawValue(); !errors.Is(err, errTransient) {
		t.Fatalf("d.ReadRawValue() error = %v, want %v", err, errTransient)
	}
	_, r, err := d.ReadRawValue()
	if err != nil {
		t.Fatalf("d.ReadRawValue() returned an unexpected error: %q", err)
	}
	var got []byte
	for b, err := r.ReadByte(); err != io.EOF; b, err = r.ReadByte() {
		switch {
		case errors.Is(err, errTransient):
			continue
		case err != nil:
			t.Fatalf("r.ReadByte() returned an unexpected error: %q", err)
		}
		got = append(got, b)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("value = % X, want % X", got, want)
	}
}

func TestRawReader_Progress(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data       []byte
		indefinite bool
	}{
		"Primitive":            {[]byte{0x04, 0x02, 0xAA, 0xBB}, false},
		"EmptyPrimitive":       {[]byte{0x04, 0x00}, false},
		"LengthLeadingZeros":   {[]byte{0x04, 0x83, 0x00, 0x00, 0x02, 0xAA, 0xBB}, false},
		"IndefiniteInDefinite": {[]byte{0x30, 0x07, 0x30, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00}, false},
		"Indefinite":           {[]byte{0x30, 0x80, 0x30, 0x02, 0x05, 0x00, 0x00, 0x00}, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// a value after the value under test
			d := NewDecoder(bytes.NewReader(append(bytes.Clone(tc.data), 0x02, 0x01, 0x15)))
			_, r, err := d.ReadRawValue()
			if err != nil {
				t.Fatalf("d.ReadRawValue() returned an unexpected error: %q", err)
			}
			for i := 0; ; i++ {
				want := len(tc.data) - i
				if tc.indefinite {
					want = LengthIndefinite
				}
				if got := r.Len(); got != want {
					t.Errorf("r.Len() after %d bytes = %d, want %d", i, got, want)
				}
				if got := d.InputOffset(); got != int64(i) {
					t.Errorf("d.InputOffset() after %d bytes = %d, want %d", i, got, i)
				}
				if _, err = r.ReadByte(); err == io.EOF {
					break
				} else if err != nil {
					t.Fatalf("r.ReadByte() returned an unexpected error: %q", err)
				}
			}
		})
	}
}

func TestValueReader_Discard_UnexpectedEOF(t *testing.T) {
	t.Parallel()
	data := []byte{0x04, 0x03, 0xAA}
	readers := map[string]func() io.Reader{
		"ByteReader": func() io.Reader { return bytes.NewReader(data) },
		"Reader":     func() io.Reader { return io.MultiReader(bytes.NewReader(data)) },
	}
	for name, newReader := range readers {
		for _, n := range []int{2, 3, 5} {
			t.Run(fmt.Sprintf("%s/%d", name, n), func(t *testing.T) {
				t.Parallel()
				_, val, err := NewDecoder(newReader()).ReadHeader()
				if err != nil {
					t.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
				}
				if _, err = val.Discard(n); err != io.ErrUnexpectedEOF {
					t.Errorf("val.Discard(%d) error = %v, want %v", n, err, io.ErrUnexpectedEOF)
				}
			})
		}
	}
}

func TestDecoder_StackIndexCount(t *testing.T) {
	t.Parallel()
	// SEQUENCE { INTEGER, SEQUENCE {}, INTEGER }, INTEGER
	d := NewDecoder(bytes.NewReader([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x30, 0x00, 0x02, 0x01, 0x02, 0x00, 0x00, 0x02, 0x01, 0x03}))
	// want holds the counts of all stack levels after each ReadHeader call.
	want := [][]int{{1, 0}, {1, 1}, {1, 2, 0}, {1, 2}, {1, 3}, {1}, {2}}
	for i, w := range want {
		_, val, err := d.ReadHeader()
		if err != nil {
			t.Fatalf("d.ReadHeader() [%d] returned an unexpected error: %q", i, err)
		}
		if val != nil {
			if _, err = val.Discard(val.Len()); err != nil {
				t.Fatalf("val.Discard() [%d] returned an unexpected error: %q", i, err)
			}
		}
		got := make([]int, d.StackDepth()+1)
		for j := range got {
			_, got[j] = d.StackIndex(j)
		}
		if val != nil {
			// a primitive value is on the stack until the next call to ReadHeader
			got = got[:len(got)-1]
		}
		if !reflect.DeepEqual(got, w) {
			t.Errorf("counts after ReadHeader() [%d] = %v, want %v", i, got, w)
		}
	}
}

func TestValueReader_Header(t *testing.T) {
	t.Parallel()
	// a primitive value within a constructed value, followed by a primitive top-level value
	d := NewDecoder(bytes.NewReader([]byte{0x30, 0x04, 0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}))
	for i := range 4 {
		h, val, err := d.ReadHeader()
		if err != nil {
			t.Fatalf("d.ReadHeader() [%d] returned an unexpected error: %q", i, err)
		}
		if val == nil {
			continue
		}
		if _, err = val.ReadByte(); err != nil {
			t.Fatalf("val.ReadByte() [%d] returned an unexpected error: %q", i, err)
		}
		if got := val.Header(); got != h {
			t.Errorf("val.Header() [%d] = %s, want %s", i, got, h)
		}
		if _, err = val.Discard(val.Len()); err != nil {
			t.Fatalf("val.Discard() [%d] returned an unexpected error: %q", i, err)
		}
	}
}

func TestDecoder_UnexpectedEOF(t *testing.T) {
	t.Parallel()
	// If the input ends early, the error is io.ErrUnexpectedEOF and not a
	// SyntaxError: the missing data might have been valid.
	tests := map[string][]byte{
		"TruncatedHeader":         {0x30},
		"TruncatedLongFormTag":    {0x1F, 0x81},
		"TruncatedLength":         {0x04, 0x82, 0x01},
		"TruncatedChildHeader":    {0x30, 0x80, 0x02},
		"MissingEndOfContents":    {0x30, 0x80, 0x02, 0x01, 0x15},
		"TruncatedEndOfContents":  {0x30, 0x80, 0x02, 0x01, 0x15, 0x00},
		"TruncatedDefiniteParent": {0x30, 0x06, 0x02, 0x01, 0x15},
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(data))
			var err error
			for err == nil {
				var val *ValueReader
				if _, val, err = d.ReadHeader(); err == nil && val != nil {
					_, err = val.Discard(val.Len())
				}
			}
			if err != io.ErrUnexpectedEOF {
				t.Errorf("error = %v, want %v", err, io.ErrUnexpectedEOF)
			}
		})
	}
}

func TestDecoder_ResetClearsReadError(t *testing.T) {
	t.Parallel()
	// The reader returns the last bytes together with io.EOF. The decoder
	// buffers both, but its user stops before the error is returned.
	d := NewDecoder(iotest.DataErrReader(bytes.NewReader([]byte{0x04, 0x02, 0x00, 0x05})))
	_, r, err := d.ReadHeader()
	if err != nil {
		t.Fatalf("d.ReadHeader() returned an unexpected error: %q", err)
	}
	if _, err = r.ReadByte(); err != nil {
		t.Fatalf("r.ReadByte() returned an unexpected error: %q", err)
	}
	d.Reset(iotest.DataErrReader(bytes.NewReader([]byte{0x02, 0x01, 0x07})))
	if h, _, err := d.ReadHeader(); err != nil {
		t.Errorf("d.ReadHeader() after Reset = (%v, %v), want no error", h, err)
	}
}

func TestDecoder_LongTagAllocs(t *testing.T) { //nolint:paralleltest // testing.AllocsPerRun panics in a parallel test.
	data := []byte{0x1F, 0x81, 0x00, 0x00} // [UNIVERSAL 128], empty
	br := bytes.NewReader(data)
	d := NewDecoder(br)
	allocs := testing.AllocsPerRun(100, func() {
		br.Reset(data)
		d.Reset(br)
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("ReadHeader with a long-form tag allocates %v times, want 0", allocs)
	}
}

func TestValueReader_AppendTo(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data    []byte
		dst     []byte
		want    []byte
		wantErr error
	}{
		"Empty":     {[]byte{0x04, 0x00}, nil, nil, nil},
		"Simple":    {[]byte{0x04, 0x03, 1, 2, 3}, nil, []byte{1, 2, 3}, nil},
		"Append":    {[]byte{0x04, 0x02, 3, 4}, []byte{1, 2}, []byte{1, 2, 3, 4}, nil},
		"Large":     {append([]byte{0x04, 0x82, 0x08, 0x00}, bytes.Repeat([]byte{7}, 2048)...), nil, bytes.Repeat([]byte{7}, 2048), nil},
		"Truncated": {[]byte{0x04, 0x05, 1, 2}, nil, []byte{1, 2}, io.ErrUnexpectedEOF},
		// The length in the header is 2^40. Only the bytes in the input
		// allocate memory.
		"WrongLength": {[]byte{0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 1}, nil, []byte{1}, io.ErrUnexpectedEOF},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(tt.data))
			_, v, err := d.ReadHeader()
			if err != nil {
				t.Fatalf("ReadHeader() returned an unexpected error: %v", err)
			}
			got, err := v.AppendTo(tt.dst)
			if !errors.Is(err, tt.wantErr) || !bytes.Equal(got, tt.want) {
				t.Errorf("AppendTo() = (% X, %v), want (% X, %v)", got, err, tt.want, tt.wantErr)
			}
			if cap(got) > max(2*len(got), 512) {
				t.Errorf("AppendTo() allocated %d bytes for %d bytes", cap(got), len(got))
			}
		})
	}
}

func TestRawReader_AppendTo(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data    []byte
		dst     []byte
		want    []byte
		wantErr error
	}{
		"Primitive":   {[]byte{0x04, 0x03, 1, 2, 3}, nil, []byte{0x04, 0x03, 1, 2, 3}, nil},
		"Append":      {[]byte{0x04, 0x01, 3}, []byte{1, 2}, []byte{1, 2, 0x04, 0x01, 3}, nil},
		"Constructed": {[]byte{0x30, 0x03, 0x02, 0x01, 5}, nil, []byte{0x30, 0x03, 0x02, 0x01, 5}, nil},
		"Indefinite":  {[]byte{0x30, 0x80, 0x02, 0x01, 5, 0x00, 0x00}, nil, []byte{0x30, 0x80, 0x02, 0x01, 5, 0x00, 0x00}, nil},
		"Large":       {append([]byte{0x04, 0x82, 0x08, 0x00}, bytes.Repeat([]byte{7}, 2048)...), nil, append([]byte{0x04, 0x82, 0x08, 0x00}, bytes.Repeat([]byte{7}, 2048)...), nil},
		"Truncated":   {[]byte{0x04, 0x05, 1, 2}, nil, []byte{0x04, 0x05, 1, 2}, io.ErrUnexpectedEOF},
		// The length in the header is 2^40. Only the bytes in the input
		// allocate memory.
		"WrongLength": {[]byte{0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 1}, nil, []byte{0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 1}, io.ErrUnexpectedEOF},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(tt.data))
			_, r, err := d.ReadRawValue()
			if err != nil {
				t.Fatalf("ReadRawValue() returned an unexpected error: %v", err)
			}
			got, err := r.AppendTo(tt.dst)
			if !errors.Is(err, tt.wantErr) || !bytes.Equal(got, tt.want) {
				t.Errorf("AppendTo() = (% X, %v), want (% X, %v)", got, err, tt.want, tt.wantErr)
			}
			if _, _, err := d.ReadHeader(); tt.wantErr == nil && err != io.EOF {
				t.Errorf("ReadHeader() after AppendTo() error = %v, want %v", err, io.EOF)
			}
			if cap(got) > max(2*len(got), 512) {
				t.Errorf("AppendTo() allocated %d bytes for %d bytes", cap(got), len(got))
			}
		})
	}
}

// chunkReader returns at most n bytes per Read. It does not implement
// io.ByteReader, so the Decoder uses its own buffer.
type chunkReader struct {
	r io.Reader
	n int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	return r.r.Read(p[:min(len(p), r.n)])
}

func TestDecoder_NoReadAhead(t *testing.T) {
	t.Parallel()
	// A definite-length SEQUENCE with a nested SEQUENCE, followed by other data.
	value := []byte{0x30, 0x08, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00}
	r := bytes.NewReader(slices.Concat(value, []byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F}))
	d := NewDecoder(&chunkReader{r, 6})
	for {
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatalf("d.ReadHeader() returned an unexpected error: %s", err)
		}
		if d.StackDepth() == 0 {
			break
		}
	}
	if read := int(r.Size()) - r.Len(); read != len(value) {
		t.Errorf("d read %d bytes from r, want %d", read, len(value))
	}
}

func TestDecoder_SkipRawValue(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data []byte // the raw value
		read int    // number of bytes read before Skip
	}{
		"Primitive":            {[]byte{0x04, 0x02, 0xAA, 0xBB}, 0},
		"PrimitivePartial":     {[]byte{0x04, 0x02, 0xAA, 0xBB}, 3},
		"Constructed":          {[]byte{0x30, 0x06, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00}, 0},
		"ConstructedPartial":   {[]byte{0x30, 0x06, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00}, 5},
		"IndefinitePartial":    {[]byte{0x30, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00}, 4},
		"ConstructedCompleted": {[]byte{0x30, 0x02, 0x05, 0x00}, 4},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(slices.Concat(tt.data, []byte{0x05, 0x00})))
			_, r, err := d.ReadRawValue()
			if err != nil {
				t.Fatalf("d.ReadRawValue() returned an unexpected error: %s", err)
			}
			if _, err = io.ReadFull(r, make([]byte, tt.read)); err != nil {
				t.Fatalf("io.ReadFull(r) returned an unexpected error: %s", err)
			}
			if err = d.Skip(); err != nil {
				t.Fatalf("d.Skip() returned an unexpected error: %s", err)
			}
			if _, err = r.ReadByte(); err != io.EOF {
				t.Errorf("r.ReadByte() after d.Skip() = %v, want %v", err, io.EOF)
			}
			if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("d.ReadHeader() = %s, %v, want %s", h, err, asn1.TagNull)
			}
		})
	}
}

func TestDecoder_SkipInvalidatesReaders(t *testing.T) {
	t.Parallel()
	d := NewDecoder(bytes.NewReader([]byte{0x04, 0x02, 0xAA, 0xBB, 0x05, 0x00}))
	_, val, err := d.ReadHeader()
	if err != nil {
		t.Fatalf("d.ReadHeader() returned an unexpected error: %s", err)
	}
	if err = d.Skip(); err != nil {
		t.Fatalf("d.Skip() returned an unexpected error: %s", err)
	}
	if _, err = val.ReadByte(); err != io.EOF {
		t.Errorf("val.ReadByte() after d.Skip() = %v, want %v", err, io.EOF)
	}
	if val.Len() != 0 {
		t.Errorf("val.Len() after d.Skip() = %d, want 0", val.Len())
	}
}

func TestDecoder_SkipRetry(t *testing.T) {
	t.Parallel()
	errTransient := errors.New("transient error")
	tests := map[string]struct {
		input []any
		raw   bool // use ReadRawValue instead of ReadHeader
		read  int  // number of bytes read before Skip
	}{
		// The error occurs in the nested SEQUENCE.
		"RawValue":   {[]any{0x30, 0x06, 0x30, 0x02, errTransient, 0x05, 0x00, 0x05, 0x00}, true, 0},
		"RawPartial": {[]any{0x30, 0x06, 0x30, 0x02, 0x05, errTransient, 0x00, 0x05, 0x00}, true, 3},
		"Primitive":  {[]any{0x04, 0x03, 0xAA, errTransient, 0xBB, 0xCC}, false, 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(&testDataReader{append(tt.input, 0x05, 0x00)})
			var err error
			var r *RawReader
			if tt.raw {
				if _, r, err = d.ReadRawValue(); err == nil {
					_, err = io.ReadFull(r, make([]byte, tt.read))
				}
			} else {
				_, _, err = d.ReadHeader()
			}
			if err != nil {
				t.Fatalf("reading the data value returned an unexpected error: %s", err)
			}
			if err = d.Skip(); !errors.Is(err, errTransient) {
				t.Fatalf("d.Skip() = %v, want %v", err, errTransient)
			}
			// The RawReader describes the unread bytes of the raw value (8 bytes).
			if r != nil && d.InputOffset()+int64(r.Len()) != 8 {
				t.Errorf("after the error: d.InputOffset() = %d, r.Len() = %d, want a sum of 8", d.InputOffset(), r.Len())
			}
			if err = d.Skip(); err != nil {
				t.Fatalf("d.Skip() after the error returned an unexpected error: %s", err)
			}
			if d.StackDepth() != 0 {
				t.Errorf("d.StackDepth() after d.Skip() = %d, want 0", d.StackDepth())
			}
			if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("d.ReadHeader() = %s, %v, want %s", h, err, asn1.TagNull)
			}
		})
	}
}
