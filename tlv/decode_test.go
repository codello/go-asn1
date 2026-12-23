// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"
	"testing/iotest"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func TestDecoder_ReadHeader(t *testing.T) {
	t.Parallel()
	var noError error
	errTransient := errors.New("transient error")

	tt := map[string]struct {
		input  []any
		want   []any
		offset int64
	}{
		"SingleValue": {
			[]any{0x02, 0x01, 0x15},
			[]any{tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}, noError, io.EOF},
			3,
		},
		"MultipleValues": {
			[]any{0x02, 0x01, 0x15, 0x02, 0x01, 0x03},
			[]any{tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x03}, noError, io.EOF},
			6,
		},
		"EmptyConstructed": {
			[]any{0x30, 0x00},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true}, tlv.EndOfContents, io.EOF},
			2,
		},
		"EmptyConstructedIndefinite": {
			[]any{0x30, 0x80, 0x00, 0x00},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, tlv.EndOfContents, io.EOF},
			4,
		},
		"Constructed": {
			[]any{0x30, 0x03, 0x02, 0x01, 0x15},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}, tlv.EndOfContents, io.EOF},
			5,
		},
		"ConstructedIndefinite": {
			[]any{0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}, tlv.EndOfContents, io.EOF},
			7,
		},
		"IndefiniteInDefinite": {
			[]any{0x30, 0x07, 0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 7}, tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}, tlv.EndOfContents, tlv.EndOfContents, io.EOF},
			9,
		},
		"IndefiniteInDefiniteNoEnd": {
			[]any{0x30, 0x05, 0x30, 0x80, 0x02, 0x01, 0x15},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 5}, tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}, noError, &tlv.SyntaxError{}},
			7,
		},
		"Complex": {
			[]any{0x31, 14, 0x02, 0x01, 0x04, 0x01, 0x01, 0xFF, 0x16, 0x06, 'M', 'A', 'G', 'G', 'I', 'E'},
			[]any{tlv.Header{Tag: asn1.TagSet, Constructed: true, Length: 14}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x04}, tlv.Header{Tag: asn1.TagBoolean, Length: 1}, []byte{0xFF}, tlv.Header{Tag: asn1.TagIA5String, Length: 6}, []byte("MAGGIE"), tlv.EndOfContents, io.EOF},
			16,
		},
		"UnexpectedEOC": {
			[]any{0x30, 0x03, 0x00, 0x00, 0x00},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}, &tlv.SyntaxError{}, &tlv.SyntaxError{}},
			2,
		},
		"InvalidEOC": {
			[]any{0x30, 0x80, 0x00, 0x01, 0x00},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, &tlv.SyntaxError{}, &tlv.SyntaxError{}},
			2,
		},
		"LargeTag": {
			[]any{0x1F, 0x84, 0x01, 0x00},
			[]any{tlv.Header{Tag: 0x0201}, []byte{}, noError, io.EOF},
			4,
		},
		"NonMinimalTag":           {[]any{0x1F, 0x80, 0x05, 0x00}, []any{&tlv.SyntaxError{}}, 0},
		"ShortTagInLongForm":      {[]any{0x1F, 0x05, 0x00}, []any{&tlv.SyntaxError{}}, 0},
		"EndOfContentsInLongForm": {[]any{0x30, 0x80, 0x1F, 0x00, 0x00}, []any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, &tlv.SyntaxError{}}, 2},
		"ReservedLength":          {[]any{0x04, 0xFF}, []any{&tlv.SyntaxError{}}, 0},
		"LargePaddedLength": {
			[]any{0x04, 0x84, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03},
			[]any{tlv.Header{Tag: asn1.TagOctetString, Length: 3}, []byte{0x01, 0x02, 0x03}, noError, io.EOF},
			9,
		},
		"ChildExceedsParent": {
			[]any{0x30, 0x03, 0x02, 0x02, 0x15, 0x15},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}, &tlv.SyntaxError{}},
			2,
		},
		"TransientError": {
			[]any{0x30, errTransient, 0x04, 0x02, 0x81, errTransient, 0x01, 0x15},
			[]any{errTransient, tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 4}, errTransient, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}, tlv.EndOfContents, io.EOF},
			6,
		},
		"MultipleTransientErrors": {
			[]any{errTransient, errTransient, 0x30, 0x03, errTransient, 0x02, 0x01, 0x15},
			[]any{errTransient, errTransient, tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}, errTransient, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}, tlv.EndOfContents, io.EOF, io.EOF},
			5,
		},
		"TransientErrorLengthLeadingZeros": {
			[]any{0x04, 0x83, 0x00, 0x00, errTransient, 0x02, 0xAA, 0xBB},
			[]any{errTransient, tlv.Header{Tag: asn1.TagOctetString, Length: 2}, []byte{0xAA, 0xBB}, noError, io.EOF},
			7,
		},
		"UnexpectedEOF": {
			[]any{0x30, 0x03, 0x02, 0x01},
			[]any{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{}, io.ErrUnexpectedEOF},
			4,
		},
	}
	for name, tc := range tt {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(&scriptReader{slices.Clone(tc.input)})
			var val *tlv.ValueReader
			var err error
			var got any
			for i := range tc.want {
				switch want := tc.want[i].(type) {
				case error:
					var op string
					if _, afterBytes := tc.want[max(i-1, 0)].([]byte); i > 0 && afterBytes {
						op = "ValueReader.Read"
					} else {
						got, _, err = d.ReadHeader()
						op = "ReadHeader"
					}
					if err == nil {
						t.Fatalf("%s(): got %v, want %v", op, got, want)
					}
					var ok bool
					switch {
					case err == io.EOF:
						ok = want == io.EOF
					case errors.Is(err, want):
						ok = true
					case errors.As(err, new(*tlv.SyntaxError)):
						ok = errors.As(want, new(*tlv.SyntaxError))
					}
					if !ok {
						t.Fatalf("%s(): got %v, want %v", op, err, want)
					}
					err = nil
				case tlv.Header:
					var h tlv.Header
					h, val, err = d.ReadHeader()
					if err != nil {
						t.Fatalf("ReadHeader() error = %v, want %s", err, want)
					}
					if h != want {
						t.Fatalf("ReadHeader() = %s, want %s", h, want)
					}
				case []byte:
					if val == nil {
						t.Fatal("ReadHeader() returned nil *ValueReader")
					}
					got, err = io.ReadAll(val)
					_, nextIsErr := tc.want[min(i+1, len(tc.want)-1)].(error)
					if (i+1 >= len(tc.want) || !nextIsErr) && err != nil {
						t.Fatalf("ValueReader.Read() error = %v", err)
					}
					if !bytes.Equal(got.([]byte), want) {
						t.Fatalf("ValueReader.Read() = %q, want %q", got, want)
					}
				case nil:
				default:
					t.Fatalf("unexpected want type %T", tc.want[i])
				}
			}
			if d.InputOffset() != tc.offset {
				t.Errorf("InputOffset() = %d, want %d", d.InputOffset(), tc.offset)
			}
		})
	}
}

func TestDecoder_PeekHeader(t *testing.T) {
	t.Parallel()
	t.Run("Idempotent", func(t *testing.T) {
		t.Parallel()
		data := []byte{0x30, 0x07, 0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00}
		d := tlv.NewDecoder(bytes.NewReader(data))
		want := tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 7}
		for range 3 {
			if h, err := d.PeekHeader(); err != nil || h != want || d.InputOffset() != 0 {
				t.Fatalf("PeekHeader() = (%v, %v) offset=%d, want (%v, nil) offset=0", h, err, d.InputOffset(), want)
			}
		}
		if h, _, err := d.ReadHeader(); err != nil || h != want || d.InputOffset() != 2 {
			t.Errorf("ReadHeader() = (%v, %v) offset=%d, want (%v, nil) offset=2", h, err, d.InputOffset(), want)
		}
	})

	for name, data := range map[string][]byte{
		"LastEmpty/Primitive":   {0x30, 0x02, 0x05, 0x00},
		"LastEmpty/Constructed": {0x30, 0x02, 0x30, 0x00},
		"LastEmpty/LongForm":    {0x30, 0x03, 0x04, 0x81, 0x00},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(data))
			if _, _, err := d.ReadHeader(); err != nil {
				t.Fatalf("ReadHeader() error = %v", err)
			}
			want, err := d.PeekHeader()
			if err != nil {
				t.Fatalf("PeekHeader() error = %v", err)
			}
			if h, _, err := d.ReadHeader(); err != nil || h != want || d.InputOffset() != int64(len(data)) {
				t.Errorf("ReadHeader() = (%v, %v) offset=%d, want (%v, nil) offset=%d", h, err, d.InputOffset(), want, len(data))
			}
		})
	}
}

func TestDecoder_Skip(t *testing.T) {
	t.Parallel()
	t.Run("Basic", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			input      []byte
			read       int
			wantSyntax bool
			offset     int64
		}{
			"Primitive":      {[]byte{0x02, 0x01, 0x15}, 1, false, 3},
			"Constructed":    {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x16}, 1, false, 8},
			"Indefinite":     {[]byte{0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00}, 1, false, 7},
			"InnerPrimitive": {[]byte{0x30, 0x03, 0x02, 0x01, 0x15, 0x02, 0x01, 0x16}, 2, false, 5},
			"UnexpectedEOC":  {[]byte{0x30, 0x08, 0x02, 0x01, 0x15, 0x00, 0x00, 0x02, 0x01, 0x16}, 1, true, 5},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(bytes.NewReader(tc.input))
				for range tc.read {
					if _, _, err := d.ReadHeader(); err != nil {
						t.Fatalf("ReadHeader() error = %v", err)
					}
				}
				err := d.Skip()
				if tc.wantSyntax {
					if _, ok := errors.AsType[*tlv.SyntaxError](err); !ok {
						t.Errorf("Skip() error = %v, want SyntaxError", err)
					}
				} else if err != nil {
					t.Errorf("Skip() error = %v, want nil", err)
				}
				if d.InputOffset() != tc.offset {
					t.Errorf("InputOffset() = %d, want %d", d.InputOffset(), tc.offset)
				}
			})
		}
	})

	t.Run("InvalidatesValueReader", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x04, 0x02, 0xAA, 0xBB, 0x05, 0x00}))
		_, val, err := d.ReadHeader()
		if err != nil {
			t.Fatalf("ReadHeader() error = %v", err)
		}
		if err = d.Skip(); err != nil {
			t.Fatalf("Skip() error = %v", err)
		}
		if _, err = val.ReadByte(); err != io.EOF || val.Len() != 0 {
			t.Errorf("after Skip: ReadByte err=%v, Len=%d; want EOF, 0", err, val.Len())
		}
	})

	for name, tt := range map[string]struct {
		data []byte
		read int
	}{
		"Raw/Primitive":            {[]byte{0x04, 0x02, 0xAA, 0xBB}, 0},
		"Raw/PrimitivePartial":     {[]byte{0x04, 0x02, 0xAA, 0xBB}, 3},
		"Raw/Constructed":          {[]byte{0x30, 0x06, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00}, 0},
		"Raw/ConstructedPartial":   {[]byte{0x30, 0x06, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00}, 5},
		"Raw/IndefinitePartial":    {[]byte{0x30, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00}, 4},
		"Raw/ConstructedCompleted": {[]byte{0x30, 0x02, 0x05, 0x00}, 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(slices.Concat(tt.data, []byte{0x05, 0x00})))
			_, r, err := d.ReadRawValue()
			if err != nil {
				t.Fatalf("ReadRawValue() error = %v", err)
			}
			if _, err = io.ReadFull(r, make([]byte, tt.read)); err != nil {
				t.Fatalf("ReadFull() error = %v", err)
			}
			if err = d.Skip(); err != nil {
				t.Fatalf("Skip() error = %v", err)
			}
			if _, err = r.ReadByte(); err != io.EOF {
				t.Errorf("r.ReadByte() after Skip = %v, want EOF", err)
			}
			if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("next ReadHeader() = (%s, %v), want NULL", h, err)
			}
		})
	}

	errTransient := errors.New("transient error")
	for name, tt := range map[string]struct {
		input []any
		raw   bool
		read  int
	}{
		"Retry/RawValue":   {[]any{0x30, 0x06, 0x30, 0x02, errTransient, 0x05, 0x00, 0x05, 0x00}, true, 0},
		"Retry/RawPartial": {[]any{0x30, 0x06, 0x30, 0x02, 0x05, errTransient, 0x00, 0x05, 0x00}, true, 3},
		"Retry/Primitive":  {[]any{0x04, 0x03, 0xAA, errTransient, 0xBB, 0xCC}, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(&scriptReader{append(slices.Clone(tt.input), 0x05, 0x00)})
			var err error
			var r *tlv.RawReader
			if tt.raw {
				if _, r, err = d.ReadRawValue(); err == nil {
					_, err = io.ReadFull(r, make([]byte, tt.read))
				}
			} else {
				_, _, err = d.ReadHeader()
			}
			if err != nil {
				t.Fatalf("initial read error = %v", err)
			}
			if err = d.Skip(); !errors.Is(err, errTransient) {
				t.Fatalf("Skip() = %v, want %v", err, errTransient)
			}
			if r != nil && d.InputOffset()+int64(r.Len()) != 8 {
				t.Errorf("after error: InputOffset=%d r.Len=%d, want sum 8", d.InputOffset(), r.Len())
			}
			if err = d.Skip(); err != nil || d.StackDepth() != 0 {
				t.Fatalf("retry Skip() = %v depth=%d, want nil depth=0", err, d.StackDepth())
			}
			if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("next ReadHeader() = (%s, %v), want NULL", h, err)
			}
		})
	}
}

func TestDecoder_Stack(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		input  []byte
		want   tlv.Header
		depth  int
		offset int64
	}{
		"Root":              {[]byte{}, tlv.Header{Constructed: true, Length: tlv.LengthIndefinite}, 0, 0},
		"RootAfterValue":    {[]byte{0x02, 0x01, 0x15}, tlv.Header{Constructed: true, Length: tlv.LengthIndefinite}, 0, 3},
		"SingleValue":       {[]byte{0x02, 0x01}, tlv.Header{Tag: asn1.TagInteger, Length: 1}, 1, 2},
		"NestedConstructed": {[]byte{0x30, 0x05, 0x30, 0x03, 0x24, 0x01}, tlv.Header{Tag: asn1.TagOctetString, Constructed: true, Length: 1}, 3, 6},
		"InvalidLength":     {[]byte{0x30, 0x05, 0x04, 0x80, 0x01, 0x00, 0x00}, tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 5}, 1, 2},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(tc.input))
			var err error
			var val *tlv.ValueReader
			for err == nil {
				if _, val, err = d.ReadHeader(); err == nil && val != nil {
					_, err = val.Discard(val.Len())
				}
			}
			h, _ := d.StackIndex(d.StackDepth())
			if d.StackDepth() != tc.depth || h != tc.want || d.InputOffset() != tc.offset {
				t.Errorf("state = (depth=%d top=%s offset=%d), want (%d, %s, %d)",
					d.StackDepth(), h, d.InputOffset(), tc.depth, tc.want, tc.offset)
			}
		})
	}

	t.Run("IndexCount", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x30, 0x00, 0x02, 0x01, 0x02, 0x00, 0x00, 0x02, 0x01, 0x03}))
		want := [][]int{{1, 0}, {1, 1}, {1, 2, 0}, {1, 2}, {1, 3}, {1}, {2}}
		for i, w := range want {
			_, val, err := d.ReadHeader()
			if err != nil {
				t.Fatalf("ReadHeader[%d] error = %v", i, err)
			}
			if val != nil {
				if _, err = val.Discard(val.Len()); err != nil {
					t.Fatalf("Discard[%d] error = %v", i, err)
				}
			}
			got := make([]int, d.StackDepth()+1)
			for j := range got {
				_, got[j] = d.StackIndex(j)
			}
			if val != nil {
				got = got[:len(got)-1]
			}
			if !slices.Equal(got, w) {
				t.Errorf("counts[%d] = %v, want %v", i, got, w)
			}
		}
	})
}

func TestValueReader(t *testing.T) {
	t.Parallel()

	t.Run("ConsumeBeforeNextHeader", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			input   []byte
			consume func(*tlv.ValueReader) error
			wantErr bool
		}{
			"ReadAll": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *tlv.ValueReader) error { _, err := io.ReadAll(v); return err }, false},
			"ReadByte": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *tlv.ValueReader) error {
				_, err := v.ReadByte()
				if err == nil {
					_, err = v.ReadByte()
				}
				return err
			}, false},
			"Discard": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *tlv.ValueReader) error { _, err := v.Discard(2); return err }, false},
			"PartialReadDiscard": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *tlv.ValueReader) error {
				if _, err := v.ReadByte(); err != nil {
					return err
				}
				_, err := v.Discard(v.Len())
				return err
			}, false},
			"EmptyValue":  {[]byte{0x04, 0x00, 0x02, 0x01, 0x15}, func(*tlv.ValueReader) error { return nil }, false},
			"PartialRead": {[]byte{0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}, func(v *tlv.ValueReader) error { _, err := v.ReadByte(); return err }, true},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(bytes.NewReader(tc.input))
				_, val, err := d.ReadHeader()
				if err != nil {
					t.Fatalf("ReadHeader() error = %v", err)
				}
				if err = tc.consume(val); err != nil {
					t.Fatalf("consume error = %v", err)
				}
				h, _, err := d.ReadHeader()
				if tc.wantErr {
					if err == nil {
						t.Errorf("next ReadHeader() = %s, want error", h)
					}
					return
				}
				if err != nil || h != (tlv.Header{Tag: asn1.TagInteger, Length: 1}) {
					t.Errorf("next ReadHeader() = (%s, %v), want INTEGER:1", h, err)
				}
			})
		}
	})

	t.Run("DecoderState", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			input  []byte
			depth  int
			offset int64
		}{
			"TopLevel":      {[]byte{0x04, 0x02, 0xAA, 0xBB}, 1, 0},
			"Nested":        {[]byte{0x30, 0x04, 0x04, 0x02, 0xAA, 0xBB}, 2, 2},
			"EmptyTopLevel": {[]byte{0x04, 0x00}, 1, 0},
			"EmptyNested":   {[]byte{0x30, 0x02, 0x04, 0x00}, 2, 2},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(bytes.NewReader(tc.input))
				var val *tlv.ValueReader
				var err error
				for val == nil && err == nil {
					_, val, err = d.ReadHeader()
				}
				if err != nil {
					t.Fatalf("ReadHeader() error = %v", err)
				}
				if d.StackDepth() != tc.depth || d.DataValueOffset() != tc.offset {
					t.Errorf("before read: depth=%d offset=%d, want %d, %d", d.StackDepth(), d.DataValueOffset(), tc.depth, tc.offset)
				}
				if _, err = io.ReadAll(val); err != nil {
					t.Fatalf("ReadAll() error = %v", err)
				}
				if d.StackDepth() != tc.depth || d.DataValueOffset() != tc.offset {
					t.Errorf("after read: depth=%d offset=%d, want %d, %d", d.StackDepth(), d.DataValueOffset(), tc.depth, tc.offset)
				}
			})
		}
	})

	t.Run("Header", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x04, 0x04, 0x02, 0xAA, 0xBB, 0x02, 0x01, 0x15}))
		for range 4 {
			h, val, err := d.ReadHeader()
			if err != nil {
				t.Fatalf("ReadHeader() error = %v", err)
			}
			if val == nil {
				continue
			}
			if _, err = val.ReadByte(); err != nil {
				t.Fatalf("ReadByte() error = %v", err)
			}
			if got := val.Header(); got != h {
				t.Errorf("Header() = %s, want %s", got, h)
			}
			if _, err = val.Discard(val.Len()); err != nil {
				t.Fatalf("Discard() error = %v", err)
			}
		}
	})

	t.Run("AppendTo", func(t *testing.T) {
		t.Parallel()
		for name, tt := range map[string]struct {
			data    []byte
			dst     []byte
			want    []byte
			wantErr error
			capMax  int
		}{
			"Empty":       {[]byte{0x04, 0x00}, nil, nil, nil, 0},
			"Simple":      {[]byte{0x04, 0x03, 1, 2, 3}, nil, []byte{1, 2, 3}, nil, 0},
			"Append":      {[]byte{0x04, 0x02, 3, 4}, []byte{1, 2}, []byte{1, 2, 3, 4}, nil, 0},
			"Large":       {append([]byte{0x04, 0x82, 0x08, 0x00}, bytes.Repeat([]byte{7}, 2048)...), nil, bytes.Repeat([]byte{7}, 2048), nil, 0},
			"Truncated":   {[]byte{0x04, 0x05, 1, 2}, nil, []byte{1, 2}, io.ErrUnexpectedEOF, 0},
			"WrongLength": {[]byte{0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 1}, nil, []byte{1}, io.ErrUnexpectedEOF, 1024},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, v, err := tlv.NewDecoder(bytes.NewReader(tt.data)).ReadHeader()
				if err != nil {
					t.Fatalf("ReadHeader() error = %v", err)
				}
				got, err := v.AppendTo(tt.dst)
				if !errors.Is(err, tt.wantErr) || !bytes.Equal(got, tt.want) {
					t.Errorf("AppendTo() = (% X, %v), want (% X, %v)", got, err, tt.want, tt.wantErr)
				}
				if tt.capMax > 0 && cap(got) > tt.capMax {
					t.Errorf("AppendTo() cap = %d, want <= %d", cap(got), tt.capMax)
				}
			})
		}
	})
}

// discardStubReader tests Discard/Seek fallback and error propagation paths.
type discardStubReader struct {
	*bytes.Reader
	onDiscard func(n int) (int, error)
	onSeek    func(offset int64, whence int) (int64, error)
}

func (r *discardStubReader) Discard(n int) (int, error) {
	if r.onDiscard != nil {
		return r.onDiscard(n)
	}
	return 0, errors.ErrUnsupported
}

func (r *discardStubReader) Seek(offset int64, whence int) (int64, error) {
	if r.onSeek != nil {
		return r.onSeek(offset, whence)
	}
	return r.Reader.Seek(offset, whence)
}

func TestValueReader_Discard(t *testing.T) {
	t.Parallel()
	const largeSize = 10_000
	small := []byte{0x04, 0x03, 0xAA, 0xBB, 0xCC, 0x02, 0x01, 0x15}
	large := slices.Concat([]byte{0x04, 0x82, largeSize >> 8, largeSize & 0xFF}, make([]byte, largeSize), []byte{0x02, 0x01, 0x15})

	readers := map[string]func([]byte) io.Reader{
		"Seeker":         func(b []byte) io.Reader { return bytes.NewReader(b) },
		"ByteReader":     func(b []byte) io.Reader { return byteReader{bytes.NewReader(b)} },
		"Buffered":       func(b []byte) io.Reader { return onlyReader{bytes.NewReader(b)} },
		"BufferedSeeker": func(b []byte) io.Reader { r := bytes.NewReader(b); return readerSeeker{r, r} },
	}
	for name, newReader := range readers {
		t.Run(name+"/Small", func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(newReader(small))
			_, v, err := d.ReadHeader()
			if err != nil {
				t.Fatal(err)
			}
			if n, err := v.Discard(2); n != 2 || err != nil {
				t.Fatalf("Discard(2) = (%d, %v), want (2, nil)", n, err)
			}
			if n, err := v.Discard(5); n != 1 || err != io.EOF {
				t.Fatalf("Discard(5) = (%d, %v), want (1, EOF)", n, err)
			}
			h, v, err := d.ReadHeader()
			if err != nil {
				t.Fatalf("next ReadHeader() error = %v", err)
			}
			if b, err := v.ReadByte(); h.Tag != asn1.TagInteger || b != 0x15 || err != nil {
				t.Errorf("next value = (%v, %#x, %v), want INTEGER 0x15", h, b, err)
			}
		})
		t.Run(name+"/SmallTruncated", func(t *testing.T) {
			t.Parallel()
			_, v, err := tlv.NewDecoder(newReader(small[:3])).ReadHeader()
			if err != nil {
				t.Fatal(err)
			}
			if n, err := v.Discard(3); n != 1 || err != io.ErrUnexpectedEOF {
				t.Errorf("Discard(3) = (%d, %v), want (1, ErrUnexpectedEOF)", n, err)
			}
		})
		t.Run(name+"/Large", func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(newReader(large))
			_, v, err := d.ReadHeader()
			if err != nil {
				t.Fatal(err)
			}
			if n, err := v.Discard(largeSize); n != largeSize || err != nil {
				t.Fatalf("Discard(%d) = (%d, %v)", largeSize, n, err)
			}
			h, v, err := d.ReadHeader()
			if err != nil {
				t.Fatalf("next ReadHeader() error = %v", err)
			}
			if b, err := v.ReadByte(); h.Tag != asn1.TagInteger || b != 0x15 || err != nil {
				t.Errorf("next value = (%v, %#x, %v), want INTEGER 0x15", h, b, err)
			}
		})
		t.Run(name+"/LargeTruncated", func(t *testing.T) {
			t.Parallel()
			_, v, err := tlv.NewDecoder(newReader(large[:len(large)-13])).ReadHeader()
			if err != nil {
				t.Fatal(err)
			}
			if n, err := v.Discard(largeSize); n != largeSize-10 || err != io.ErrUnexpectedEOF {
				t.Errorf("Discard(%d) = (%d, %v), want (%d, ErrUnexpectedEOF)", largeSize, n, err, largeSize-10)
			}
		})
	}

	t.Run("UnsupportedFallsBackToRead", func(t *testing.T) {
		t.Parallel()
		r := &discardStubReader{
			Reader: bytes.NewReader(small),
			onSeek: func(int64, int) (int64, error) { return 0, errors.ErrUnsupported },
		}
		d := tlv.NewDecoder(r)
		_, v, err := d.ReadHeader()
		if err != nil {
			t.Fatal(err)
		}
		if n, err := v.Discard(3); n != 3 || err != nil {
			t.Fatalf("Discard(3) = (%d, %v), want (3, nil)", n, err)
		}
		h, v, err := d.ReadHeader()
		if err != nil {
			t.Fatal(err)
		}
		if b, err := v.ReadByte(); h.Tag != asn1.TagInteger || b != 0x15 || err != nil {
			t.Errorf("next value = (%v, %#x, %v), want INTEGER 0x15", h, b, err)
		}
	})

	t.Run("PartialDiscardError", func(t *testing.T) {
		t.Parallel()
		for _, buffered := range []bool{false, true} {
			br := bytes.NewReader(large)
			stub := &discardStubReader{
				Reader: br,
				onDiscard: func(n int) (int, error) {
					if n == 0 {
						return 0, errors.ErrUnsupported
					}
					_, _ = br.ReadByte()
					return 1, errors.ErrUnsupported
				},
			}
			var r io.Reader = stub
			if buffered {
				r = partialDiscarder{stub}
			}
			_, v, err := tlv.NewDecoder(r).ReadHeader()
			if err != nil {
				t.Fatal(err)
			}
			if n, err := v.Discard(largeSize); n != 1 || !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("buffered=%t: Discard() = (%d, %v), want (1, ErrUnsupported)", buffered, n, err)
			}
		}
	})

	t.Run("SeekError", func(t *testing.T) {
		t.Parallel()
		errSeek := errors.New("seek failed")
		br := bytes.NewReader(small[:5])
		r := &discardStubReader{
			Reader: br,
			onSeek: func(offset int64, whence int) (int64, error) {
				if offset == 0 && whence == io.SeekCurrent {
					return br.Seek(offset, whence)
				}
				return 0, errSeek
			},
		}
		_, v, err := tlv.NewDecoder(r).ReadHeader()
		if err != nil {
			t.Fatal(err)
		}
		if n, err := v.Discard(3); n != 0 || !errors.Is(err, errSeek) {
			t.Errorf("Discard(3) = (%d, %v), want (0, %v)", n, err, errSeek)
		}
	})
}

// partialDiscarder exposes only io.Reader and Discard (without io.ByteReader).
type partialDiscarder struct{ s *discardStubReader }

func (p partialDiscarder) Read(b []byte) (int, error) { return p.s.Read(b) }
func (p partialDiscarder) Discard(n int) (int, error) { return p.s.Discard(n) }

func TestDecoder_ReadRawValue(t *testing.T) {
	t.Parallel()
	next := []byte{0x02, 0x01, 0x15}
	values := map[string][]byte{
		"Primitive":             {0x04, 0x02, 0xAA, 0xBB},
		"EmptyPrimitive":        {0x04, 0x00},
		"LengthLeadingZeros":    {0x04, 0x83, 0x00, 0x00, 0x02, 0xAA, 0xBB},
		"Constructed":           {0x30, 0x06, 0x02, 0x01, 0x15, 0x04, 0x01, 0xAA},
		"EmptyConstructed":      {0x30, 0x00},
		"ConstructedIndefinite": {0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00},
		"Nested":                {0x30, 0x80, 0x30, 0x80, 0x04, 0x81, 0x01, 0xAA, 0x00, 0x00, 0x30, 0x02, 0x05, 0x00, 0x00, 0x00},
	}
	consumers := map[string]func(*tlv.RawReader) ([]byte, error){
		"ReadAll": func(r *tlv.RawReader) ([]byte, error) { return io.ReadAll(r) },
		"ReadByte": func(r *tlv.RawReader) ([]byte, error) {
			var got []byte
			for {
				b, err := r.ReadByte()
				if err == io.EOF {
					return got, nil
				}
				if err != nil {
					return got, err
				}
				got = append(got, b)
			}
		},
		"Discard": func(r *tlv.RawReader) ([]byte, error) {
			for {
				if _, err := r.Discard(1); err == io.EOF {
					return nil, nil
				} else if err != nil {
					return nil, err
				}
			}
		},
	}
	for name, data := range values {
		for cName, consume := range consumers {
			t.Run(name+"/"+cName, func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(bytes.NewReader(slices.Concat(data, next)))
				_, r, err := d.ReadRawValue()
				if err != nil {
					t.Fatalf("ReadRawValue() error = %v", err)
				}
				got, err := consume(r)
				if err != nil {
					t.Fatalf("consume error = %v", err)
				}
				if cName != "Discard" && !bytes.Equal(got, data) {
					t.Errorf("value = % X, want % X", got, data)
				}
				if h, _, err := d.ReadHeader(); err != nil || h != (tlv.Header{Tag: asn1.TagInteger, Length: 1}) {
					t.Errorf("next ReadHeader() = (%s, %v), want INTEGER:1", h, err)
				}
			})
		}
	}

	t.Run("Nested", func(t *testing.T) {
		t.Parallel()
		data := []byte{0x30, 0x80, 0x02, 0x01, 0x15, 0x04, 0x01, 0xAA, 0x00, 0x00}
		d := tlv.NewDecoder(bytes.NewReader(data))
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatal(err)
		}
		for _, want := range []struct {
			h    tlv.Header
			data []byte
		}{
			{tlv.Header{Tag: asn1.TagInteger, Length: 1}, data[2:5]},
			{tlv.Header{Tag: asn1.TagOctetString, Length: 1}, data[5:8]},
		} {
			h, r, err := d.ReadRawValue()
			if err != nil || h != want.h {
				t.Fatalf("ReadRawValue() = (%s, %v), want %s", h, err, want.h)
			}
			if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, want.data) {
				t.Errorf("raw = (% X, %v), want % X", got, err, want.data)
			}
		}
		if _, _, err := d.ReadRawValue(); err == nil {
			t.Error("ReadRawValue() at EOC succeeded, want error")
		}
	})

	t.Run("NotReadCompletely", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x03, 0x02, 0x01, 0x15, 0x02, 0x01, 0x15}))
		_, r, err := d.ReadRawValue()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = r.Discard(3); err != nil {
			t.Fatal(err)
		}
		if h, _, err := d.ReadHeader(); err == nil {
			t.Errorf("ReadHeader() = %s, want error", h)
		}
	})

	t.Run("InvalidStructure", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x03, 0x04, 0x05, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}))
		_, r, err := d.ReadRawValue()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(r); err == nil {
			t.Errorf("ReadAll() = % X, want error", got)
		}
	})

	t.Run("TransientError", func(t *testing.T) {
		t.Parallel()
		errTransient := errors.New("transient error")
		want := []byte{0x30, 0x80, 0x04, 0x82, 0x00, 0x01, 0xAA, 0x00, 0x00}
		d := tlv.NewDecoder(&scriptReader{[]any{0x30, errTransient, 0x80, 0x04, 0x82, 0x00, errTransient, 0x01, 0xAA, 0x00, errTransient, 0x00}})
		if _, _, err := d.ReadRawValue(); !errors.Is(err, errTransient) {
			t.Fatalf("ReadRawValue() error = %v, want %v", err, errTransient)
		}
		_, r, err := d.ReadRawValue()
		if err != nil {
			t.Fatalf("retry ReadRawValue() error = %v", err)
		}
		var got []byte
		for b, err := r.ReadByte(); err != io.EOF; b, err = r.ReadByte() {
			if errors.Is(err, errTransient) {
				continue
			}
			if err != nil {
				t.Fatalf("ReadByte() error = %v", err)
			}
			got = append(got, b)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("value = % X, want % X", got, want)
		}
	})

	t.Run("Progress", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			data       []byte
			indefinite bool
		}{
			"Primitive":            {[]byte{0x04, 0x02, 0xAA, 0xBB}, false},
			"EmptyPrimitive":       {[]byte{0x04, 0x00}, false},
			"LengthLeadingZeros":   {[]byte{0x04, 0x83, 0x00, 0x00, 0x02, 0xAA, 0xBB}, false},
			"IndefiniteInDefinite": {[]byte{0x30, 0x07, 0x30, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00}, false},
			"Indefinite":           {[]byte{0x30, 0x80, 0x30, 0x02, 0x05, 0x00, 0x00, 0x00}, true},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(bytes.NewReader(slices.Concat(tc.data, next)))
				_, r, err := d.ReadRawValue()
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; ; i++ {
					want := len(tc.data) - i
					if tc.indefinite {
						want = tlv.LengthIndefinite
					}
					if r.Len() != want || d.InputOffset() != int64(i) {
						t.Errorf("at %d: Len=%d Offset=%d, want %d, %d", i, r.Len(), d.InputOffset(), want, i)
					}
					if _, err = r.ReadByte(); err == io.EOF {
						break
					} else if err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	})

	t.Run("AppendTo", func(t *testing.T) {
		t.Parallel()
		for name, tt := range map[string]struct {
			data    []byte
			dst     []byte
			want    []byte
			wantErr error
			capMax  int
		}{
			"Primitive":   {[]byte{0x04, 0x03, 1, 2, 3}, nil, []byte{0x04, 0x03, 1, 2, 3}, nil, 0},
			"Append":      {[]byte{0x04, 0x01, 3}, []byte{1, 2}, []byte{1, 2, 0x04, 0x01, 3}, nil, 0},
			"Constructed": {[]byte{0x30, 0x03, 0x02, 0x01, 5}, nil, []byte{0x30, 0x03, 0x02, 0x01, 5}, nil, 0},
			"Indefinite":  {[]byte{0x30, 0x80, 0x02, 0x01, 5, 0x00, 0x00}, nil, []byte{0x30, 0x80, 0x02, 0x01, 5, 0x00, 0x00}, nil, 0},
			"Large":       {append([]byte{0x04, 0x82, 0x08, 0x00}, bytes.Repeat([]byte{7}, 2048)...), nil, append([]byte{0x04, 0x82, 0x08, 0x00}, bytes.Repeat([]byte{7}, 2048)...), nil, 0},
			"Truncated":   {[]byte{0x04, 0x05, 1, 2}, nil, []byte{0x04, 0x05, 1, 2}, io.ErrUnexpectedEOF, 0},
			"WrongLength": {[]byte{0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 1}, nil, []byte{0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 1}, io.ErrUnexpectedEOF, 1024},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(bytes.NewReader(tt.data))
				_, r, err := d.ReadRawValue()
				if err != nil {
					t.Fatal(err)
				}
				got, err := r.AppendTo(tt.dst)
				if !errors.Is(err, tt.wantErr) || !bytes.Equal(got, tt.want) {
					t.Errorf("AppendTo() = (% X, %v), want (% X, %v)", got, err, tt.want, tt.wantErr)
				}
				if tt.wantErr == nil {
					if _, _, err := d.ReadHeader(); err != io.EOF {
						t.Errorf("ReadHeader() after AppendTo = %v, want EOF", err)
					}
				}
				if tt.capMax > 0 && cap(got) > tt.capMax {
					t.Errorf("AppendTo() cap = %d, want <= %d", cap(got), tt.capMax)
				}
			})
		}
	})
}

func TestDecoder_UnexpectedEOF(t *testing.T) {
	t.Parallel()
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
			d := tlv.NewDecoder(bytes.NewReader(data))
			var err error
			for err == nil {
				var val *tlv.ValueReader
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
	d := tlv.NewDecoder(iotest.DataErrReader(bytes.NewReader([]byte{0x04, 0x02, 0x00, 0x05})))
	_, r, err := d.ReadHeader()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.ReadByte(); err != nil {
		t.Fatal(err)
	}
	d.Reset(iotest.DataErrReader(bytes.NewReader([]byte{0x02, 0x01, 0x07})))
	if h, _, err := d.ReadHeader(); err != nil {
		t.Errorf("ReadHeader() after Reset = (%v, %v), want nil error", h, err)
	}
}

// chunkReader returns at most n bytes per Read without implementing io.ByteReader.
type chunkReader struct {
	r io.Reader
	n int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	return r.r.Read(p[:min(len(p), r.n)])
}

func TestDecoder_NoReadAhead(t *testing.T) {
	t.Parallel()
	value := []byte{0x30, 0x08, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00}
	r := bytes.NewReader(slices.Concat(value, []byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F}))
	d := tlv.NewDecoder(&chunkReader{r, 6})
	for {
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatalf("ReadHeader() error = %v", err)
		}
		if d.StackDepth() == 0 {
			break
		}
	}
	if read := int(r.Size()) - r.Len(); read != len(value) {
		t.Errorf("read %d bytes, want %d", read, len(value))
	}
}

// countReadsReader counts Read calls on r without implementing io.ByteReader.
type countReadsReader struct {
	r     io.Reader
	reads int
}

func (r *countReadsReader) Read(p []byte) (int, error) {
	r.reads++
	return r.r.Read(p)
}

func TestDecoder_TopLevelHeaderReads(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		value     []byte
		wantReads int
	}{
		"ShortHeader":      {[]byte{0x30, 0x03, 0x02, 0x01, 0x05}, 2},
		"LongFormLength":   {[]byte{0x04, 0x82, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}, 3},
		"EmptyShortHeader": {[]byte{0x05, 0x00}, 1},
	}
	trailing := []byte{0x0A, 0x0B, 0x0C, 0x0D}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			br := bytes.NewReader(slices.Concat(tt.value, trailing))
			cr := &countReadsReader{r: br}
			d := tlv.NewDecoder(cr)
			for {
				_, val, err := d.ReadHeader()
				if err != nil {
					t.Fatalf("ReadHeader() error = %v", err)
				}
				if val != nil {
					if _, err := val.Discard(val.Len()); err != nil {
						t.Fatalf("Discard() error = %v", err)
					}
				}
				if d.StackDepth() == 0 || (val != nil && d.StackDepth() == 1) {
					break
				}
			}
			if cr.reads != tt.wantReads {
				t.Errorf("Read calls = %d, want %d", cr.reads, tt.wantReads)
			}
			if read := int(br.Size()) - br.Len(); read != len(tt.value) {
				t.Errorf("read %d bytes, want %d", read, len(tt.value))
			}
		})
	}
}
