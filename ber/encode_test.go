// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"errors"
	"io"
	"iter"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/tlv"
)

func TestMarshal(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		val  any
		want []byte
	}{
		"Simple":  {5, []byte{0x02, 0x01, 0x05}},
		"Slice":   {[]int{1, 2}, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}},
		"String":  {"Test User 1", []byte{0x0C, 0x0b, 0x54, 0x65, 0x73, 0x74, 0x20, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}},
		"Boolean": {false, []byte{0x01, 0x01, 0x00}},
		"Struct":  {struct{ A, B int }{5, 6}, []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06}},
		"Explicit": {struct {
			A int `asn1:"explicit,tag:2"`
		}{2}, []byte{0x30, 0x05, 0xA2, 0x03, 0x02, 0x01, 0x02}},
		"OptionalNil": {struct {
			B *string `asn1:"optional"`
			A int
		}{nil, 6}, []byte{0x30, 0x03, 0x02, 0x01, 0x06}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(tt.val)
			if err != nil {
				t.Fatalf("Marshal() error = %v, want nil", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Marshal() = % X, want % X", string(got), string(tt.want))
			}
		})
	}
}

func TestMarshal_Extensible(t *testing.T) {
	t.Parallel()
	type extensible struct {
		A int
		asn1.Extensible
	}
	got, err := Marshal(extensible{A: 1})
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	if want := []byte{0x30, 0x03, 0x02, 0x01, 0x01}; !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
}

func TestMarshal_ExtensionMarkerPair(t *testing.T) {
	t.Parallel()
	got, err := Marshal(extensionPair{A: 1, C: "x"})
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	// B is not optional, so it is encoded.
	if want := []byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x01, 0x01, 0x00, 0x0C, 0x01, 'x'}; !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
}

func TestMarshal_Group(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		value groupStruct
		want  []byte
	}{
		"Absent":  {groupStruct{A: 1, D: "x"}, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 'x'}},
		"Present": {groupStruct{A: 1, G: &extensionGroup{B: true}, D: "x"}, []byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00, 0x0C, 0x01, 'x'}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(tt.value)
			if err != nil {
				t.Fatalf("Marshal() error = %v, want nil", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Marshal() = % X, want % X", got, tt.want)
			}
		})
	}
}

func TestMarshal_Inline(t *testing.T) {
	t.Parallel()
	type inline struct {
		A int
		B *struct{ C int } `asn1:"inline"`
	}
	got, err := Marshal(inline{A: 1, B: &struct{ C int }{C: 2}})
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	if want := []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}; !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	if _, err = Marshal(inline{A: 1}); err == nil {
		t.Errorf("Marshal() with nil inline pointer error = nil, want error")
	}
}

func TestMarshalWrite(t *testing.T) {
	t.Parallel()
	// The writer intentionally does not implement io.ByteWriter.
	var buf bytes.Buffer
	w := struct{ io.Writer }{&buf}
	want := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06}
	if err := MarshalWrite(w, struct{ A, B int }{5, 6}); err != nil {
		t.Fatalf("MarshalWrite() error = %v, want nil", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("MarshalWrite() wrote % X, want % X", buf.Bytes(), want)
	}

	buf.Reset()
	if err := MarshalWrite(w, struct{ A, B any }{5, make(chan int)}); err == nil {
		t.Errorf("MarshalWrite() with unsupported type returned no error")
	}
	if buf.Len() != 0 {
		t.Errorf("MarshalWrite() with unsupported type wrote % X, want nothing", buf.Bytes())
	}
}

func TestMarshalEncode(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	e := tlv.NewEncoder(&buf)
	if err := MarshalEncode(e, 5); err != nil {
		t.Fatalf("MarshalEncode() error = %v, want nil", err)
	}
	// The encoder is positioned after the data value.
	if e.StackDepth() != 0 || e.OutputOffset() != 3 {
		t.Errorf("after MarshalEncode(): StackDepth() = %d, OutputOffset() = %d, want 0, 3", e.StackDepth(), e.OutputOffset())
	}
	if err := MarshalEncode(e, true, asn1.Implicit(asn1.ClassContextSpecific|1)); err != nil {
		t.Fatalf("MarshalEncode() error = %v, want nil", err)
	}
	if want := []byte{0x02, 0x01, 0x05, 0x81, 0x01, 0xFF}; !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("MarshalEncode() wrote % X, want % X", buf.Bytes(), want)
	}
}

func TestSequence(t *testing.T) {
	t.Parallel()
	var s Sequence
	s.Append(5)
	s.Append("A", asn1.Implicit(asn1.ClassContextSpecific|0))
	s.Append(true, asn1.Explicit(asn1.ClassContextSpecific|1))
	got, err := Marshal(&s)
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	want := []byte{0x30, 0x0B,
		0x02, 0x01, 0x05,
		0x80, 0x01, 'A',
		0xA1, 0x03, 0x01, 0x01, 0xFF}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}

	t.Run("Tag", func(t *testing.T) {
		t.Parallel()
		s := Sequence{Tag: asn1.TagSet}
		s.Append(5)
		got, err := Marshal(&s)
		if err != nil {
			t.Fatalf("Marshal() error = %v, want nil", err)
		}
		if want := []byte{0x31, 0x03, 0x02, 0x01, 0x05}; !bytes.Equal(got, want) {
			t.Errorf("Marshal() = % X, want % X", got, want)
		}
	})

	t.Run("Error", func(t *testing.T) {
		t.Parallel()
		var s Sequence
		s.Append(make(chan int))
		if _, _, err := s.MarshalBER(asn1.Options{}); !errors.As(err, new(*asn1.UnsupportedTypeError)) {
			t.Errorf("s.MarshalBER() error = %v, want UnsupportedTypeError", err)
		}
	})

	t.Run("IndefiniteElement", func(t *testing.T) {
		t.Parallel()
		var s Sequence
		s.Append(&testMarshaler{h: tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}})
		h, _, err := s.MarshalBER(asn1.Options{})
		if err != nil {
			t.Fatalf("s.MarshalBER() error = %v, want nil", err)
		}
		if h.Length != tlv.LengthIndefinite {
			t.Errorf("s.MarshalBER() length = %d, want LengthIndefinite", h.Length)
		}
	})
}

// testMarshaler is a Marshaler that returns h and writes its data value with
// write. If write is nil, the data value is written correctly.
type testMarshaler struct {
	h     tlv.Header
	err   error
	write func(e *tlv.Encoder, h tlv.Header) error
}

func (*testMarshaler) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

func (m *testMarshaler) MarshalBER(asn1.Options) (tlv.Header, DataValue, error) {
	if m.write == nil {
		return m.h, DataValueFunc(writeEmpty), m.err
	}
	return m.h, DataValueFunc(m.write), m.err
}

// writeEmpty writes h and empty contents.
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

func TestMarshaler(t *testing.T) {
	t.Parallel()
	null := tlv.Header{Tag: asn1.TagNull}
	tests := map[string]struct {
		m       *testMarshaler
		opts    []asn1.Option
		want    []byte
		wantErr bool
	}{
		"Primitive": {m: &testMarshaler{h: null}, want: []byte{0x05, 0x00}},
		"Implicit": {m: &testMarshaler{h: null}, opts: []asn1.Option{
			asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinNull}),
			asn1.Implicit(asn1.ClassContextSpecific | 2),
		}, want: []byte{0x82, 0x00}},
		"Explicit": {m: &testMarshaler{h: null}, opts: []asn1.Option{asn1.Explicit(asn1.ClassContextSpecific | 2)},
			want: []byte{0xA2, 0x02, 0x05, 0x00}},
		"ConstructedIndefinite": {m: &testMarshaler{
			h: tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite},
			write: func(e *tlv.Encoder, h tlv.Header) error {
				if _, err := e.WriteHeader(h); err != nil {
					return err
				}
				for i := range 2 {
					if err := MarshalEncode(e, i); err != nil {
						return err
					}
				}
				_, err := e.WriteHeader(tlv.EndOfContents)
				return err
			}}, want: []byte{0x30, 0x80, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x00, 0x00}},
		"MarshalError": {m: &testMarshaler{h: null, err: errors.New("test")}, wantErr: true},
		"MissingTag":   {m: &testMarshaler{h: tlv.Header{Length: 0}}, wantErr: true},
		"IndefinitePrimitive": {m: &testMarshaler{h: tlv.Header{Tag: asn1.TagOctetString, Length: tlv.LengthIndefinite}},
			wantErr: true},
		"WrongHeader": {m: &testMarshaler{h: null, write: func(e *tlv.Encoder, _ tlv.Header) error {
			_, err := e.WriteHeader(tlv.Header{Tag: asn1.TagBoolean, Length: 0})
			return err
		}}, wantErr: true},
		"NoValue": {m: &testMarshaler{h: null, write: func(*tlv.Encoder, tlv.Header) error {
			return nil
		}}, wantErr: true},
		"TwoValues": {m: &testMarshaler{h: null, write: func(e *tlv.Encoder, h tlv.Header) error {
			if _, err := e.WriteHeader(h); err != nil {
				return err
			}
			_, err := e.WriteHeader(h)
			return err
		}}, wantErr: true},
		"SchemaTagMismatch": {m: &testMarshaler{h: null}, opts: []asn1.Option{
			asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinInteger}),
		}, wantErr: true},
		"ImplicitSchemaTagMismatch": {m: &testMarshaler{h: null}, opts: []asn1.Option{
			asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinSequence}),
			asn1.Implicit(asn1.ClassContextSpecific | 2),
		}, wantErr: true},
		"Partial": {m: &testMarshaler{h: tlv.Header{Tag: asn1.TagOctetString, Length: 2}, write: func(e *tlv.Encoder, h tlv.Header) error {
			w, err := e.WriteHeader(h)
			if err != nil {
				return err
			}
			return w.WriteByte(0x01)
		}}, wantErr: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(tt.m, tt.opts...)
			if tt.wantErr {
				if err == nil {
					t.Errorf("Marshal() = % X, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Marshal() error = %v, want nil", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Marshal() = % X, want % X", got, tt.want)
			}
		})
	}
}

func TestMarshaler_ErrorType(t *testing.T) {
	t.Parallel()
	_, err := Marshal(&testMarshaler{h: tlv.Header{Tag: asn1.TagNull}, err: errTest})
	var ee *EncodeError
	if !errors.As(err, &ee) || !errors.Is(err, errTest) {
		t.Errorf("Marshal() error = %v, want EncodeError wrapping %v", err, errTest)
	}
}

var errTest = errors.New("test error")

func TestMarshaler_PointerReceiver(t *testing.T) {
	t.Parallel()
	// The value is not addressable, but the method of its pointer type is used.
	m := testMarshaler{h: tlv.Header{Tag: asn1.TagNull}}
	got, err := Marshal(m)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if want := []byte{0x05, 0x00}; !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
}

func TestMarshal_KnownTypeBeforeBinaryMarshaler(t *testing.T) {
	t.Parallel()
	// time.Time implements encoding.BinaryMarshaler, but is a TIME.
	v := time.Date(2025, 11, 25, 13, 45, 12, 0, time.UTC)
	data, err := Marshal(v)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if data[0] != byte(asn1.TagTime) {
		t.Errorf("Marshal() tag = %#x, want %#x", data[0], byte(asn1.TagTime))
	}
	var got time.Time
	if err = Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !got.Equal(v) {
		t.Errorf("Unmarshal() = %v, want %v", got, v)
	}
}

func TestMarshal_Seq(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		val  any
		want []byte
	}{
		"Values": {slices.Values([]int{1, 2}), []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00}},
		"Nil":    {iter.Seq[int](nil), []byte{0x30, 0x80, 0x00, 0x00}},
		"Implicit": {struct {
			S iter.Seq[bool] `asn1:"tag:1"`
		}{slices.Values([]bool{true})}, []byte{0x30, 0x80, 0xA1, 0x80, 0x01, 0x01, 0xFF, 0x00, 0x00, 0x00, 0x00}},
		"Nested": {struct{ A []struct{ S iter.Seq[int] } }{[]struct{ S iter.Seq[int] }{{slices.Values([]int{1})}}},
			[]byte{0x30, 0x80, 0x30, 0x80, 0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		"SeqOfSeq": {slices.Values([]iter.Seq[int]{slices.Values([]int{1})}),
			[]byte{0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(tc.val)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("Marshal() = % X, want % X", got, tc.want)
			}
		})
	}
}

func TestMarshal_SeqCalledOnce(t *testing.T) {
	t.Parallel()
	calls := 0
	seq := func(yield func(int) bool) {
		calls++
		yield(1)
	}
	if _, err := Marshal(iter.Seq[int](seq)); err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if calls != 1 {
		t.Errorf("Marshal() called the iterator %d times, want 1", calls)
	}
}

func TestMarshalWrite_SeqStreams(t *testing.T) {
	t.Parallel()
	// The first element is written before the second element fails.
	seq := func(yield func(any) bool) {
		_ = yield(1) && yield(make(chan int))
	}
	var buf bytes.Buffer
	err := MarshalWrite(&buf, iter.Seq[any](seq))
	if _, ok := errors.AsType[*asn1.UnsupportedTypeError](err); !ok {
		t.Fatalf("MarshalWrite() error = %v, want UnsupportedTypeError", err)
	}
	if want := []byte{0x30, 0x80, 0x02, 0x01, 0x01}; !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("MarshalWrite() wrote % X, want % X", buf.Bytes(), want)
	}
}

func TestUnmarshal_Seq(t *testing.T) {
	t.Parallel()
	var seq iter.Seq[int]
	err := Unmarshal([]byte{0x30, 0x80, 0x00, 0x00}, &seq)
	if _, ok := errors.AsType[*asn1.InvalidDecodeError](err); !ok {
		t.Errorf("Unmarshal() error = %v, want InvalidDecodeError", err)
	}
}

// marshalerFunc is a [Marshaler] that calls the function.
type marshalerFunc func(opts asn1.Options) (tlv.Header, DataValue, error)

func (marshalerFunc) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

func (f marshalerFunc) MarshalBER(opts asn1.Options) (tlv.Header, DataValue, error) {
	return f(opts)
}

func TestMarshalPrimitive(t *testing.T) {
	t.Parallel()
	tag := asn1.ClassApplication | 15
	tests := map[string]struct {
		contents string
		length   int
		wantErr  bool
	}{
		"Exact":    {"hi", 2, false},
		"TooShort": {"h", 2, true},
		"TooLong":  {"hi!", 2, true},
		"Negative": {"", -1, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := marshalerFunc(func(asn1.Options) (tlv.Header, DataValue, error) {
				return MarshalPrimitive(tag, tc.length, strings.NewReader(tc.contents))
			})
			got, err := Marshal(m)
			if tc.wantErr {
				if err == nil {
					t.Errorf("Marshal() = % X, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if want := []byte{0x4F, 0x02, 'h', 'i'}; !bytes.Equal(got, want) {
				t.Errorf("Marshal() = % X, want % X", got, want)
			}
		})
	}
}

func TestMarshalOctetString(t *testing.T) {
	t.Parallel()
	tag := asn1.ClassApplication | 15
	segments := []byte{0x04, 0x03, 'a', 'b', 'c', 0x04, 0x03, 'd', 'e', 'f', 0x04, 0x02, 'g', 'h'}
	tests := map[string]struct {
		contents string
		length   int
		size     int           // segment size
		opts     []asn1.Option // options of the encoder
		want     []byte        // nil: want an error
	}{
		"Primitive":        {"hi", 2, 0, nil, []byte{0x4F, 0x02, 'h', 'i'}},
		"NoSegments":       {"abcdefgh", 8, 0, nil, []byte{0x4F, 0x08, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}},
		"SegmentSizeShort": {"abc", 3, 3, nil, []byte{0x4F, 0x03, 'a', 'b', 'c'}},
		"Segments":         {"abcdefgh", 8, 3, nil, append([]byte{0x6F, 0x0E}, segments...)},
		"Indefinite": {"abcdefgh", 8, 3, []asn1.Option{tlv.RequireIndefiniteLength(true)},
			append(append([]byte{0x6F, 0x80}, segments...), 0x00, 0x00)},
		"Implicit": {"abcdefgh", 8, 3, []asn1.Option{
			asn1.WithSchema((&asn1.Schema{Builtin: asn1.BuiltinOctetString}).With(asn1.Implicit(tag))),
			asn1.Implicit(asn1.ClassContextSpecific | 1),
		}, append([]byte{0xA1, 0x0E}, segments...)},
		"TooShort":            {"abcdefg", 8, 3, nil, nil},
		"TooShortMiddle":      {"ab", 8, 3, nil, nil},
		"TooLong":             {"abcdefghi", 8, 3, nil, nil},
		"Negative":            {"", -1, 3, nil, nil},
		"NegativeSegmentSize": {"hi", 2, -1, nil, nil},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := marshalerFunc(func(asn1.Options) (tlv.Header, DataValue, error) {
				return MarshalOctetString(tag, tc.length, strings.NewReader(tc.contents), tc.size)
			})
			got, err := Marshal(m, tc.opts...)
			if tc.want == nil {
				if err == nil {
					t.Errorf("Marshal() = % X, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("Marshal() = % X, want % X", got, tc.want)
			}
			// A decoder with the same segment size accepts the encoding.
			implicit := asn1.Implicit(tag)
			if got[0] == 0xA1 {
				implicit = asn1.Implicit(asn1.ClassContextSpecific | 1)
			}
			opts := slices.Concat(tc.opts, []asn1.Option{implicit})
			if tc.size > 0 {
				opts = append(opts, WithSegmentSize(tc.size))
			}
			var b []byte
			if err := Unmarshal(got, &b, opts...); err != nil {
				t.Errorf("Unmarshal() error = %v", err)
			} else if string(b) != tc.contents {
				t.Errorf("Unmarshal() = %q, want %q", b, tc.contents)
			}
		})
	}

	// A Marshaler can use the segment size of the encoder.
	m := marshalerFunc(func(opts asn1.Options) (tlv.Header, DataValue, error) {
		size, _ := asn1.GetOption(opts, WithSegmentSize)
		return MarshalOctetString(tag, 8, strings.NewReader("abcdefgh"), size)
	})
	for name, tc := range map[string]struct {
		opt  asn1.Option
		want []byte
	}{
		"SegmentSize":      {WithSegmentSize(3), append([]byte{0x6F, 0x0E}, segments...)},
		"PrimitiveStrings": {RequirePrimitiveStrings(true), []byte{0x4F, 0x08, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}},
	} {
		t.Run("GetOption/"+name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(m, tc.opt)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("Marshal() = % X, want % X", got, tc.want)
			}
		})
	}
}

func TestStructTagError(t *testing.T) {
	t.Parallel()
	type invalid struct {
		A int `asn1:"optinal"`
	}
	type nested struct {
		B invalid
	}
	for name, v := range map[string]any{"Direct": &invalid{}, "Nested": &nested{}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Marshal(v)
			if _, ok := errors.AsType[*asn1.UnsupportedTypeError](err); !ok || !strings.Contains(err.Error(), "optinal") {
				t.Errorf("Marshal() error = %v, want UnsupportedTypeError for struct tag", err)
			}
			err = Unmarshal([]byte{0x30, 0x02, 0x30, 0x00}, v)
			if _, ok := errors.AsType[*asn1.InvalidDecodeError](err); !ok || !strings.Contains(err.Error(), "optinal") {
				t.Errorf("Unmarshal() error = %v, want InvalidDecodeError for struct tag", err)
			}
		})
	}
}

// list is a recursive type that can form a cycle.
type list struct {
	Next *list `asn1:"optional"`
}

func TestMarshal_InvalidOptions(t *testing.T) {
	t.Parallel()
	ctx0 := asn1.ClassContextSpecific | 0
	open := &asn1.Schema{Builtin: asn1.BuiltinOpen}
	tests := map[string][]asn1.TypeOption{
		"ImplicitOnOpen": {asn1.WithSchema(open), asn1.Implicit(ctx0)},
		"OpenOnImplicit": {asn1.Implicit(ctx0), asn1.WithSchema(open)},
	}
	for name, valueOpts := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var opts []asn1.Option
			for _, o := range valueOpts {
				opts = append(opts, o)
			}
			if _, err := Marshal(RawValue{0x80, 0x01, 0x05}, opts...); err == nil {
				t.Error("Marshal() error = nil, want error")
			}
			var buf bytes.Buffer
			if err := MarshalWrite(&buf, RawValue{0x80, 0x01, 0x05}, opts...); err == nil {
				t.Error("MarshalWrite() error = nil, want error")
			}
			if err := MarshalEncode(tlv.NewEncoder(&buf), RawValue{0x80, 0x01, 0x05}, opts...); err == nil {
				t.Error("MarshalEncode() error = nil, want error")
			}
			if buf.Len() != 0 {
				t.Errorf("output = % X, want nothing", buf.Bytes())
			}
			var s Sequence
			s.Append(RawValue{0x80, 0x01, 0x05}, valueOpts...)
			if _, _, err := s.MarshalBER(asn1.Options{}); err == nil {
				t.Error("Sequence.MarshalBER() error = nil, want error")
			}
		})
	}
}

func TestMarshal_Cycle(t *testing.T) {
	t.Parallel()
	l := &list{}
	l.Next = l
	_, err := Marshal(l)
	if _, ok := errors.AsType[*EncodeError](err); !ok {
		t.Errorf("Marshal() error = %v, want EncodeError", err)
	}
}

// setNode is a value that can contain itself through a SET OF.
type setNode struct {
	Children asn1.SetOf[*setNode]
}

func TestMarshal_CycleSortedSetOf(t *testing.T) {
	t.Parallel()
	// Each element of a sorted SET OF is encoded separately. The depth limit
	// must still stop the cycle.
	n := &setNode{}
	n.Children = asn1.SetOf[*setNode]{n}
	_, err := Marshal(n, RequireSortedSetOf(true))
	if _, ok := errors.AsType[*EncodeError](err); !ok {
		t.Errorf("Marshal() error = %v, want EncodeError", err)
	}
}

// seqNode is a value that can contain itself through an iter.Seq.
type seqNode struct {
	Children iter.Seq[*seqNode]
}

func TestMarshal_CycleSeq(t *testing.T) {
	t.Parallel()
	// The elements of an iter.Seq are encoded separately. The depth limit must
	// still stop the cycle.
	n := &seqNode{}
	n.Children = func(yield func(*seqNode) bool) { yield(n) }
	_, err := Marshal(n)
	if _, ok := errors.AsType[*EncodeError](err); !ok {
		t.Errorf("Marshal() error = %v, want EncodeError", err)
	}
}

func TestEncodeToBytes_Header(t *testing.T) {
	t.Parallel()
	// The header must be the header of the encoding, also if the tlv encoder
	// converts it.
	segments := marshalerFunc(func(asn1.Options) (tlv.Header, DataValue, error) {
		return MarshalOctetString(asn1.TagOctetString, 5, strings.NewReader("hello"), 2)
	})
	values := map[string]any{
		"Primitive": 5,
		"Sequence":  []int{1, 2},
		"Explicit": struct {
			A int `asn1:"explicit,tag:1"`
		}{5},
		"SetOf":      asn1.SetOf[int]{2, 1},
		"RawValue":   RawValue{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00},
		"DataValue":  segments,
		"LongLength": make([]byte, 300),
	}
	presets := map[string]asn1.Option{"BER": nil, "DER": DER, "CER": CER}
	for name, v := range values {
		for preset, opt := range presets {
			if name == "RawValue" && preset == "DER" {
				continue // DER does not permit the indefinite length.
			}
			t.Run(name+"/"+preset, func(t *testing.T) {
				t.Parallel()
				var opts []asn1.Option
				if opt != nil {
					opts = append(opts, opt)
				}
				rv := reflect.ValueOf(v)
				b, err := bindings.BindType(rv.Type(), nil)
				if err != nil {
					t.Fatalf("BindType() error = %v", err)
				}
				s := newEncodeState(options.New(opts...))
				defer s.release()
				h, data, err := s.encodeBytes(b.DefaultUse(), rv, 0)
				if err != nil {
					t.Fatalf("encodeBytes() error = %v", err)
				}
				want, _, err := RawValue(data).Header()
				if err != nil {
					t.Fatalf("Header() error = %v", err)
				}
				if h != want {
					t.Errorf("encodeToBytes() header = %v, want %v", h, want)
				}
			})
		}
	}
}
