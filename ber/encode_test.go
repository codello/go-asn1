package ber_test

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func TestMarshalWrite(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	w := struct{ io.Writer }{&buf} // hides io.ByteWriter
	want := []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06}
	if err := ber.MarshalWrite(w, struct{ A, B int }{5, 6}); err != nil || !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("MarshalWrite() = (% X, %v), want % X", buf.Bytes(), err, want)
	}

	// An error in the first phase of encoding does not write anything.
	buf.Reset()
	if err := ber.MarshalWrite(w, struct{ A, B any }{5, make(chan int)}); err == nil || buf.Len() != 0 {
		t.Errorf("MarshalWrite(unsupported) = (% X, %v), want no output and an error", buf.Bytes(), err)
	}
}

// Contents that are longer than the available buffer must not change the
// contents of other values.
func TestMarshal_ManyValues(t *testing.T) {
	t.Parallel()
	var vals []binaryAppenderValue
	var want []byte
	for i := range 60 {
		b := bytes.Repeat([]byte{byte(i)}, i*17%120)
		vals = append(vals, binaryAppenderValue{data: b})
		want = append(append(want, 0x04, byte(len(b))), b...)
	}
	got, err := ber.Marshal(vals)
	if err != nil || !bytes.HasSuffix(got, want) {
		t.Errorf("Marshal() = (% X, %v), want contents % X", got, err, want)
	}
}

func TestMarshalEncode(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	e := tlv.NewEncoder(&buf)
	if err := ber.MarshalEncode(e, 5); err != nil {
		t.Fatalf("MarshalEncode(5) error = %v", err)
	}
	if e.StackDepth() != 0 || e.OutputOffset() != 3 {
		t.Errorf("state after MarshalEncode: depth=%d offset=%d, want 0, 3", e.StackDepth(), e.OutputOffset())
	}
	if err := ber.MarshalEncode(e, true, asn1.Implicit(asn1.ClassContextSpecific|1)); err != nil {
		t.Fatalf("MarshalEncode(true) error = %v", err)
	}
	if want := []byte{0x02, 0x01, 0x05, 0x81, 0x01, 0xFF}; !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("MarshalEncode() wrote % X, want % X", buf.Bytes(), want)
	}
}

func TestSequence(t *testing.T) {
	t.Parallel()
	var s ber.Sequence
	s.Append(5)
	s.Append("A", asn1.Implicit(asn1.ClassContextSpecific|0))
	s.Append(true, asn1.Explicit(asn1.ClassContextSpecific|1))
	got, err := ber.Marshal(&s)
	want := []byte{0x30, 0x0B, 0x02, 0x01, 0x05, 0x80, 0x01, 'A', 0xA1, 0x03, 0x01, 0x01, 0xFF}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Marshal(Sequence) = (% X, %v), want % X", got, err, want)
	}

	t.Run("Tag", func(t *testing.T) {
		t.Parallel()
		s := ber.Sequence{Tag: asn1.TagSet}
		s.Append(5)
		if got, err := ber.Marshal(&s); err != nil || !bytes.Equal(got, []byte{0x31, 0x03, 0x02, 0x01, 0x05}) {
			t.Errorf("Marshal(SET Sequence) = (% X, %v)", got, err)
		}
	})

	t.Run("Error", func(t *testing.T) {
		t.Parallel()
		var s ber.Sequence
		s.Append(make(chan int))
		if _, _, err := s.MarshalBER(asn1.Options{}); !errors.As(err, new(*asn1.UnsupportedTypeError)) {
			t.Errorf("MarshalBER() error = %v, want UnsupportedTypeError", err)
		}
	})

	t.Run("IndefiniteElement", func(t *testing.T) {
		t.Parallel()
		var s ber.Sequence
		s.Append(marshalerFunc(func(asn1.Options) (tlv.Header, ber.DataValue, error) {
			return tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, ber.DataValueFunc(writeEmpty), nil
		}))
		if h, _, err := s.MarshalBER(asn1.Options{}); err != nil || h.Length != tlv.LengthIndefinite {
			t.Errorf("MarshalBER() = (%v, %v), want LengthIndefinite", h, err)
		}
	})
}

func TestMarshaler(t *testing.T) {
	t.Parallel()
	null := tlv.Header{Tag: asn1.TagNull}
	makeM := func(h tlv.Header, write ber.DataValueFunc) marshalerFunc {
		return func(asn1.Options) (tlv.Header, ber.DataValue, error) { return h, write, nil }
	}

	tests := map[string]struct {
		m       ber.Marshaler
		opts    []asn1.Option
		want    []byte
		wantErr bool
	}{
		"Primitive": {m: makeM(null, writeEmpty), want: []byte{0x05, 0x00}},
		"Implicit": {
			m:    makeM(null, writeEmpty),
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinNull}), asn1.Implicit(asn1.ClassContextSpecific | 2)},
			want: []byte{0x82, 0x00},
		},
		"Explicit": {
			m:    makeM(null, writeEmpty),
			opts: []asn1.Option{asn1.Explicit(asn1.ClassContextSpecific | 2)},
			want: []byte{0xA2, 0x02, 0x05, 0x00},
		},
		"ConstructedIndefinite": {
			m: makeM(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, func(e *tlv.Encoder, h tlv.Header) error {
				if _, err := e.WriteHeader(h); err != nil {
					return err
				}
				for i := range 2 {
					if err := ber.MarshalEncode(e, i); err != nil {
						return err
					}
				}
				_, err := e.WriteHeader(tlv.EndOfContents)
				return err
			}),
			want: []byte{0x30, 0x80, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x00, 0x00},
		},
		"MissingTag":          {m: makeM(tlv.Header{}, writeEmpty), wantErr: true},
		"IndefinitePrimitive": {m: makeM(tlv.Header{Tag: asn1.TagOctetString, Length: tlv.LengthIndefinite}, writeEmpty), wantErr: true},
		"WrongHeader": {
			m: makeM(null, func(e *tlv.Encoder, _ tlv.Header) error {
				_, err := e.WriteHeader(tlv.Header{Tag: asn1.TagBoolean})
				return err
			}),
			wantErr: true,
		},
		"NoValue": {m: makeM(null, func(*tlv.Encoder, tlv.Header) error { return nil }), wantErr: true},
		"TwoValues": {
			m: makeM(null, func(e *tlv.Encoder, h tlv.Header) error {
				if _, err := e.WriteHeader(h); err != nil {
					return err
				}
				_, err := e.WriteHeader(h)
				return err
			}),
			wantErr: true,
		},
		"SchemaTagMismatch": {
			m:       makeM(null, writeEmpty),
			opts:    []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinInteger})},
			wantErr: true,
		},
		"ImplicitSchemaTagMismatch": {
			m:       makeM(null, writeEmpty),
			opts:    []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinSequence}), asn1.Implicit(asn1.ClassContextSpecific | 2)},
			wantErr: true,
		},
		"Partial": {
			m: makeM(tlv.Header{Tag: asn1.TagOctetString, Length: 2}, func(e *tlv.Encoder, h tlv.Header) error {
				w, err := e.WriteHeader(h)
				if err != nil {
					return err
				}
				return w.WriteByte(0x01)
			}),
			wantErr: true,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ber.Marshal(tt.m, tt.opts...)
			if tt.wantErr {
				if err == nil {
					t.Errorf("Marshal() = % X, want error", got)
				}
				return
			}
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Errorf("Marshal() = (% X, %v), want % X", got, err, tt.want)
			}
		})
	}

	t.Run("ErrorWrapping", func(t *testing.T) {
		t.Parallel()
		_, err := ber.Marshal(marshalerFunc(func(asn1.Options) (tlv.Header, ber.DataValue, error) {
			return tlv.Header{}, nil, errTest
		}))
		if !errors.As(err, new(*ber.EncodeError)) || !errors.Is(err, errTest) {
			t.Errorf("Marshal() error = %v, want EncodeError wrapping %v", err, errTest)
		}
	})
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
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := marshalerFunc(func(asn1.Options) (tlv.Header, ber.DataValue, error) {
				return ber.MarshalPrimitive(tag, tc.length, strings.NewReader(tc.contents))
			})
			got, err := ber.Marshal(m)
			if tc.wantErr {
				if err == nil {
					t.Errorf("Marshal() = % X, want error", got)
				}
				return
			}
			if err != nil || !bytes.Equal(got, []byte{0x4F, 0x02, 'h', 'i'}) {
				t.Errorf("Marshal() = (% X, %v), want 4F 02 68 69", got, err)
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
		size     int
		opts     []asn1.Option
		want     []byte
	}{
		"Primitive":        {"hi", 2, 0, nil, []byte{0x4F, 0x02, 'h', 'i'}},
		"NoSegments":       {"abcdefgh", 8, 0, nil, []byte{0x4F, 0x08, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}},
		"SegmentSizeShort": {"abc", 3, 3, nil, []byte{0x4F, 0x03, 'a', 'b', 'c'}},
		"Segments":         {"abcdefgh", 8, 3, nil, append([]byte{0x6F, 0x0E}, segments...)},
		"Indefinite":       {"abcdefgh", 8, 3, []asn1.Option{tlv.RequireIndefiniteLength(true)}, slices.Concat([]byte{0x6F, 0x80}, segments, []byte{0x00, 0x00})},
		"Implicit": {"abcdefgh", 8, 3, []asn1.Option{
			asn1.WithSchema((&asn1.Schema{Builtin: asn1.BuiltinOctetString}).With(asn1.Implicit(tag))),
			asn1.Implicit(asn1.ClassContextSpecific | 1),
		}, append([]byte{0xA1, 0x0E}, segments...)},
		"TooShort":       {"abcdefg", 8, 3, nil, nil},
		"TooShortMiddle": {"ab", 8, 3, nil, nil},
		"TooLong":        {"abcdefghi", 8, 3, nil, nil},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := marshalerFunc(func(asn1.Options) (tlv.Header, ber.DataValue, error) {
				return ber.MarshalOctetString(tag, tc.length, strings.NewReader(tc.contents), tc.size)
			})
			got, err := ber.Marshal(m, tc.opts...)
			if tc.want == nil {
				if err == nil {
					t.Errorf("Marshal() = % X, want error", got)
				}
				return
			}
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Errorf("Marshal() = (% X, %v), want % X", got, err, tc.want)
			}
		})
	}
}

func TestMarshal_InvalidOptions(t *testing.T) {
	t.Parallel()
	schema, implicit := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinOpen}), asn1.Implicit(asn1.ClassContextSpecific|0)
	raw := ber.RawValue{0x80, 0x01, 0x05}
	if _, err := ber.Marshal(raw, schema, implicit); err == nil {
		t.Error("Marshal() = nil, want error")
	}
	var s ber.Sequence
	s.Append(raw, schema, implicit)
	if _, _, err := s.MarshalBER(asn1.Options{}); err == nil {
		t.Error("Sequence.MarshalBER() = nil, want error")
	}
}
