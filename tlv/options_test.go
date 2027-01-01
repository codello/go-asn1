package tlv_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func TestOptions(t *testing.T) {
	t.Parallel()
	type value struct{ v, ok bool }
	unset, isFalse, isTrue := value{}, value{false, true}, value{true, true}
	definite, indefinite := tlv.RequireDefiniteLength(true), tlv.RequireIndefiniteLength(true)

	tests := map[string]struct {
		opts                          []asn1.Option
		minimal, definite, indefinite value
	}{
		"Default":                 {nil, unset, unset, unset},
		"Minimal":                 {[]asn1.Option{tlv.RequireMinimalLength(true)}, isTrue, unset, unset},
		"LaterOverrides":          {[]asn1.Option{tlv.RequireMinimalLength(true), tlv.RequireMinimalLength(false)}, isFalse, unset, unset},
		"DefiniteAfterIndefinite": {[]asn1.Option{indefinite, definite}, unset, isTrue, isFalse},
		"IndefiniteAfterDefinite": {[]asn1.Option{definite, indefinite}, unset, isFalse, isTrue},
		"DefiniteFalse":           {[]asn1.Option{indefinite, tlv.RequireDefiniteLength(false)}, unset, isFalse, isTrue},
		"IndefiniteFalse":         {[]asn1.Option{definite, tlv.RequireIndefiniteLength(false)}, unset, isTrue, isFalse},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, o := range []asn1.Options{tlv.NewDecoder(nil, tt.opts...).Options(), tlv.NewEncoder(nil, tt.opts...).Options()} {
				if v, ok := asn1.GetOption(o, tlv.RequireMinimalLength); (value{v, ok}) != tt.minimal {
					t.Errorf("GetOption(RequireMinimalLength) = (%t, %t), want (%t, %t)", v, ok, tt.minimal.v, tt.minimal.ok)
				}
				if v, ok := asn1.GetOption(o, tlv.RequireDefiniteLength); (value{v, ok}) != tt.definite {
					t.Errorf("GetOption(RequireDefiniteLength) = (%t, %t), want (%t, %t)", v, ok, tt.definite.v, tt.definite.ok)
				}
				if v, ok := asn1.GetOption(o, tlv.RequireIndefiniteLength); (value{v, ok}) != tt.indefinite {
					t.Errorf("GetOption(RequireIndefiniteLength) = (%t, %t), want (%t, %t)", v, ok, tt.indefinite.v, tt.indefinite.ok)
				}
			}
		})
	}
}

func TestOptions_ResetClears(t *testing.T) {
	t.Parallel()
	d := tlv.NewDecoder(nil, tlv.RequireMinimalLength(true))
	d.Reset(nil)
	if d.Options() != (asn1.Options{}) {
		t.Errorf("Decoder.Options() after Reset = %+v, want zero", d.Options())
	}
	e := tlv.NewEncoder(io.Discard, tlv.RequireDefiniteLength(true))
	e.Reset(io.Discard)
	if e.Options() != (asn1.Options{}) {
		t.Errorf("Encoder.Options() after Reset = %+v, want zero", e.Options())
	}
}

func TestDecoder_Options(t *testing.T) {
	t.Parallel()
	minimal := tlv.RequireMinimalLength(true)
	definite := tlv.RequireDefiniteLength(true)
	indefinite := tlv.RequireIndefiniteLength(true)

	tests := map[string]struct {
		data    []byte
		opt     asn1.Option
		wantErr bool
	}{
		"MinimalLongForm":       {append([]byte{0x04, 0x81, 0x80}, make([]byte, 128)...), minimal, false},
		"LongFormNotNeeded":     {[]byte{0x04, 0x81, 0x01, 0xAA}, minimal, true},
		"LeadingZero":           {append([]byte{0x04, 0x82, 0x00, 0x80}, make([]byte, 128)...), minimal, true},
		"IndefiniteIsMinimal":   {[]byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}, minimal, false},
		"Definite":              {[]byte{0x30, 0x02, 0x05, 0x00}, definite, false},
		"DefiniteGotIndefinite": {[]byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}, definite, true},
		"Indefinite":            {[]byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}, indefinite, false},
		"IndefiniteGotDefinite": {[]byte{0x30, 0x02, 0x05, 0x00}, indefinite, true},
		"IndefinitePrimitive":   {[]byte{0x04, 0x01, 0xAA}, indefinite, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := readElements(tlv.NewDecoder(bytes.NewReader(tt.data), tt.opt))
			if tt.wantErr && !errors.As(err, new(*tlv.SyntaxError)) {
				t.Errorf("error = %v, want SyntaxError", err)
			} else if !tt.wantErr && err != nil {
				t.Errorf("error = %v", err)
			}
		})
	}
}

func TestEncoder_Options(t *testing.T) {
	t.Parallel()
	t.Run("DefiniteRejectsIndefinite", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard, tlv.RequireDefiniteLength(true))
		_, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite})
		if _, ok := errors.AsType[*tlv.SyntaxError](err); !ok {
			t.Errorf("WriteHeader() error = %v, want SyntaxError", err)
		}
	})
	t.Run("IndefiniteConvertsDefinite", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		e := tlv.NewEncoder(&out, tlv.RequireIndefiniteLength(true))
		for _, h := range []tlv.Header{{Tag: asn1.TagSequence, Constructed: true, Length: 2}, {Tag: asn1.TagNull}, {}} {
			if _, err := e.WriteHeader(h); err != nil {
				t.Fatalf("WriteHeader(%v) error = %v", h, err)
			}
		}
		if want := []byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}; !bytes.Equal(out.Bytes(), want) {
			t.Errorf("output = % X, want % X", out.Bytes(), want)
		}
	})
	t.Run("WriteRawValueDoesNotConvert", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard, tlv.RequireMinimalLength(true))
		if err := e.WriteRawValue([]byte{0x04, 0x81, 0x01, 0xAA}); !errors.As(err, new(*tlv.SyntaxError)) {
			t.Errorf("WriteRawValue() error = %v, want SyntaxError", err)
		}
	})
}

func TestCopy_Options(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data    []byte
		opts    []asn1.Option
		want    []byte
		wantErr bool
	}{
		"Minimal": {
			data: []byte{0x30, 0x81, 0x03, 0x04, 0x01, 0xAA, 0x04, 0x82, 0x00, 0x01, 0xAA},
			opts: []asn1.Option{tlv.RequireMinimalLength(true)},
			want: []byte{0x30, 0x03, 0x04, 0x01, 0xAA, 0x04, 0x01, 0xAA},
		},
		"MinimalInDefinite": {
			data:    []byte{0x30, 0x81, 0x05, 0x04, 0x82, 0x00, 0x01, 0xAA},
			opts:    []asn1.Option{tlv.RequireMinimalLength(true)},
			wantErr: true,
		},
		"Indefinite": {
			data: []byte{0x30, 0x05, 0x24, 0x03, 0x04, 0x01, 0xAA},
			opts: []asn1.Option{tlv.RequireIndefiniteLength(true)},
			want: []byte{0x30, 0x80, 0x24, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00, 0x00, 0x00},
		},
		"IndefiniteAndMinimal": {
			data: []byte{0x30, 0x81, 0x05, 0x04, 0x82, 0x00, 0x01, 0xAA},
			opts: []asn1.Option{tlv.RequireIndefiniteLength(true), tlv.RequireMinimalLength(true)},
			want: []byte{0x30, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00},
		},
		"Definite": {
			data:    []byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00},
			opts:    []asn1.Option{tlv.RequireDefiniteLength(true)},
			wantErr: true,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			err := tlv.Copy(tlv.NewEncoder(&out, tt.opts...), tlv.NewDecoder(bytes.NewReader(tt.data)))
			if tt.wantErr {
				if _, ok := errors.AsType[*tlv.SyntaxError](err); !ok {
					t.Errorf("Copy() error = %v, want SyntaxError", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Copy() error = %v", err)
			}
			if !bytes.Equal(out.Bytes(), tt.want) {
				t.Errorf("Copy() wrote % X, want % X", out.Bytes(), tt.want)
			}
		})
	}
}
