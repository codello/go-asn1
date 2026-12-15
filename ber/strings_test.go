// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// stringReaderTests contains BER-encoded strings and their expected content.
// A nil want indicates that reading results in a SyntaxError.
var stringReaderTests = map[string]struct {
	data []byte
	want []byte
}{
	"Primitive": {[]byte{0x04, 0x03, 0x54, 0x65, 0x65}, []byte("Tee")},
	"Constructed": {[]byte{0x33, 0x0f,
		0x04, 0x05, 0x54, 0x65, 0x73, 0x74, 0x20,
		0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []byte("Test User 1")},
	"IndefiniteLength": {[]byte{0x33, 0x80,
		0x04, 0x05, 0x54, 0x65, 0x73, 0x74, 0x20,
		0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31,
		0x00, 0x00}, []byte("Test User 1")},
	"EmptyString": {[]byte{0x33, 0x10,
		0x04, 0x00,
		0x24, 0x00,
		0x24, 0x80, 0x00, 0x00,
		0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []byte("User 1")},
	"NestedConstructed": {[]byte{0x33, 0x10,
		0x24, 0x06, 0x24, 0x04, 0x04, 0x02, 0x54, 0x65,
		0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []byte("TeUser 1")},
	"StringTagSegment": {[]byte{0x33, 0x05, 0x13, 0x03, 0x54, 0x65, 0x65}, nil},
	"HeaderMismatch":   {[]byte{0x33, 0x06, 0x0C, 0x04, 0x54, 0x65, 0x73, 0x74}, nil},
}

func TestStringReader(t *testing.T) {
	t.Parallel()
	readers := map[string]func(*ber.StringReader) ([]byte, error){
		"Read": func(r *ber.StringReader) ([]byte, error) { return io.ReadAll(r) },
		"ReadByte": func(r *ber.StringReader) ([]byte, error) {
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
		"AppendTo": func(r *ber.StringReader) ([]byte, error) {
			b, err := r.AppendTo([]byte("prefix"))
			if !bytes.HasPrefix(b, []byte("prefix")) {
				return nil, errors.New("AppendTo dropped prefix")
			}
			return bytes.TrimPrefix(b, []byte("prefix")), err
		},
		"ReadString": func(r *ber.StringReader) ([]byte, error) {
			s, err := r.ReadString()
			return []byte(s), err
		},
	}
	for rName, readAll := range readers {
		for name, tc := range stringReaderTests {
			t.Run(rName+"/"+name, func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(bytes.NewReader(append(bytes.Clone(tc.data), 0x05, 0x00)))
				r, err := ber.NewStringReader(d)
				if err != nil {
					t.Fatalf("NewStringReader() error = %v", err)
				}
				got, err := readAll(r)
				if tc.want == nil {
					if !errors.As(err, new(*ber.SyntaxError)) {
						t.Errorf("error = %v, want SyntaxError", err)
					}
					return
				}
				if err != nil || !bytes.Equal(got, tc.want) {
					t.Fatalf("got = (%q, %v), want %q", got, err, tc.want)
				}
				if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
					t.Errorf("next ReadHeader() = (%v, %v), want NULL", h, err)
				}
			})
		}
	}
}

func TestStringReader_Segments(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data    []byte
		lens    []int
		wantErr bool
	}{
		"Primitive":      {[]byte{0x04, 0x03, 0x54, 0x65, 0x65}, []int{3}, false},
		"EmptyPrimitive": {[]byte{0x04, 0x00}, []int{0}, false},
		"Constructed": {[]byte{0x24, 0x0f,
			0x04, 0x05, 0x54, 0x65, 0x73, 0x74, 0x20,
			0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []int{5, 6}, false},
		"IndefiniteLength": {[]byte{0x24, 0x80,
			0x04, 0x05, 0x54, 0x65, 0x73, 0x74, 0x20,
			0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31,
			0x00, 0x00}, []int{5, 6}, false},
		"EmptySegments": {[]byte{0x24, 0x10,
			0x04, 0x00, 0x24, 0x00, 0x24, 0x80, 0x00, 0x00,
			0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []int{0, 6}, false},
		"NestedConstructed": {[]byte{0x24, 0x10,
			0x24, 0x06, 0x24, 0x04, 0x04, 0x02, 0x54, 0x65,
			0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []int{2, 6}, false},
		"HeaderMismatch": {[]byte{0x24, 0x06, 0x0C, 0x04, 0x54, 0x65, 0x73, 0x74}, nil, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(append(bytes.Clone(tc.data), 0x05, 0x00)))
			r, err := ber.NewStringReader(d)
			if err != nil {
				t.Fatalf("NewStringReader() error = %v", err)
			}
			var lens []int
			for seg, segErr := range r.Segments() {
				if err = segErr; err != nil {
					break
				}
				lens = append(lens, seg.Len())
				if _, err = seg.Discard(seg.Len()); err != nil {
					break
				}
			}
			if tc.wantErr {
				if !errors.As(err, new(*ber.SyntaxError)) {
					t.Errorf("Segments() error = %v, want SyntaxError", err)
				}
				return
			}
			if err != nil || !slices.Equal(lens, tc.lens) {
				t.Fatalf("Segments() = (%v, %v), want %v", lens, err, tc.lens)
			}
			if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("next ReadHeader() = (%v, %v), want NULL", h, err)
			}
		})
	}
	t.Run("NotReadCompletely", func(t *testing.T) {
		t.Parallel()
		r, err := ber.NewStringReader(tlv.NewDecoder(bytes.NewReader(stringReaderTests["Constructed"].data)))
		if err != nil {
			t.Fatal(err)
		}
		for _, segErr := range r.Segments() {
			if err = segErr; err != nil {
				break
			}
		}
		if err == nil {
			t.Error("Segments() without consuming segment succeeded, want error")
		}
	})
}

func TestNewStringReader(t *testing.T) {
	t.Parallel()
	t.Run("Header", func(t *testing.T) {
		t.Parallel()
		for _, data := range [][]byte{stringReaderTests["Primitive"].data, stringReaderTests["Constructed"].data} {
			d := tlv.NewDecoder(bytes.NewReader(data))
			want, err := d.PeekHeader()
			if err != nil {
				t.Fatal(err)
			}
			r, err := ber.NewStringReader(d)
			if err != nil || r.Header() != want || r.Constructed() != want.Constructed {
				t.Errorf("NewStringReader() = (%v, %t, %v), want (%v, %t, nil)", r.Header(), r.Constructed(), err, want, want.Constructed)
			}
		}
	})
	t.Run("EndOfContents", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x00}))
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatal(err)
		}
		if _, err := ber.NewStringReader(d); !errors.As(err, new(*ber.SyntaxError)) {
			t.Errorf("NewStringReader() error = %v, want SyntaxError", err)
		}
		if h, _, err := d.ReadHeader(); err != nil || h.Tag != tlv.TagEndOfContents {
			t.Errorf("ReadHeader() = (%v, %v), want EOC", h, err)
		}
	})
	t.Run("EOF", func(t *testing.T) {
		t.Parallel()
		if _, err := ber.NewStringReader(tlv.NewDecoder(bytes.NewReader(nil))); err != io.EOF {
			t.Errorf("NewStringReader() error = %v, want io.EOF", err)
		}
	})
}

func TestStringReader_Tag(t *testing.T) {
	t.Parallel()
	data := stringReaderTests["StringTagSegment"].data
	for name, tc := range map[string]struct {
		tag     asn1.Tag
		wantErr bool
	}{
		"Default":    {asn1.TagOctetString, true},
		"SegmentTag": {asn1.TagPrintableString, false},
		"NoCheck":    {0, false},
		"OtherTag":   {asn1.TagUTF8String, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, err := ber.NewStringReader(tlv.NewDecoder(bytes.NewReader(data)))
			if err != nil {
				t.Fatal(err)
			}
			if r.Tag != asn1.TagOctetString {
				t.Errorf("default Tag = %s, want %s", r.Tag, asn1.TagOctetString)
			}
			r.Tag = tc.tag
			got, err := r.ReadString()
			if tc.wantErr {
				if !errors.As(err, new(*ber.SyntaxError)) {
					t.Errorf("ReadString() error = %v, want SyntaxError", err)
				}
				return
			}
			if err != nil || got != "Tee" {
				t.Errorf("ReadString() = (%q, %v), want \"Tee\"", got, err)
			}
		})
	}

	t.Run("SegmentHeader", func(t *testing.T) {
		t.Parallel()
		r, err := ber.NewStringReader(tlv.NewDecoder(bytes.NewReader(data)))
		if err != nil {
			t.Fatal(err)
		}
		r.Tag = 0
		for seg, err := range r.Segments() {
			if err != nil {
				t.Fatal(err)
			}
			if h := seg.Header(); h.Tag != asn1.TagPrintableString || h.Length != 3 {
				t.Errorf("seg.Header() = %s, want PrintableString:3", h)
			}
			if _, err = seg.Discard(seg.Len()); err != nil {
				t.Fatal(err)
			}
		}
	})
}
