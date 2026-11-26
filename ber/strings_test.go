// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

// stringReaderTests contains BER-encoded strings and their expected content.
// A nil want indicates that reading results in a [SyntaxError].
var stringReaderTests = map[string]struct {
	data []byte
	want []byte
}{
	"Primitive": {[]byte{0x04, 0x03, 0x54, 0x65, 0x65}, []byte("Tee")},
	"Constructed": {[]byte{0x33, 0x0f,
		0x04, 0x05, 0x54, 0x65, 0x73, 0x74, 0x20,
		0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []byte("Test " + "User 1")},
	"IndefiniteLength": {[]byte{0x33, 0x80,
		0x04, 0x05, 0x54, 0x65, 0x73, 0x74, 0x20,
		0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31,
		0x00, 0x00}, []byte("Test " + "User 1")},
	"EmptyString": {[]byte{0x33, 0x10,
		0x04, 0x00, // empty primitive
		0x24, 0x00, // empty constructed
		0x24, 0x80, 0x00, 0x00, // empty indefinite constructed
		0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []byte("User 1")},
	"NestedConstructed": {[]byte{0x33, 0x10,
		0x24, 0x06, 0x24, 0x04, 0x04, 0x02, 0x54, 0x65,
		0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []byte("TeUser 1")},
	"StringTagSegment": {[]byte{0x33, 0x05,
		0x13, 0x03, 0x54, 0x65, 0x65}, nil},
	"HeaderMismatch": {[]byte{0x33, 0x06,
		0x0C, 0x04, 0x54, 0x65, 0x73, 0x74}, nil},
}

func TestStringReader_Read(t *testing.T) {
	t.Parallel()
	testStringReader(t, func(r *StringReader) ([]byte, error) { return io.ReadAll(r) })
}

func TestStringReader_ReadByte(t *testing.T) {
	t.Parallel()
	testStringReader(t, func(r *StringReader) ([]byte, error) {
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
	})
}

func TestStringReader_AppendTo(t *testing.T) {
	t.Parallel()
	testStringReader(t, func(r *StringReader) ([]byte, error) {
		b, err := r.AppendTo([]byte("prefix"))
		if !bytes.HasPrefix(b, []byte("prefix")) {
			t.Errorf("r.AppendTo() = %q, want prefix %q", b, "prefix")
		}
		return bytes.TrimPrefix(b, []byte("prefix")), err
	})
}

func TestStringReader_ReadString(t *testing.T) {
	t.Parallel()
	testStringReader(t, func(r *StringReader) ([]byte, error) {
		s, err := r.ReadString()
		return []byte(s), err
	})
}

// testStringReader runs readAll against all stringReaderTests. readAll must
// read the entire content of r. After the string, the decoder must continue
// with the next data value.
func testStringReader(t *testing.T, readAll func(*StringReader) ([]byte, error)) {
	t.Helper()
	for name, tc := range stringReaderTests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(append(bytes.Clone(tc.data), 0x05, 0x00)))
			r, err := NewStringReader(d)
			if err != nil {
				t.Fatalf("NewStringReader() error = %v", err)
			}
			got, err := readAll(r)
			if tc.want == nil {
				if !errors.As(err, new(*SyntaxError)) {
					t.Errorf("error = %v, wantErr %v", err, &SyntaxError{})
				}
				return
			} else if err != nil {
				t.Fatalf("error = %v, wantErr nil", err)
			}
			if !bytes.Equal(tc.want, got) {
				t.Errorf("got = %s, want = %s", got, tc.want)
			}
			if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("d.ReadHeader() after the string = %v, %v, want %v, nil", h, err, asn1.TagNull)
			}
		})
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
			0x04, 0x00, // empty primitive
			0x24, 0x00, // empty constructed
			0x24, 0x80, 0x00, 0x00, // empty indefinite constructed
			0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []int{0, 6}, false},
		"NestedConstructed": {[]byte{0x24, 0x10,
			0x24, 0x06, 0x24, 0x04, 0x04, 0x02, 0x54, 0x65,
			0x04, 0x06, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31}, []int{2, 6}, false},
		"HeaderMismatch": {[]byte{0x24, 0x06,
			0x0C, 0x04, 0x54, 0x65, 0x73, 0x74}, []int{}, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(append(bytes.Clone(tc.data), 0x05, 0x00)))
			r, err := NewStringReader(d)
			if err != nil {
				t.Fatalf("NewStringReader() error = %v", err)
			}
			lens := []int{}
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
				if !errors.As(err, new(*SyntaxError)) {
					t.Errorf("Segments() error = %v, wantErr %v", err, &SyntaxError{})
				}
				return
			} else if err != nil {
				t.Fatalf("Segments() error = %v, wantErr nil", err)
			}
			if !slices.Equal(tc.lens, lens) {
				t.Errorf("Segments() = %v, want = %v", lens, tc.lens)
			}
			if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("d.ReadHeader() after the string = %v, %v, want %v, nil", h, err, asn1.TagNull)
			}
		})
	}
	t.Run("NotReadCompletely", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader(stringReaderTests["Constructed"].data))
		r, err := NewStringReader(d)
		if err != nil {
			t.Fatalf("NewStringReader() error = %v", err)
		}
		for _, segErr := range r.Segments() {
			if err = segErr; err != nil {
				break
			}
		}
		if err == nil {
			t.Errorf("Segments() error = nil, want error")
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
				t.Fatalf("d.PeekHeader() error = %v", err)
			}
			r, err := NewStringReader(d)
			if err != nil {
				t.Fatalf("NewStringReader() error = %v", err)
			}
			if r.Header() != want || r.Constructed() != want.Constructed {
				t.Errorf("r.Header(), r.Constructed() = %v, %t, want %v, %t", r.Header(), r.Constructed(), want, want.Constructed)
			}
		}
	})
	t.Run("EndOfContents", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x00}))
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatalf("d.ReadHeader() error = %v", err)
		}
		if _, err := NewStringReader(d); !errors.As(err, new(*SyntaxError)) {
			t.Errorf("NewStringReader() error = %v, want SyntaxError", err)
		}
		// the decoder has not advanced
		if h, _, err := d.ReadHeader(); err != nil || h.Tag != tlv.TagEndOfContents {
			t.Errorf("d.ReadHeader() = %v, %v, want end-of-contents", h, err)
		}
	})
	t.Run("EOF", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader(nil))
		if _, err := NewStringReader(d); err != io.EOF {
			t.Errorf("NewStringReader() error = %v, want %v", err, io.EOF)
		}
	})
}

func TestStringReader_Tag(t *testing.T) {
	t.Parallel()
	// a constructed PrintableString with PrintableString segments
	data := stringReaderTests["StringTagSegment"].data
	tests := map[string]struct {
		tag     asn1.Tag
		wantErr bool
	}{
		"Default":    {asn1.TagOctetString, true},
		"SegmentTag": {asn1.TagPrintableString, false},
		"NoCheck":    {0, false},
		"OtherTag":   {asn1.TagUTF8String, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, err := NewStringReader(tlv.NewDecoder(bytes.NewReader(data)))
			if err != nil {
				t.Fatalf("NewStringReader() error = %v", err)
			}
			if r.Tag != asn1.TagOctetString {
				t.Errorf("NewStringReader().Tag = %s, want %s", r.Tag, asn1.TagOctetString)
			}
			r.Tag = tc.tag
			got, err := r.ReadString()
			if tc.wantErr {
				if !errors.As(err, new(*SyntaxError)) {
					t.Errorf("r.ReadString() error = %v, want SyntaxError", err)
				}
				return
			}
			if err != nil || got != "Tee" {
				t.Errorf("r.ReadString() = %q, %v, want %q, nil", got, err, "Tee")
			}
		})
	}
}

func TestStringReader_SegmentHeader(t *testing.T) {
	t.Parallel()
	// with disabled tag checks, the header shows the tag of each segment
	r, err := NewStringReader(tlv.NewDecoder(bytes.NewReader(stringReaderTests["StringTagSegment"].data)))
	if err != nil {
		t.Fatalf("NewStringReader() error = %v", err)
	}
	r.Tag = 0
	for seg, err := range r.Segments() {
		if err != nil {
			t.Fatalf("Segments() error = %v", err)
		}
		if h := seg.Header(); h.Tag != asn1.TagPrintableString || h.Length != 3 {
			t.Errorf("seg.Header() = %s, want %s with length 3", h, asn1.TagPrintableString)
		}
		if _, err = seg.Discard(seg.Len()); err != nil {
			t.Fatalf("seg.Discard() error = %v", err)
		}
	}
}
