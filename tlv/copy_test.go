// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"codello.dev/asn1"
)

// onlyReader hides all methods of a reader except Read. A Decoder on it uses
// its own buffering.
type onlyReader struct{ io.Reader }

// onlyWriter hides all methods of a writer except Write. An Encoder on it uses
// its own buffering.
type onlyWriter struct{ io.Writer }

func TestCopy(t *testing.T) {
	t.Parallel()
	tests := map[string][]byte{
		"Empty":     {},
		"Primitive": {0x02, 0x01, 0x05},
		"Several":   {0x02, 0x01, 0x05, 0x05, 0x00, 0x04, 0x02, 0xAA, 0xBB},
		"Definite":  {0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF},
		"Indefinite": {0x30, 0x80, 0x02, 0x01, 0x05, 0x24, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00,
			0x00, 0x00},
		"LongFormTag": {0xBF, 0x81, 0x00, 0x03, 0x80, 0x01, 0x07},
		// The lengths are not minimally encoded. The definite length of the
		// SEQUENCE is only valid with these encodings.
		"LongFormLength": {0x30, 0x81, 0x09, 0x04, 0x82, 0x00, 0x02, 0xAA, 0xBB, 0x30, 0x81, 0x00, 0x05, 0x00},
		"LeadingZeros":   {0x04, 0x84, 0x00, 0x00, 0x00, 0x01, 0xAA},
		"LargeContents":  append([]byte{0x04, 0x82, 0x9C, 0x40}, bytes.Repeat([]byte{0xAA}, 40000)...),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, buffered := range []bool{false, true} {
				var r io.Reader = bytes.NewReader(data)
				var out bytes.Buffer
				var w io.Writer = &out
				if buffered {
					r, w = onlyReader{r}, onlyWriter{w}
				}
				e := NewEncoder(w)
				if err := Copy(e, NewDecoder(r)); err != nil {
					t.Fatalf("Copy() (buffered %t) error = %v", buffered, err)
				}
				if !bytes.Equal(out.Bytes(), data) {
					t.Errorf("Copy() (buffered %t) wrote % X, want % X", buffered, out.Bytes(), data)
				}
			}
		})
	}
}

func TestCopy_Nested(t *testing.T) {
	t.Parallel()
	tests := map[string][]byte{
		"Definite":   {0x30, 0x07, 0x02, 0x01, 0x05, 0x04, 0x81, 0x01, 0xAA, 0x05, 0x00},
		"Indefinite": {0x30, 0x80, 0x02, 0x01, 0x05, 0x04, 0x81, 0x01, 0xAA, 0x00, 0x00, 0x05, 0x00},
		"Empty":      {0x30, 0x00, 0x05, 0x00},
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(data))
			var out bytes.Buffer
			e := NewEncoder(&out)
			h, _, err := d.ReadHeader()
			if err != nil {
				t.Fatalf("ReadHeader() error = %v", err)
			}
			if _, err = e.WriteHeader(h); err != nil {
				t.Fatalf("WriteHeader() error = %v", err)
			}
			if err = Copy(e, d); err != nil {
				t.Fatalf("Copy() error = %v", err)
			}
			// Copy reads the end-of-contents, but the caller writes it.
			if d.StackDepth() != 0 {
				t.Fatalf("after Copy(), StackDepth() = %d, want 0", d.StackDepth())
			}
			if _, err = e.WriteHeader(Header{}); err != nil {
				t.Fatalf("WriteHeader(EndOfContents) error = %v", err)
			}
			if want := data[:len(data)-2]; !bytes.Equal(out.Bytes(), want) {
				t.Errorf("output = % X, want % X", out.Bytes(), want)
			}
			if h, _, err = d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("ReadHeader() after Copy() = %v, %v, want NULL", h, err)
			}
		})
	}
}

func TestCopyN(t *testing.T) {
	t.Parallel()
	data := []byte{0x02, 0x01, 0x05, 0x30, 0x02, 0x05, 0x00, 0x04, 0x00}
	tests := map[string]struct {
		n       int
		want    int
		wantErr error
		output  []byte
	}{
		"Zero":     {0, 0, nil, nil},
		"Negative": {-1, 0, nil, nil},
		"Two":      {2, 2, nil, data[:7]},
		"All":      {3, 3, nil, data},
		"TooMany":  {4, 3, io.EOF, data},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			n, err := CopyN(NewEncoder(&out), NewDecoder(bytes.NewReader(data)), tt.n)
			if n != tt.want || err != tt.wantErr {
				t.Errorf("CopyN() = %d, %v, want %d, %v", n, err, tt.want, tt.wantErr)
			}
			if !bytes.Equal(out.Bytes(), tt.output) {
				t.Errorf("CopyN() wrote % X, want % X", out.Bytes(), tt.output)
			}
		})
	}
}

func TestCopyN_State(t *testing.T) {
	t.Parallel()
	// The last copied data value is primitive.
	data := []byte{0x30, 0x80, 0x02, 0x01, 0x05, 0x05, 0x00, 0x00, 0x00}
	d := NewDecoder(bytes.NewReader(data))
	e := NewEncoder(io.Discard)
	h, _, _ := d.ReadHeader()
	if _, err := e.WriteHeader(h); err != nil {
		t.Fatalf("WriteHeader() error = %v", err)
	}
	if n, err := CopyN(e, d, 1); n != 1 || err != nil {
		t.Fatalf("CopyN(1) = %d, %v, want 1, nil", n, err)
	}
	if d.StackDepth() != 1 || d.InputOffset() != 5 {
		t.Errorf("d.StackDepth(), d.InputOffset() = %d, %d, want 1, 5", d.StackDepth(), d.InputOffset())
	}
	if e.StackDepth() != 1 || e.OutputOffset() != 5 {
		t.Errorf("e.StackDepth(), e.OutputOffset() = %d, %d, want 1, 5", e.StackDepth(), e.OutputOffset())
	}
}

func TestCopyN_Nested(t *testing.T) {
	t.Parallel()
	data := []byte{0x30, 0x80, 0x02, 0x01, 0x05, 0x05, 0x00, 0x00, 0x00}
	d := NewDecoder(bytes.NewReader(data))
	e := NewEncoder(io.Discard)
	h, _, _ := d.ReadHeader()
	if _, err := e.WriteHeader(h); err != nil {
		t.Fatalf("WriteHeader() error = %v", err)
	}
	if n, err := CopyN(e, d, 1); n != 1 || err != nil {
		t.Fatalf("CopyN(1) = %d, %v, want 1, nil", n, err)
	}
	if n, err := CopyN(e, d, 2); n != 1 || err != io.EOF {
		t.Fatalf("CopyN(2) = %d, %v, want 1, EOF", n, err)
	}
	// CopyN does not read the end-of-contents.
	if h, err := d.PeekHeader(); err != nil || h.Tag != TagEndOfContents || d.StackDepth() != 1 {
		t.Errorf("PeekHeader() after CopyN() = %v, %v at depth %d, want end-of-contents at depth 1", h, err, d.StackDepth())
	}
}

func TestCopy_Errors(t *testing.T) {
	t.Parallel()
	t.Run("InvalidInput", func(t *testing.T) {
		t.Parallel()
		data := []byte{0x30, 0x80, 0x02, 0x01, 0x05, 0x02, 0x80}
		var out bytes.Buffer
		err := Copy(NewEncoder(&out), NewDecoder(bytes.NewReader(data)))
		if _, ok := errors.AsType[*SyntaxError](err); !ok {
			t.Errorf("Copy() error = %v, want SyntaxError", err)
		}
	})
	t.Run("TruncatedInput", func(t *testing.T) {
		t.Parallel()
		data := []byte{0x30, 0x80, 0x04, 0x05, 0x01}
		err := Copy(NewEncoder(io.Discard), NewDecoder(bytes.NewReader(data)))
		if err != io.ErrUnexpectedEOF {
			t.Errorf("Copy() error = %v, want %v", err, io.ErrUnexpectedEOF)
		}
	})
	t.Run("ExceedsParent", func(t *testing.T) {
		t.Parallel()
		// The non-minimal length makes the value 1 byte longer than HeaderSize
		// computes.
		data := []byte{0x04, 0x81, 0x01, 0xAA}
		e := NewEncoder(io.Discard)
		if _, err := e.WriteHeader(Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}); err != nil {
			t.Fatalf("WriteHeader() error = %v", err)
		}
		err := Copy(e, NewDecoder(bytes.NewReader(data)))
		if _, ok := errors.AsType[*SyntaxError](err); !ok {
			t.Fatalf("Copy() error = %v, want SyntaxError", err)
		}
		// The encoder is still usable.
		w, err := e.WriteHeader(Header{Tag: asn1.TagOctetString, Length: 1})
		if err != nil {
			t.Fatalf("WriteHeader() after Copy() error = %v", err)
		}
		if _, err = w.Write([]byte{0xAA}); err != nil {
			t.Fatalf("Write() error = %v", err)
		}
	})
}
