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

	"codello.dev/asn1"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

func TestEncoder_WriteHeader(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		elems []element
		want  []byte
	}{
		"Primitive":        {[]element{{tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}}}, []byte{0x02, 0x01, 0x15}},
		"EmptyPrimitive":   {[]element{{h: tlv.Header{Tag: asn1.TagNull}}}, []byte{0x05, 0x00}},
		"Definite":         {[]element{{h: tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}}, {tlv.Header{Tag: asn1.TagOctetString, Length: 1}, []byte{0x15}}, {h: tlv.EndOfContents}}, []byte{0x30, 0x03, 0x04, 0x01, 0x15}},
		"Indefinite":       {[]element{{h: tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}}, {tlv.Header{Tag: asn1.TagOctetString, Length: 1}, []byte{0x15}}, {h: tlv.EndOfContents}}, []byte{0x30, 0x80, 0x04, 0x01, 0x15, 0x00, 0x00}},
		"LongFormTag":      {[]element{{h: tlv.Header{Tag: 215}}}, []byte{0x1F, 0x81, 0x57, 0x00}},
		"LongFormLength":   {[]element{{tlv.Header{Tag: asn1.TagOctetString, Length: 1000}, make([]byte, 1000)}}, append([]byte{0x04, 0x82, 0x03, 0xE8}, make([]byte, 1000)...)},
		"SeveralTopLevels": {[]element{{h: tlv.Header{Tag: asn1.TagNull}}, {tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{0x15}}}, []byte{0x05, 0x00, 0x02, 0x01, 0x15}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, buffered := range []bool{false, true} {
				var got bytes.Buffer
				var w io.Writer = &got
				if buffered {
					w = onlyWriter{w}
				}
				e := tlv.NewEncoder(w)
				if err := writeElements(e, tt.elems); err != nil {
					t.Fatalf("buffered=%t: error = %v", buffered, err)
				}
				if !bytes.Equal(got.Bytes(), tt.want) || e.OutputOffset() != int64(len(tt.want)) {
					t.Errorf("buffered=%t: output = % X (offset %d), want % X", buffered, got.Bytes(), e.OutputOffset(), tt.want)
				}
			}
		})
	}
}

func TestEncoder_WriteHeader_Invalid(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		elems []element // only the last element is invalid
		want  []byte
	}{
		"NegativeLength":            {[]element{{h: tlv.Header{Tag: asn1.TagOctetString, Length: -5}}}, nil},
		"IndefinitePrimitive":       {[]element{{h: tlv.Header{Tag: asn1.TagOctetString, Length: tlv.LengthIndefinite}}}, nil},
		"HeaderExceedsParent":       {[]element{{h: tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 1}}, {h: tlv.Header{Tag: asn1.TagInteger, Length: 1}}}, []byte{0x30, 0x01}},
		"ElementInEmptyConstructed": {[]element{{h: tlv.Header{Tag: asn1.TagSequence, Constructed: true}}, {h: tlv.Header{Tag: asn1.TagInteger, Length: 1}}}, []byte{0x30, 0x00}},
		"UnexpectedEndOfContents":   {[]element{{h: tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 15}}, {h: tlv.EndOfContents}}, []byte{0x30, 0x0F}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got bytes.Buffer
			e := tlv.NewEncoder(&got)
			last := len(tt.elems) - 1
			if err := writeElements(e, tt.elems[:last]); err != nil {
				t.Fatal(err)
			}
			if _, err := e.WriteHeader(tt.elems[last].h); !errors.As(err, new(*tlv.SyntaxError)) {
				t.Errorf("WriteHeader() error = %v, want SyntaxError", err)
			}
			if !bytes.Equal(got.Bytes(), tt.want) || e.OutputOffset() != int64(len(tt.want)) {
				t.Errorf("output = % X (offset %d), want % X", got.Bytes(), e.OutputOffset(), tt.want)
			}
		})
	}
}

// A failed write can be retried at each byte of the output.
func TestEncoder_TransientError(t *testing.T) {
	t.Parallel()
	want := []byte{0x30, 0x80, 0x04, 0x02, 0xAA, 0xBB, 0x30, 0x02, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00}
	elems, err := readElements(tlv.NewDecoder(bytes.NewReader(want)))
	if err != nil {
		t.Fatal(err)
	}
	for i := range want {
		for _, buffered := range []bool{false, true} {
			var got bytes.Buffer
			var w io.Writer = &errorWriter{buf: &got, n: i, err: errTransient}
			if buffered {
				w = onlyWriter{w}
			}
			e := tlv.NewEncoder(w)
			failures := 0
			for _, elem := range elems {
				val, err := e.WriteHeader(elem.h)
				if errors.Is(err, errTransient) {
					failures++
					val, err = e.WriteHeader(elem.h)
				}
				if err != nil {
					t.Fatalf("offset %d, buffered=%t: WriteHeader(%s) error = %v", i, buffered, elem.h, err)
				}
				for rest := elem.contents; len(rest) > 0; {
					n, err := val.Write(rest)
					if errors.Is(err, errTransient) {
						failures++
					} else if err != nil {
						t.Fatalf("offset %d, buffered=%t: Write() error = %v", i, buffered, err)
					}
					rest = rest[n:]
				}
			}
			if failures != 1 || !bytes.Equal(got.Bytes(), want) {
				t.Errorf("offset %d, buffered=%t: output = % X after %d failures, want % X after 1", i, buffered, got.Bytes(), failures, want)
			}
		}
	}
}

func TestValueWriter(t *testing.T) {
	t.Parallel()

	t.Run("EncoderState", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			headers []tlv.Header
			depth   int
			offset  int64
		}{
			"TopLevel":      {[]tlv.Header{{Tag: asn1.TagOctetString, Length: 2}}, 1, 0},
			"Nested":        {[]tlv.Header{{Tag: asn1.TagSequence, Constructed: true, Length: 4}, {Tag: asn1.TagOctetString, Length: 2}}, 2, 2},
			"EmptyTopLevel": {[]tlv.Header{{Tag: asn1.TagNull}}, 1, 0},
			"EmptyNested":   {[]tlv.Header{{Tag: asn1.TagSequence, Constructed: true, Length: 2}, {Tag: asn1.TagNull}}, 2, 2},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				e := tlv.NewEncoder(io.Discard)
				var val *tlv.ValueWriter
				var err error
				for _, h := range tc.headers {
					if val, err = e.WriteHeader(h); err != nil {
						t.Fatalf("WriteHeader() error = %v", err)
					}
				}
				if e.StackDepth() != tc.depth || e.DataValueOffset() != tc.offset {
					t.Errorf("before write: depth=%d offset=%d, want %d, %d", e.StackDepth(), e.DataValueOffset(), tc.depth, tc.offset)
				}
				if _, err = val.Write(make([]byte, val.Len())); err != nil {
					t.Fatalf("Write() error = %v", err)
				}
				if e.StackDepth() != tc.depth || e.DataValueOffset() != tc.offset {
					t.Errorf("after write: depth=%d offset=%d, want %d, %d", e.StackDepth(), e.DataValueOffset(), tc.depth, tc.offset)
				}
			})
		}
	})

	t.Run("NotWrittenCompletely", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard)
		val, err := e.WriteHeader(tlv.Header{Tag: asn1.TagOctetString, Length: 2})
		if err != nil {
			t.Fatalf("WriteHeader() error = %v", err)
		}
		if err = val.WriteByte(0xAA); err != nil {
			t.Fatalf("WriteByte() error = %v", err)
		}
		if _, err = e.WriteHeader(tlv.Header{Tag: asn1.TagNull}); err == nil {
			t.Error("WriteHeader() after partial write succeeded, want error")
		}
	})

	t.Run("WriteTooLong", func(t *testing.T) {
		t.Parallel()
		var got bytes.Buffer
		e := tlv.NewEncoder(&got)
		w, err := e.WriteHeader(tlv.Header{Tag: asn1.TagOctetString, Length: 2})
		if err != nil {
			t.Fatalf("WriteHeader() error = %v", err)
		}
		if n, err := w.Write([]byte{1, 2, 3}); n != 2 || err == nil {
			t.Errorf("Write() = (%d, %v), want (2, error)", n, err)
		}
		if err := w.WriteByte(4); err == nil {
			t.Error("WriteByte() after full write succeeded, want error")
		}
		if want := []byte{0x04, 0x02, 1, 2}; !bytes.Equal(got.Bytes(), want) {
			t.Errorf("output = %# x, want %# x", got.Bytes(), want)
		}
	})

	t.Run("Header", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard)
		headers := []tlv.Header{
			{Tag: asn1.TagSequence, Constructed: true, Length: 4},
			{Tag: asn1.TagOctetString, Length: 2},
			tlv.EndOfContents,
			{Tag: asn1.TagInteger, Length: 1},
		}
		for i, h := range headers {
			val, err := e.WriteHeader(h)
			if err != nil {
				t.Fatalf("WriteHeader[%d] error = %v", i, err)
			}
			if val == nil {
				continue
			}
			if err = val.WriteByte(0x01); err != nil {
				t.Fatalf("WriteByte[%d] error = %v", i, err)
			}
			if got := val.Header(); got != h {
				t.Errorf("Header[%d] = %s, want %s", i, got, h)
			}
			for val.Len() > 0 {
				if err = val.WriteByte(0x01); err != nil {
					t.Fatalf("WriteByte[%d] error = %v", i, err)
				}
			}
		}
	})
}

func TestEncoder_StackIndexCount(t *testing.T) {
	t.Parallel()
	e := tlv.NewEncoder(io.Discard)
	headers := []tlv.Header{
		{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite},
		{Tag: asn1.TagInteger},
		{Tag: asn1.TagSequence, Constructed: true},
		tlv.EndOfContents,
		tlv.EndOfContents,
		{Tag: asn1.TagInteger},
	}
	want := [][]int{{1, 0}, {1, 1}, {1, 2, 0}, {1, 2}, {1}, {2}}
	for i, h := range headers {
		val, err := e.WriteHeader(h)
		if err != nil {
			t.Fatalf("WriteHeader[%d] error = %v", i, err)
		}
		got := make([]int, e.StackDepth()+1)
		for j := range got {
			_, got[j] = e.StackIndex(j)
		}
		if val != nil {
			got = got[:len(got)-1]
		}
		if !slices.Equal(got, want[i]) {
			t.Errorf("counts[%d] = %v, want %v", i, got, want[i])
		}
	}
}

func TestEncoder_ExpectHeader(t *testing.T) {
	t.Parallel()
	expect := func(e *tlv.Encoder, h tlv.Header) {
		tlvinternal.ExpectHeader(e, h.Tag, h.Constructed, h.Length)
	}
	want := tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}

	t.Run("Match", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard)
		expect(e, want)
		if _, err := e.WriteHeader(want); err != nil {
			t.Fatalf("WriteHeader() error = %v", err)
		}
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1}); err != nil {
			t.Errorf("WriteHeader() after expected header error = %v", err)
		}
	})

	for name, h := range map[string]tlv.Header{
		"Tag":           {Tag: asn1.TagSet, Constructed: true, Length: 3},
		"Constructed":   {Tag: asn1.TagSequence, Length: 3},
		"Length":        {Tag: asn1.TagSequence, Constructed: true, Length: 4},
		"EndOfContents": {},
	} {
		t.Run("Mismatch/"+name, func(t *testing.T) {
			t.Parallel()
			var got bytes.Buffer
			e := tlv.NewEncoder(&got)
			expect(e, want)
			if _, err := e.WriteHeader(h); err == nil {
				t.Fatalf("WriteHeader(%v) succeeded, want error", h)
			}
			if got.Len() != 0 || e.OutputOffset() != 0 {
				t.Errorf("mismatch wrote %# x (offset %d), want no output", got.Bytes(), e.OutputOffset())
			}
			if _, err := e.WriteHeader(want); err != nil {
				t.Errorf("WriteHeader(%v) after mismatch error = %v", want, err)
			}
		})
	}

	t.Run("RemovedAndReset", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard)
		expect(e, want)
		expect(e, tlv.Header{})
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1}); err != nil {
			t.Errorf("after removal error = %v", err)
		}
		e.Reset(io.Discard)
		expect(e, want)
		e.Reset(io.Discard)
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1}); err != nil {
			t.Errorf("after Reset error = %v", err)
		}
	})

	t.Run("TransientError", func(t *testing.T) {
		t.Parallel()
		var got bytes.Buffer
		e := tlv.NewEncoder(&errorWriter{buf: &got, err: errTransient})
		expect(e, want)
		if _, err := e.WriteHeader(want); !errors.Is(err, errTransient) {
			t.Fatalf("WriteHeader() error = %v, want transient error", err)
		}
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1}); err == nil {
			t.Error("WriteHeader() with other header after transient error succeeded")
		}
		if _, err := e.WriteHeader(want); err != nil {
			t.Fatalf("retry WriteHeader() error = %v", err)
		}
		if !bytes.Equal(got.Bytes(), []byte{0x30, 0x03}) {
			t.Errorf("output = %# x, want 30 03", got.Bytes())
		}
	})
}

func TestEncoder_WriteRecovery(t *testing.T) {
	t.Parallel()

	t.Run("FlushAfterWriteByteError", func(t *testing.T) {
		t.Parallel()
		var got bytes.Buffer
		wr := &errorWriter{buf: &got, err: errTransient}
		e := tlv.NewEncoder(onlyWriter{wr})
		val, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
		if err != nil {
			t.Fatalf("WriteHeader() error = %v", err)
		}
		if err = val.WriteByte(0x15); !errors.Is(err, errTransient) {
			t.Fatalf("WriteByte() error = %v, want transient error", err)
		}
		if err = e.Flush(); err != nil {
			t.Fatalf("Flush() error = %v", err)
		}
		if !bytes.Equal(got.Bytes(), []byte{0x02, 0x01, 0x15}) {
			t.Errorf("output = %# x, want 02 01 15", got.Bytes())
		}
	})

	t.Run("RetryOtherHeaderRejected", func(t *testing.T) {
		t.Parallel()
		var got bytes.Buffer
		e := tlv.NewEncoder(&errorWriter{buf: &got, n: 1, err: errTransient})
		want := tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}
		if _, err := e.WriteHeader(want); !errors.Is(err, errTransient) {
			t.Fatalf("WriteHeader() error = %v, want transient error", err)
		}
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1}); err == nil || errors.As(err, new(*tlv.SyntaxError)) {
			t.Errorf("WriteHeader(other) = %v, want non-syntax error", err)
		}
		if err := e.WriteRawValue([]byte{0x02, 0x01, 0x05}); err == nil || errors.As(err, new(*tlv.SyntaxError)) {
			t.Errorf("WriteRawValue() = %v, want non-syntax error", err)
		}
		if _, err := e.WriteHeader(want); err != nil {
			t.Fatalf("retry WriteHeader() error = %v", err)
		}
		if !bytes.Equal(got.Bytes(), []byte{0x30, 0x03}) {
			t.Errorf("output = %# x, want 30 03", got.Bytes())
		}
	})

	t.Run("ResetAfterWriteError", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(&errorWriter{buf: new(bytes.Buffer), n: 1, err: errTransient})
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}); err == nil {
			t.Fatal("WriteHeader() succeeded, want error")
		}
		var got bytes.Buffer
		e.Reset(&got)
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true}); err != nil {
			t.Fatalf("WriteHeader() after Reset error = %v", err)
		}
		if !bytes.Equal(got.Bytes(), []byte{0x30, 0x00}) {
			t.Errorf("output = %# x, want 30 00", got.Bytes())
		}
	})

	null := tlv.Header{Tag: asn1.TagNull}
	for name, tt := range map[string]struct {
		before  []tlv.Header
		failing tlv.Header
		flush   bool
		depth   int
		want    []byte
	}{
		"EmptyPrimitiveFlush": {nil, null, true, 0, []byte{0x05, 0x00, 0x05, 0x00}},
		"EmptyPrimitiveRetry": {nil, null, false, 0, []byte{0x05, 0x00, 0x05, 0x00}},
		"EndOfContentsFlush":  {[]tlv.Header{{Tag: asn1.TagSequence, Constructed: true, Length: 2}, null}, tlv.EndOfContents, true, 1, []byte{0x30, 0x02, 0x05, 0x00, 0x05, 0x00}},
		"EndOfContentsRetry":  {[]tlv.Header{{Tag: asn1.TagSequence, Constructed: true, Length: 2}, null}, tlv.EndOfContents, false, 1, []byte{0x30, 0x02, 0x05, 0x00, 0x05, 0x00}},
	} {
		t.Run("FlushError/"+name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			wr := &errorWriter{buf: &buf}
			e := tlv.NewEncoder(onlyWriter{wr})
			for _, h := range tt.before {
				if _, err := e.WriteHeader(h); err != nil {
					t.Fatalf("WriteHeader(%s) error = %v", h, err)
				}
			}
			wr.err = errTransient
			if _, err := e.WriteHeader(tt.failing); !errors.Is(err, errTransient) {
				t.Fatalf("WriteHeader(%s) = %v, want transient error", tt.failing, err)
			}
			if e.StackDepth() != tt.depth {
				t.Errorf("StackDepth() after error = %d, want %d", e.StackDepth(), tt.depth)
			}
			if tt.flush {
				if err := e.Flush(); err != nil {
					t.Fatalf("Flush() error = %v", err)
				}
				if e.StackDepth() != tt.depth {
					t.Errorf("StackDepth() after Flush() = %d, want %d", e.StackDepth(), tt.depth)
				}
			}
			if _, err := e.WriteHeader(tt.failing); err != nil {
				t.Fatalf("retry WriteHeader(%s) error = %v", tt.failing, err)
			}
			if _, err := e.WriteHeader(null); err != nil {
				t.Fatalf("next WriteHeader() error = %v", err)
			}
			if !bytes.Equal(buf.Bytes(), tt.want) {
				t.Errorf("output = % x, want % x", buf.Bytes(), tt.want)
			}
		})
	}
}

func TestEncoder_WriteRawValue(t *testing.T) {
	t.Parallel()

	t.Run("Valid", func(t *testing.T) {
		t.Parallel()
		for name, b := range map[string][]byte{
			"Primitive":         {0x02, 0x01, 0x05},
			"NonMinimalLength":  {0x04, 0x81, 0x02, 0xAB, 0xCD},
			"Constructed":       {0x30, 0x03, 0x02, 0x01, 0x05},
			"IndefiniteLength":  {0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00},
			"NestedIndefinite":  {0x30, 0x80, 0x30, 0x80, 0x00, 0x00, 0x00, 0x00},
			"EmptyConstructed":  {0x30, 0x00},
			"PrimitiveContents": {0x04, 0x02, 0x00, 0x00},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var got bytes.Buffer
				e := tlv.NewEncoder(&got)
				if err := e.WriteRawValue(b); err != nil {
					t.Fatalf("WriteRawValue() error = %v", err)
				}
				if !bytes.Equal(got.Bytes(), b) || e.OutputOffset() != int64(len(b)) {
					t.Errorf("wrote %# x (offset %d), want %# x", got.Bytes(), e.OutputOffset(), b)
				}
			})
		}
	})

	t.Run("Invalid", func(t *testing.T) {
		t.Parallel()
		for name, b := range map[string][]byte{
			"Empty":              {},
			"EndOfContents":      {0x00, 0x00},
			"Truncated":          {0x02, 0x02, 0x05},
			"TruncatedHeader":    {0x02},
			"TrailingData":       {0x02, 0x01, 0x05, 0x00},
			"TrailingAfterIndef": {0x30, 0x80, 0x00, 0x00, 0x00, 0x00},
			"ChildExceeds":       {0x30, 0x02, 0x02, 0x01, 0x05},
			"MissingEOC":         {0x30, 0x80, 0x02, 0x01, 0x05},
			"IndefinitePrim":     {0x04, 0x80, 0x00, 0x00},
			"TwoValues":          {0x02, 0x01, 0x05, 0x02, 0x01, 0x05},
			"ConstructedEmpty":   {0x30, 0x01, 0x00},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var got bytes.Buffer
				e := tlv.NewEncoder(&got)
				if err := e.WriteRawValue(b); !errors.As(err, new(*tlv.SyntaxError)) {
					t.Fatalf("WriteRawValue() error = %v, want SyntaxError", err)
				}
				if got.Len() != 0 || e.OutputOffset() != 0 {
					t.Errorf("invalid WriteRawValue wrote %# x (offset %d)", got.Bytes(), e.OutputOffset())
				}
			})
		}
	})

	t.Run("InParent", func(t *testing.T) {
		t.Parallel()
		var got bytes.Buffer
		e := tlv.NewEncoder(&got)
		raw := []byte{0x04, 0x81, 0x01, 0xAB}
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: len(raw)}); err != nil {
			t.Fatal(err)
		}
		if err := e.WriteRawValue(raw); err != nil {
			t.Fatalf("WriteRawValue() error = %v", err)
		}
		if _, n := e.StackIndex(1); n != 1 {
			t.Errorf("StackIndex(1) count = %d, want 1", n)
		}
		if _, err := e.WriteHeader(tlv.EndOfContents); err != nil {
			t.Fatalf("WriteHeader(EOC) error = %v", err)
		}
		if want := []byte{0x30, 0x04, 0x04, 0x81, 0x01, 0xAB}; !bytes.Equal(got.Bytes(), want) {
			t.Errorf("output = %# x, want %# x", got.Bytes(), want)
		}
	})

	t.Run("ExceedsParent", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard)
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}); err != nil {
			t.Fatal(err)
		}
		if err := e.WriteRawValue([]byte{0x04, 0x81, 0x01, 0xAB}); err == nil {
			t.Error("WriteRawValue() exceeding parent succeeded")
		}
	})

	t.Run("ExpectHeader", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard)
		tlvinternal.ExpectHeader(e, asn1.TagInteger, false, 2)
		if err := e.WriteRawValue([]byte{0x02, 0x01, 0x05}); err == nil {
			t.Error("WriteRawValue() with wrong header succeeded")
		}
		if err := e.WriteRawValue([]byte{0x02, 0x02, 0x00, 0x80}); err != nil {
			t.Errorf("WriteRawValue() with expected header error = %v", err)
		}
	})

	t.Run("TransientError", func(t *testing.T) {
		t.Parallel()
		var got bytes.Buffer
		e := tlv.NewEncoder(&errorWriter{buf: &got, n: 2, err: errTransient})
		raw := []byte{0x30, 0x03, 0x02, 0x01, 0x05}
		if err := e.WriteRawValue(raw); !errors.Is(err, errTransient) {
			t.Fatalf("WriteRawValue() error = %v, want transient error", err)
		}
		if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1}); err == nil {
			t.Error("WriteHeader() after failed raw write succeeded")
		}
		if err := e.WriteRawValue(raw); err != nil {
			t.Fatalf("retry WriteRawValue() error = %v", err)
		}
		if !bytes.Equal(got.Bytes(), raw) {
			t.Errorf("output = %# x, want %# x", got.Bytes(), raw)
		}
	})
}
