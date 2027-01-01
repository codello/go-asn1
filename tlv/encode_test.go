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

func TestEncoder_State(t *testing.T) {
	t.Parallel()
	e := tlv.NewEncoder(io.Discard)
	root := tlv.Header{Constructed: true, Length: tlv.LengthIndefinite}
	if h, n := e.StackIndex(0); e.StackDepth() != 0 || h != root || n != 0 {
		t.Errorf("initial state = (%s, %d) at depth %d, want (%s, 0) at depth 0", h, n, e.StackDepth(), root)
	}
	// The states after each header and its primitive contents.
	for i, step := range []struct {
		h      tlv.Header
		counts []int // for each constructed stack level
		start  int64 // of the current data value
		offset int64
	}{
		{tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}, []int{1, 0}, 0, 2},
		{tlv.Header{Tag: asn1.TagInteger, Length: 1}, []int{1, 1}, 2, 5},
		{tlv.Header{Tag: asn1.TagSequence, Constructed: true}, []int{1, 2, 0}, 5, 7},
		{tlv.EndOfContents, []int{1, 2}, 0, 7},
		{tlv.Header{Tag: asn1.TagNull}, []int{1, 3}, 7, 9},
		{tlv.EndOfContents, []int{1}, 0, 11},
		{tlv.Header{Tag: asn1.TagNull}, []int{2}, 11, 13},
	} {
		w, err := e.WriteHeader(step.h)
		if err != nil {
			t.Fatalf("step %d: WriteHeader() error = %v", i, err)
		}
		if w != nil {
			if _, err = w.Write(make([]byte, w.Len())); err != nil {
				t.Fatalf("step %d: Write() error = %v", i, err)
			}
		} else if e.StackDepth() != len(step.counts)-1 {
			t.Errorf("step %d: StackDepth() = %d, want %d", i, e.StackDepth(), len(step.counts)-1)
		}
		for j, want := range step.counts {
			if _, got := e.StackIndex(j); got != want {
				t.Errorf("step %d: StackIndex(%d) count = %d, want %d", i, j, got, want)
			}
		}
		if e.DataValueOffset() != step.start || e.OutputOffset() != step.offset {
			t.Errorf("step %d: DataValueOffset() = %d, OutputOffset() = %d, want %d, %d", i, e.DataValueOffset(), e.OutputOffset(), step.start, step.offset)
		}
	}
}

func TestValueWriter(t *testing.T) {
	t.Parallel()

	t.Run("WriteByte", func(t *testing.T) {
		t.Parallel()
		var got bytes.Buffer
		h := tlv.Header{Tag: asn1.TagOctetString, Length: 3}
		w, err := tlv.NewEncoder(&got).WriteHeader(h)
		if err != nil {
			t.Fatalf("WriteHeader() error = %v", err)
		}
		for i := range h.Length {
			if w.Len() != h.Length-i || w.Header() != h {
				t.Errorf("at %d: Len() = %d, Header() = %s, want %d, %s", i, w.Len(), w.Header(), h.Length-i, h)
			}
			if err = w.WriteByte(byte(i)); err != nil {
				t.Fatalf("at %d: WriteByte() error = %v", i, err)
			}
		}
		if want := []byte{0x04, 0x03, 0, 1, 2}; !bytes.Equal(got.Bytes(), want) {
			t.Errorf("output = % X, want % X", got.Bytes(), want)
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
}

// A failed flush at the end of a top-level data value can be retried.
func TestEncoder_Flush(t *testing.T) {
	t.Parallel()
	t.Run("ValueWriter", func(t *testing.T) {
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

	// If only the flush failed, either Flush or the same call completes the data
	// value.
	null := tlv.Header{Tag: asn1.TagNull}
	writeHeader := func(h tlv.Header) func(*tlv.Encoder) error {
		return func(e *tlv.Encoder) error { _, err := e.WriteHeader(h); return err }
	}
	for name, tt := range map[string]struct {
		before []tlv.Header
		write  func(*tlv.Encoder) error
		want   []byte
	}{
		"EmptyPrimitive": {nil, writeHeader(null), []byte{0x05, 0x00}},
		"Definite":       {[]tlv.Header{{Tag: asn1.TagSequence, Constructed: true, Length: 2}, null}, writeHeader(tlv.EndOfContents), []byte{0x30, 0x02, 0x05, 0x00}},
		"Indefinite":     {[]tlv.Header{{Tag: asn1.TagSequence, Constructed: true, Length: tlv.LengthIndefinite}}, writeHeader(tlv.EndOfContents), []byte{0x30, 0x80, 0x00, 0x00}},
		"RawValue":       {nil, func(e *tlv.Encoder) error { return e.WriteRawValue([]byte{0x05, 0x00}) }, []byte{0x05, 0x00}},
	} {
		for retryName, retry := range map[string]func(*tlv.Encoder) error{"Flush": (*tlv.Encoder).Flush, "Repeat": tt.write} {
			t.Run(name+"/"+retryName, func(t *testing.T) {
				t.Parallel()
				var got bytes.Buffer
				e := tlv.NewEncoder(onlyWriter{&errorWriter{buf: &got, err: errTransient}})
				for _, h := range tt.before {
					if _, err := e.WriteHeader(h); err != nil {
						t.Fatalf("WriteHeader(%s) error = %v", h, err)
					}
				}
				if err := tt.write(e); !errors.Is(err, errTransient) {
					t.Fatalf("error = %v, want %v", err, errTransient)
				}
				if err := e.WriteRawValue([]byte{0x02, 0x01, 0x05}); err == nil {
					t.Error("WriteRawValue() before the retry succeeded, want error")
				}
				if err := retry(e); err != nil {
					t.Fatalf("retry error = %v", err)
				}
				if !bytes.Equal(got.Bytes(), tt.want) || e.OutputOffset() != int64(len(tt.want)) {
					t.Errorf("output = % X, OutputOffset() = %d, want % X, %d", got.Bytes(), e.OutputOffset(), tt.want, len(tt.want))
				}
				// The next data value is new, even if it is the same.
				if _, err := e.WriteHeader(null); err != nil {
					t.Fatalf("WriteHeader(NULL) after the retry error = %v", err)
				}
				if want := append(slices.Clip(tt.want), 0x05, 0x00); !bytes.Equal(got.Bytes(), want) {
					t.Errorf("output = % X, want % X", got.Bytes(), want)
				}
			})
		}
	}
}

// After a failed write, the encoder accepts only the same data value.
func TestEncoder_PartialWrite(t *testing.T) {
	t.Parallel()
	h := tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}
	raw := []byte{0x30, 0x03, 0x02, 0x01, 0x05}
	for name, tt := range map[string]struct {
		write func(*tlv.Encoder) error
		want  []byte
	}{
		"WriteHeader":   {func(e *tlv.Encoder) error { _, err := e.WriteHeader(h); return err }, raw[:2]},
		"WriteRawValue": {func(e *tlv.Encoder) error { return e.WriteRawValue(raw) }, raw},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got bytes.Buffer
			e := tlv.NewEncoder(&errorWriter{buf: &got, n: 1, err: errTransient})
			if err := tt.write(e); !errors.Is(err, errTransient) {
				t.Fatalf("error = %v, want %v", err, errTransient)
			}
			if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1}); err == nil {
				t.Error("WriteHeader() with other header succeeded, want error")
			}
			if err := e.WriteRawValue([]byte{0x02, 0x01, 0x05}); err == nil {
				t.Error("WriteRawValue() with other data value succeeded, want error")
			}
			if err := tt.write(e); err != nil {
				t.Fatalf("retry error = %v", err)
			}
			if !bytes.Equal(got.Bytes(), tt.want) {
				t.Errorf("output = % X, want % X", got.Bytes(), tt.want)
			}
		})
	}
}

func TestEncoder_ResetAfterWriteError(t *testing.T) {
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
}

func TestEncoder_ExpectHeader(t *testing.T) {
	t.Parallel()
	expected := tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 3}
	other := tlv.Header{Tag: asn1.TagInteger, Length: 1}

	t.Run("Mismatch", func(t *testing.T) {
		t.Parallel()
		e := tlv.NewEncoder(io.Discard)
		tlvinternal.ExpectHeader(e, expected.Tag, expected.Constructed, expected.Length)
		for _, h := range []tlv.Header{
			{Tag: asn1.TagSet, Constructed: true, Length: 3},
			{Tag: asn1.TagSequence, Length: 3},
			{Tag: asn1.TagSequence, Constructed: true, Length: 4},
			tlv.EndOfContents,
		} {
			if _, err := e.WriteHeader(h); err == nil || e.OutputOffset() != 0 {
				t.Errorf("WriteHeader(%s) = %v at offset %d, want error at offset 0", h, err, e.OutputOffset())
			}
		}
		// The expected header removes the expectation.
		for _, h := range []tlv.Header{expected, other} {
			if _, err := e.WriteHeader(h); err != nil {
				t.Errorf("WriteHeader(%s) error = %v", h, err)
			}
		}
	})

	t.Run("WriteRawValue", func(t *testing.T) {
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

	for name, remove := range map[string]func(*tlv.Encoder){
		"Removed": func(e *tlv.Encoder) { tlvinternal.ExpectHeader(e, 0, false, 0) },
		"Reset":   func(e *tlv.Encoder) { e.Reset(io.Discard) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := tlv.NewEncoder(io.Discard)
			tlvinternal.ExpectHeader(e, expected.Tag, expected.Constructed, expected.Length)
			remove(e)
			if _, err := e.WriteHeader(other); err != nil {
				t.Errorf("WriteHeader(%s) error = %v", other, err)
			}
		})
	}
}

func TestEncoder_WriteRawValue(t *testing.T) {
	t.Parallel()

	t.Run("Valid", func(t *testing.T) {
		t.Parallel()
		for name, b := range map[string][]byte{
			"NonMinimalLength":  {0x04, 0x81, 0x02, 0xAB, 0xCD},
			"Constructed":       {0x30, 0x03, 0x02, 0x01, 0x05},
			"NestedIndefinite":  {0x30, 0x80, 0x30, 0x80, 0x00, 0x00, 0x00, 0x00},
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
			"Empty":           {},
			"EndOfContents":   {0x00, 0x00},
			"Truncated":       {0x02, 0x02, 0x05},
			"TruncatedHeader": {0x02},
			"ChildExceeds":    {0x30, 0x02, 0x02, 0x01, 0x05},
			"TwoValues":       {0x02, 0x01, 0x05, 0x02, 0x01, 0x05},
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
}
