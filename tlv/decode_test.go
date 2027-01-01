package tlv_test

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"testing/iotest"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func TestDecoder_ReadHeader(t *testing.T) {
	t.Parallel()
	seq := func(length int) element {
		return element{h: tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: length}}
	}
	integer := func(b byte) element {
		return element{tlv.Header{Tag: asn1.TagInteger, Length: 1}, []byte{b}}
	}
	eoc := element{h: tlv.EndOfContents}

	tests := map[string]struct {
		input []byte
		want  []element
	}{
		"SingleValue":          {[]byte{0x02, 0x01, 0x15}, []element{integer(0x15)}},
		"MultipleValues":       {[]byte{0x02, 0x01, 0x15, 0x02, 0x01, 0x03}, []element{integer(0x15), integer(0x03)}},
		"EmptyDefinite":        {[]byte{0x30, 0x00}, []element{seq(0), eoc}},
		"EmptyIndefinite":      {[]byte{0x30, 0x80, 0x00, 0x00}, []element{seq(tlv.LengthIndefinite), eoc}},
		"Definite":             {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x03}, []element{seq(6), integer(0x15), integer(0x03), eoc}},
		"Indefinite":           {[]byte{0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00}, []element{seq(tlv.LengthIndefinite), integer(0x15), eoc}},
		"IndefiniteInDefinite": {[]byte{0x30, 0x07, 0x30, 0x80, 0x02, 0x01, 0x15, 0x00, 0x00}, []element{seq(7), seq(tlv.LengthIndefinite), integer(0x15), eoc, eoc}},
		"LongFormTag":          {[]byte{0x1F, 0x84, 0x01, 0x00}, []element{{h: tlv.Header{Tag: 0x0201}}}},
		"PaddedLength":         {[]byte{0x04, 0x84, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03}, []element{{tlv.Header{Tag: asn1.TagOctetString, Length: 3}, []byte{0x01, 0x02, 0x03}}}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(tt.input))
			got, err := readElements(d)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got (%v, %v), want %v", got, err, tt.want)
			}
			if d.InputOffset() != int64(len(tt.input)) {
				t.Errorf("InputOffset() = %d, want %d", d.InputOffset(), len(tt.input))
			}
		})
	}
}

func TestDecoder_ReadHeader_Invalid(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		input  []byte
		offset int64 // of the invalid header
	}{
		"UnexpectedEndOfContents":   {[]byte{0x30, 0x03, 0x00, 0x00, 0x00}, 2},
		"InvalidEndOfContents":      {[]byte{0x30, 0x80, 0x00, 0x01, 0x00}, 2},
		"NonMinimalEndOfContents":   {[]byte{0x30, 0x80, 0x00, 0x81, 0x00}, 2},
		"MissingEndOfContents":      {[]byte{0x30, 0x05, 0x30, 0x80, 0x02, 0x01, 0x15}, 7},
		"NonMinimalTag":             {[]byte{0x1F, 0x80, 0x05, 0x00}, 0},
		"ShortTagInLongForm":        {[]byte{0x1F, 0x05, 0x00}, 0},
		"TagTooLarge":               {[]byte{0x1F, 0x81, 0x80, 0x00, 0x00}, 0},
		"ReservedLength":            {[]byte{0x04, 0xFF}, 0},
		"LengthTooLarge":            {[]byte{0x04, 0x89, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}, 0},
		"IndefiniteLengthPrimitive": {[]byte{0x30, 0x05, 0x04, 0x80, 0x01, 0x00, 0x00}, 2},
		"ChildExceedsParent":        {[]byte{0x30, 0x03, 0x02, 0x02, 0x15, 0x15}, 2},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(tt.input))
			_, err := readElements(d)
			syntaxErr, ok := errors.AsType[*tlv.SyntaxError](err)
			if !ok {
				t.Fatalf("error = %v, want SyntaxError", err)
			}
			if syntaxErr.ByteOffset != tt.offset || d.InputOffset() != tt.offset {
				t.Errorf("ByteOffset = %d, InputOffset() = %d, want %d", syntaxErr.ByteOffset, d.InputOffset(), tt.offset)
			}
			// The decoder does not continue after the invalid header.
			if h, _, err := d.ReadHeader(); !errors.As(err, new(*tlv.SyntaxError)) {
				t.Errorf("next ReadHeader() = (%s, %v), want SyntaxError", h, err)
			}
		})
	}
}

func TestDecoder_UnexpectedEOF(t *testing.T) {
	t.Parallel()
	tests := map[string][]byte{
		"TruncatedContents":       {0x30, 0x03, 0x02, 0x01},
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
			if _, err := readElements(tlv.NewDecoder(bytes.NewReader(data))); err != io.ErrUnexpectedEOF {
				t.Errorf("error = %v, want %v", err, io.ErrUnexpectedEOF)
			}
		})
	}
}

// A failed read can be retried at each byte of the input.
func TestDecoder_TransientError(t *testing.T) {
	t.Parallel()
	data := []byte{0x30, 0x80, 0x1F, 0x81, 0x01, 0x01, 0xAA, 0x04, 0x83, 0x00, 0x00, 0x02, 0xBB, 0xCC, 0x30, 0x02, 0x05, 0x00, 0x00, 0x00}
	want, err := readElements(tlv.NewDecoder(bytes.NewReader(data)))
	if err != nil {
		t.Fatal(err)
	}
	for i := range data {
		d := tlv.NewDecoder(failAt(data, i))
		var got []element
		failures := 0
		for {
			h, r, err := d.ReadHeader()
			if errors.Is(err, errTransient) {
				failures++
				h, r, err = d.ReadHeader()
			}
			if err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("offset %d: ReadHeader() error = %v", i, err)
			}
			elem := element{h: h}
			if r != nil {
				if elem.contents, err = r.AppendTo(nil); errors.Is(err, errTransient) {
					failures++
					elem.contents, err = r.AppendTo(elem.contents)
				}
				if err != nil {
					t.Fatalf("offset %d: AppendTo() error = %v", i, err)
				}
			}
			got = append(got, elem)
		}
		if failures != 1 || !reflect.DeepEqual(got, want) {
			t.Errorf("offset %d: got %v after %d failures, want %v after 1", i, got, failures, want)
		}
	}
}

func TestDecoder_PeekHeader(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		input []byte
		read  int // number of headers before the peeked header
		want  tlv.Header
	}{
		"First":                {[]byte{0x30, 0x02, 0x05, 0x00}, 0, tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 2}},
		"LastEmptyPrimitive":   {[]byte{0x30, 0x02, 0x05, 0x00}, 1, tlv.Header{Tag: asn1.TagNull}},
		"LastEmptyConstructed": {[]byte{0x30, 0x02, 0x30, 0x00}, 1, tlv.Header{Tag: asn1.TagSequence, Constructed: true}},
		"EndOfContents":        {[]byte{0x30, 0x02, 0x05, 0x00}, 2, tlv.EndOfContents},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(tt.input))
			for range tt.read {
				if _, _, err := d.ReadHeader(); err != nil {
					t.Fatalf("ReadHeader() error = %v", err)
				}
			}
			offset := d.InputOffset()
			for range 2 {
				if h, err := d.PeekHeader(); err != nil || h != tt.want || d.InputOffset() != offset {
					t.Fatalf("PeekHeader() = (%s, %v) at offset %d, want %s at %d", h, err, d.InputOffset(), tt.want, offset)
				}
			}
			if h, _, err := d.ReadHeader(); err != nil || h != tt.want {
				t.Errorf("ReadHeader() = (%s, %v), want %s", h, err, tt.want)
			}
		})
	}
}

func TestDecoder_Skip(t *testing.T) {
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
}

func TestDecoder_Skip_RawValue(t *testing.T) {
	t.Parallel()
	primitive := []byte{0x04, 0x02, 0xAA, 0xBB}
	constructed := []byte{0x30, 0x06, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00}
	tests := map[string]struct {
		data []byte
		read int // number of bytes
	}{
		"Unread":             {constructed, 0},
		"PartialHeader":      {constructed, 1},
		"PartialConstructed": {constructed, 5},
		"PartialPrimitive":   {primitive, 3},
		"Complete":           {constructed, len(constructed)},
	}
	for name, tt := range tests {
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
			if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
				t.Errorf("next ReadHeader() = (%s, %v), want NULL", h, err)
			}
		})
	}
}

func TestDecoder_Skip_TransientError(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		value []byte
		read  func(*tlv.Decoder) error
	}{
		"Primitive": {
			[]byte{0x04, 0x02, 0xAA, 0xBB},
			func(d *tlv.Decoder) error { _, _, err := d.ReadHeader(); return err },
		},
		"Constructed": {
			[]byte{0x30, 0x08, 0x30, 0x02, 0x05, 0x00, 0x04, 0x02, 0xAA, 0xBB},
			func(d *tlv.Decoder) error { _, _, err := d.ReadHeader(); return err },
		},
		"RawValue": {
			[]byte{0x30, 0x08, 0x30, 0x02, 0x05, 0x00, 0x04, 0x02, 0xAA, 0xBB},
			func(d *tlv.Decoder) error { _, _, err := d.ReadRawValue(); return err },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for i := 2; i < len(tt.value); i++ {
				d := tlv.NewDecoder(failAt(slices.Concat(tt.value, []byte{0x05, 0x00}), i))
				if err := tt.read(d); err != nil {
					t.Fatalf("offset %d: read error = %v", i, err)
				}
				if err := d.Skip(); !errors.Is(err, errTransient) {
					t.Errorf("offset %d: Skip() error = %v, want %v", i, err, errTransient)
				}
				if err := d.Skip(); err != nil {
					t.Errorf("offset %d: Skip() again error = %v", i, err)
				}
				if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
					t.Errorf("offset %d: next ReadHeader() = (%s, %v), want NULL", i, h, err)
				}
			}
		})
	}
}

func TestDecoder_State(t *testing.T) {
	t.Parallel()
	d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x30, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00}))
	root := tlv.Header{Constructed: true, Length: tlv.LengthIndefinite}
	if h, n := d.StackIndex(0); d.StackDepth() != 0 || h != root || n != 0 {
		t.Errorf("initial state = (%s, %d) at depth %d, want (%s, 0) at depth 0", h, n, d.StackDepth(), root)
	}
	// The states after each header and its primitive contents.
	for i, want := range []struct {
		counts []int // for each stack level
		start  int64 // of the current data value
		offset int64
	}{
		{[]int{1, 0}, 0, 2},
		{[]int{1, 1, 0}, 2, 5},
		{[]int{1, 2, 0}, 5, 7},
		{[]int{1, 2}, 0, 7},
		{[]int{1, 3, 0}, 7, 9},
		{[]int{1}, 0, 11},
		{[]int{2, 0}, 11, 13},
	} {
		h, r, err := d.ReadHeader()
		if err != nil {
			t.Fatalf("step %d: ReadHeader() error = %v", i, err)
		}
		if r != nil {
			if _, err = r.Discard(r.Len()); err != nil {
				t.Fatalf("step %d: Discard() error = %v", i, err)
			}
		}
		if top, _ := d.StackIndex(d.StackDepth()); h != tlv.EndOfContents && top != h {
			t.Errorf("step %d: top of the stack = %s, want %s", i, top, h)
		}
		counts := make([]int, d.StackDepth()+1)
		for j := range counts {
			_, counts[j] = d.StackIndex(j)
		}
		if !slices.Equal(counts, want.counts) || d.DataValueOffset() != want.start || d.InputOffset() != want.offset {
			t.Errorf("step %d: counts = %v, DataValueOffset() = %d, InputOffset() = %d, want %v, %d, %d",
				i, counts, d.DataValueOffset(), d.InputOffset(), want.counts, want.start, want.offset)
		}
	}
}

// A data value must be read completely before the next header.
func TestDecoder_NotReadCompletely(t *testing.T) {
	t.Parallel()
	input := []byte{0x04, 0x02, 0x05, 0x00, 0x05, 0x00}
	t.Run("ValueReader", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader(input))
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatalf("ReadHeader() error = %v", err)
		}
		if h, _, err := d.ReadHeader(); err == nil {
			t.Errorf("next ReadHeader() = %s, want error", h)
		}
	})
	t.Run("RawReader", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader(input))
		_, r, err := d.ReadRawValue()
		if err != nil {
			t.Fatalf("ReadRawValue() error = %v", err)
		}
		if _, err = r.Discard(2); err != nil {
			t.Fatalf("Discard() error = %v", err)
		}
		if h, _, err := d.ReadHeader(); err == nil {
			t.Errorf("next ReadHeader() = %s, want error", h)
		}
	})
}

func TestValueReader(t *testing.T) {
	t.Parallel()
	input := []byte{0x04, 0x03, 0xAA, 0xBB, 0xCC, 0x05, 0x00}
	contents := input[2:5]
	t.Run("Read", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader(input))
		_, r, err := d.ReadHeader()
		if err != nil {
			t.Fatalf("ReadHeader() error = %v", err)
		}
		if err = iotest.TestReader(r, contents); err != nil {
			t.Error(err)
		}
		if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
			t.Errorf("next ReadHeader() = (%s, %v), want NULL", h, err)
		}
	})
	t.Run("ReadByte", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader(input))
		h, r, err := d.ReadHeader()
		if err != nil {
			t.Fatalf("ReadHeader() error = %v", err)
		}
		for i, want := range contents {
			if r.Len() != len(contents)-i || r.Header() != h {
				t.Errorf("at %d: Len() = %d, Header() = %s, want %d, %s", i, r.Len(), r.Header(), len(contents)-i, h)
			}
			if b, err := r.ReadByte(); err != nil || b != want {
				t.Fatalf("at %d: ReadByte() = (%#x, %v), want %#x", i, b, err, want)
			}
		}
		if _, err = r.ReadByte(); err != io.EOF {
			t.Errorf("ReadByte() at the end error = %v, want EOF", err)
		}
	})
}

// seekErrorReader is a reader that cannot seek forward.
type seekErrorReader struct{ *bytes.Reader }

func (r seekErrorReader) Seek(offset int64, whence int) (int64, error) {
	if offset > 0 {
		return 0, errTransient
	}
	return r.Reader.Seek(offset, whence)
}

// unsupportedReader is a reader whose Discard and Seek methods are not
// supported.
type unsupportedReader struct{ *bytes.Reader }

func (unsupportedReader) Discard(int) (int, error)       { return 0, errors.ErrUnsupported }
func (unsupportedReader) Seek(int64, int) (int64, error) { return 0, errors.ErrUnsupported }

func TestValueReader_Discard(t *testing.T) {
	t.Parallel()
	for name, newReader := range map[string]func(*bytes.Reader) io.Reader{
		"Discarder":      func(r *bytes.Reader) io.Reader { return bufio.NewReader(r) },
		"Seeker":         func(r *bytes.Reader) io.Reader { return r },
		"ByteReader":     func(r *bytes.Reader) io.Reader { return byteReader{r, r} },
		"Buffered":       func(r *bytes.Reader) io.Reader { return onlyReader{r} },
		"BufferedSeeker": func(r *bytes.Reader) io.Reader { return readerSeeker{r, r} },
		"Unsupported":    func(r *bytes.Reader) io.Reader { return unsupportedReader{r} },
	} {
		// The large value is larger than the internal buffer.
		for _, size := range []int{3, 10_000} {
			input := slices.Concat([]byte{0x04, 0x82, byte(size >> 8), byte(size)}, make([]byte, size), []byte{0x05, 0x00})
			t.Run(name+"/"+strconv.Itoa(size), func(t *testing.T) {
				t.Parallel()
				d := tlv.NewDecoder(newReader(bytes.NewReader(input)))
				_, r, err := d.ReadHeader()
				if err != nil {
					t.Fatalf("ReadHeader() error = %v", err)
				}
				if n, err := r.Discard(size - 1); n != size-1 || err != nil {
					t.Fatalf("Discard(%d) = (%d, %v), want (%d, nil)", size-1, n, err, size-1)
				}
				if n, err := r.Discard(5); n != 1 || err != io.EOF {
					t.Fatalf("Discard(5) at the last byte = (%d, %v), want (1, EOF)", n, err)
				}
				if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
					t.Errorf("next ReadHeader() = (%s, %v), want NULL", h, err)
				}

				d.Reset(newReader(bytes.NewReader(input[:len(input)-4]))) // without 2 bytes of the contents
				if _, r, err = d.ReadHeader(); err != nil {
					t.Fatalf("truncated: ReadHeader() error = %v", err)
				}
				if n, err := r.Discard(size); n != size-2 || err != io.ErrUnexpectedEOF {
					t.Errorf("truncated: Discard(%d) = (%d, %v), want (%d, ErrUnexpectedEOF)", size, n, err, size-2)
				}
			})
		}
	}

	t.Run("SeekError", func(t *testing.T) {
		t.Parallel()
		_, r, err := tlv.NewDecoder(seekErrorReader{bytes.NewReader([]byte{0x04, 0x03, 1, 2, 3})}).ReadHeader()
		if err != nil {
			t.Fatalf("ReadHeader() error = %v", err)
		}
		if n, err := r.Discard(3); n != 0 || !errors.Is(err, errTransient) {
			t.Errorf("Discard(3) = (%d, %v), want (0, %v)", n, err, errTransient)
		}
	})
}

// AppendTo has the same contract for ValueReader and RawReader.
func TestAppendTo(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		header, contents []byte
		wantErr          error
	}{
		"Empty":     {[]byte{0x04, 0x00}, nil, nil},
		"Small":     {[]byte{0x04, 0x02}, []byte{3, 4}, nil},
		"Large":     {[]byte{0x04, 0x82, 0x08, 0x00}, bytes.Repeat([]byte{7}, 2048), nil},
		"Truncated": {[]byte{0x04, 0x05}, []byte{3, 4}, io.ErrUnexpectedEOF},
		// A large length must not cause a large allocation.
		"LargeLength": {[]byte{0x04, 0x88, 0x40, 0, 0, 0, 0, 0, 0, 0}, []byte{3}, io.ErrUnexpectedEOF},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			input := slices.Concat(tt.header, tt.contents)
			_, v, err := tlv.NewDecoder(bytes.NewReader(input)).ReadHeader()
			if err != nil {
				t.Fatalf("ReadHeader() error = %v", err)
			}
			want := slices.Concat([]byte{1, 2}, tt.contents)
			if got, err := v.AppendTo([]byte{1, 2}); !errors.Is(err, tt.wantErr) || !bytes.Equal(got, want) {
				t.Errorf("ValueReader.AppendTo() = (% X, %v), want (% X, %v)", got, err, want, tt.wantErr)
			}

			_, r, err := tlv.NewDecoder(bytes.NewReader(input)).ReadRawValue()
			if err != nil {
				t.Fatalf("ReadRawValue() error = %v", err)
			}
			want = slices.Concat([]byte{1, 2}, input)
			if got, err := r.AppendTo([]byte{1, 2}); !errors.Is(err, tt.wantErr) || !bytes.Equal(got, want) {
				t.Errorf("RawReader.AppendTo() = (% X, %v), want (% X, %v)", got, err, want, tt.wantErr)
			}
		})
	}
}

func TestDecoder_ReadRawValue(t *testing.T) {
	t.Parallel()
	next := tlv.Header{Tag: asn1.TagInteger, Length: 1}
	values := map[string]struct {
		data       []byte
		indefinite bool
	}{
		"Primitive":            {[]byte{0x04, 0x02, 0xAA, 0xBB}, false},
		"EmptyPrimitive":       {[]byte{0x04, 0x00}, false},
		"LengthLeadingZeros":   {[]byte{0x04, 0x83, 0x00, 0x00, 0x02, 0xAA, 0xBB}, false},
		"Definite":             {[]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x04, 0x01, 0xAA}, false},
		"EmptyDefinite":        {[]byte{0x30, 0x00}, false},
		"IndefiniteInDefinite": {[]byte{0x30, 0x07, 0x30, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00}, false},
		"Indefinite":           {[]byte{0x30, 0x80, 0x30, 0x80, 0x04, 0x81, 0x01, 0xAA, 0x00, 0x00, 0x30, 0x02, 0x05, 0x00, 0x00, 0x00}, true},
	}
	for name, tt := range values {
		input := slices.Concat(tt.data, []byte{0x02, 0x01, 0x15})
		t.Run(name+"/Read", func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(input))
			_, r, err := d.ReadRawValue()
			if err != nil {
				t.Fatalf("ReadRawValue() error = %v", err)
			}
			if err := iotest.TestReader(r, tt.data); err != nil {
				t.Error(err)
			}
			if h, _, err := d.ReadHeader(); err != nil || h != next {
				t.Errorf("next ReadHeader() = (%s, %v), want %s", h, err, next)
			}
		})
		t.Run(name+"/ReadByte", func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(input))
			_, r, err := d.ReadRawValue()
			if err != nil {
				t.Fatalf("ReadRawValue() error = %v", err)
			}
			for i := range len(tt.data) + 1 {
				wantLen := len(tt.data) - i
				if tt.indefinite {
					wantLen = tlv.LengthIndefinite
				}
				if r.Len() != wantLen || d.InputOffset() != int64(i) {
					t.Errorf("at %d: Len=%d Offset=%d, want %d, %d", i, r.Len(), d.InputOffset(), wantLen, i)
				}
				b, err := r.ReadByte()
				if i == len(tt.data) {
					if err != io.EOF {
						t.Errorf("ReadByte() at end = %v, want EOF", err)
					}
				} else if err != nil || b != tt.data[i] {
					t.Fatalf("at %d: ReadByte() = (%#x, %v), want %#x", i, b, err, tt.data[i])
				}
			}
			if h, _, err := d.ReadHeader(); err != nil || h != next {
				t.Errorf("next ReadHeader() = (%s, %v), want %s", h, err, next)
			}
		})
		t.Run(name+"/Discard", func(t *testing.T) {
			t.Parallel()
			d := tlv.NewDecoder(bytes.NewReader(input))
			_, r, err := d.ReadRawValue()
			if err != nil {
				t.Fatalf("ReadRawValue() error = %v", err)
			}
			if n, err := r.Discard(len(input)); n != len(tt.data) || err != io.EOF {
				t.Errorf("Discard() = (%d, %v), want (%d, EOF)", n, err, len(tt.data))
			}
			if h, _, err := d.ReadHeader(); err != nil || h != next {
				t.Errorf("next ReadHeader() = (%s, %v), want %s", h, err, next)
			}
		})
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
		data := []byte{0x30, 0x80, 0x04, 0x82, 0x00, 0x01, 0xAA, 0x00, 0x00}
		for i := range data {
			d := tlv.NewDecoder(failAt(data, i))
			_, r, err := d.ReadRawValue()
			if errors.Is(err, errTransient) {
				_, r, err = d.ReadRawValue()
			}
			if err != nil {
				t.Fatalf("offset %d: ReadRawValue() error = %v", i, err)
			}
			got, err := r.AppendTo(nil)
			if errors.Is(err, errTransient) {
				got, err = r.AppendTo(got)
			}
			if err != nil || !bytes.Equal(got, data) {
				t.Errorf("offset %d: AppendTo() = (% X, %v), want % X", i, got, err, data)
			}
		}
	})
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

// The decoder does not read past the end of a definite-length data value.
func TestDecoder_NoReadAhead(t *testing.T) {
	t.Parallel()
	trailing := []byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F}
	for name, value := range map[string][]byte{
		"Empty":            {0x05, 0x00},
		"Constructed":      {0x30, 0x08, 0x30, 0x02, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00},
		"LongFormTag":      {0x1F, 0x81, 0x01, 0x01, 0xAA},
		"LongFormLength":   {0x04, 0x82, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04},
		"LargePrimitive":   slices.Concat([]byte{0x04, 0x82, 0x10, 0x00}, make([]byte, 0x1000)),
		"LargeConstructed": sequenceData(2000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := bytes.NewReader(slices.Concat(value, trailing))
			for name, src := range map[string]io.Reader{"Reader": onlyReader{r}, "HalfReader": iotest.HalfReader(r)} {
				r.Reset(slices.Concat(value, trailing))
				_, raw, err := tlv.NewDecoder(src).ReadRawValue()
				if err != nil {
					t.Fatalf("%s: ReadRawValue() error = %v", name, err)
				}
				if got, err := raw.AppendTo(nil); err != nil || !bytes.Equal(got, value) {
					t.Errorf("%s: AppendTo() = (% X, %v), want % X", name, got, err, value)
				}
				if r.Len() != len(trailing) {
					t.Errorf("%s: %d bytes left in the input, want %d", name, r.Len(), len(trailing))
				}
			}
		})
	}
}
