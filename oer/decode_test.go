package oer_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"reflect"
	"testing"
	"testing/iotest"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func TestUnmarshal_TrailingData(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		dst  any
		data []byte
	}{
		"Boolean": {new(bool), []byte{0xFF, 0x00}},
		"Null":    {new(asn1.Null), []byte{0x00}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := oer.Unmarshal(tc.data, tc.dst); err == nil {
				t.Error("Unmarshal() succeeded, want error")
			}
			if err := oer.UnmarshalRead(bytes.NewReader(tc.data), tc.dst); err == nil {
				t.Error("UnmarshalRead() succeeded, want error")
			}
		})
	}
}

func TestUnmarshal_Truncated(t *testing.T) {
	t.Parallel()
	type extensible struct {
		asn1.Choice
		A *bool `asn1:"tag:0"`
		_ asn1.Extensible
	}
	// A large length must not cause a large allocation.
	maxLength := binary.BigEndian.AppendUint64([]byte{0x88}, math.MaxInt64)
	for name, tc := range map[string]struct {
		dst  any
		data []byte
		opts []asn1.Option
	}{
		"Empty":              {dst: new(bool)},
		"Length":             {dst: new([]byte), data: []byte{0x82, 0x01}},
		"Octets":             {dst: new([]byte), data: []byte{0x02, 0xAA}},
		"FixedSize":          {dst: new([4]byte), data: []byte{1, 2}},
		"Integer":            {dst: new(int), data: []byte{0x02, 0x01}},
		"FixedInteger":       {dst: new(int), data: []byte{0x01}, opts: withValue(0, math.MaxUint16)},
		"Elements":           {dst: new([]bool), data: []byte{0x01, 0x02, 0xFF}},
		"MaxLength":          {dst: new([]byte), data: append(maxLength, 0xAA)},
		"MaxLengthExtension": {dst: new(extensible), data: append([]byte{0x89}, maxLength...)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := oer.Unmarshal(tc.data, tc.dst, tc.opts...); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("Unmarshal() error = %v, want io.ErrUnexpectedEOF", err)
			}
			if err := oer.UnmarshalRead(bytes.NewReader(tc.data), tc.dst, tc.opts...); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("UnmarshalRead() error = %v, want io.ErrUnexpectedEOF", err)
			}
		})
	}
}

func TestUnmarshal_InvalidLength(t *testing.T) {
	t.Parallel()
	testDecode(t, map[string]testCase[[]byte]{
		"NoLengthOctets": {data: []byte{0x80}, wantErr: new(*oer.SyntaxError)},
	})
}

func TestUnmarshal_InvalidTarget(t *testing.T) {
	t.Parallel()
	for name, target := range map[string]any{
		"Nil":         nil,
		"NotPointer":  true,
		"NilPointer":  (*bool)(nil),
		"Unsupported": new(chan int),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := oer.Unmarshal([]byte{0x00}, target); !errors.As(err, new(*asn1.InvalidDecodeError)) {
				t.Errorf("Unmarshal() error = %v, want *asn1.InvalidDecodeError", err)
			}
		})
	}
}

// The decoded value does not share memory with the input.
func TestUnmarshal_Copy(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		dst, want any
		data      []byte
	}{
		"OctetString": {new([]byte), &[]byte{1, 2}, []byte{0x02, 1, 2}},
		"BitString":   {new(asn1.BitString), &asn1.BitString{Bytes: []byte{1, 2}, BitLength: 16}, []byte{0x03, 0x00, 1, 2}},
		"RawValue":    {new(oer.RawValue), &oer.RawValue{1, 2}, []byte{0x02, 1, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := oer.Unmarshal(tc.data, tc.dst); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			clear(tc.data)
			if !reflect.DeepEqual(tc.dst, tc.want) {
				t.Errorf("value after a change of the input = %v, want %v", tc.dst, tc.want)
			}
		})
	}
}

// A small input must not cause a stack overflow or a large amount of work.
func TestUnmarshal_Limits(t *testing.T) {
	t.Parallel()
	type node struct {
		Next *node `asn1:"optional"`
	}
	for name, tc := range map[string]struct {
		dst  any
		data []byte
	}{
		"Depth":        {new(node), bytes.Repeat([]byte{0x80}, 1<<20)},
		"NullElements": {new([]asn1.Null), binary.BigEndian.AppendUint64([]byte{0x08}, math.MaxInt64)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := oer.Unmarshal(tc.data, tc.dst); !errors.As(err, new(*oer.SyntaxError)) {
				t.Errorf("Unmarshal() error = %v, want *oer.SyntaxError", err)
			}
		})
	}
}

func TestUnmarshalRead(t *testing.T) {
	t.Parallel()
	data := append([]byte{0x82, 0x20, 0x00}, make([]byte, 0x2000)...)
	for name, r := range map[string]io.Reader{
		"ByteReader": bytes.NewReader(data),
		"Reader":     iotest.HalfReader(bytes.NewReader(data)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []byte
			if err := oer.UnmarshalRead(r, &got); err != nil || !bytes.Equal(got, data[3:]) {
				t.Errorf("UnmarshalRead() = (%d octets, %v), want %d octets", len(got), err, len(data)-3)
			}
		})
	}

	errRead := errors.New("read failed")
	r := io.MultiReader(bytes.NewReader([]byte{0xFF}), iotest.ErrReader(errRead))
	if err := oer.UnmarshalRead(r, new(bool)); !errors.Is(err, errRead) {
		t.Errorf("UnmarshalRead() error = %v, want %v", err, errRead)
	}
}

func TestUnmarshalDecode(t *testing.T) {
	t.Parallel()
	data := []byte("\x01a\x02bc\x00")
	for name, r := range map[string]io.Reader{
		"ByteReader": bufio.NewReader(bytes.NewReader(data)),
		"Reader":     iotest.OneByteReader(bytes.NewReader(data)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, want := range []string{"a", "bc", ""} {
				var got string
				if err := oer.UnmarshalDecode(r, &got); err != nil || got != want {
					t.Fatalf("UnmarshalDecode() = (%q, %v), want %q", got, err, want)
				}
			}
			if err := oer.UnmarshalDecode(r, new(string)); err != io.EOF {
				t.Errorf("UnmarshalDecode() at the end error = %v, want io.EOF", err)
			}
		})
	}

	if err := oer.UnmarshalDecode(bytes.NewReader([]byte{0x02, 'a'}), new(string)); err != io.ErrUnexpectedEOF {
		t.Errorf("UnmarshalDecode(truncated) error = %v, want io.ErrUnexpectedEOF", err)
	}

	errRead := errors.New("read failed")
	if err := oer.UnmarshalDecode(iotest.ErrReader(errRead), new(bool)); !errors.Is(err, errRead) {
		t.Errorf("UnmarshalDecode() error = %v, want %v", err, errRead)
	}
	// Values without octets do not read from the reader.
	for _, dst := range []any{new(asn1.Null), new(struct{}), new([0]byte)} {
		if err := oer.UnmarshalDecode(iotest.ErrReader(errRead), dst); err != nil {
			t.Errorf("UnmarshalDecode(%T) error = %v", dst, err)
		}
	}
}
