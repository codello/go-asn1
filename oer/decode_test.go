package oer_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func TestUnmarshalStreamingAndEOF(t *testing.T) {
	t.Parallel()

	t.Run("TrailingBytesRejected", func(t *testing.T) {
		t.Parallel()
		var b bool
		if err := oer.Unmarshal([]byte{0xFF, 0x00}, &b); err == nil {
			t.Error("Unmarshal(trailing) = nil, want error")
		}
		if err := oer.UnmarshalRead(plainReader{bytes.NewReader([]byte{0xFF, 0x00})}, &b); err == nil {
			t.Error("UnmarshalRead(trailing) = nil, want error")
		}
		var n asn1.Null
		if err := oer.Unmarshal([]byte{0x00}, &n); err == nil {
			t.Error("Unmarshal(NULL + trailing) = nil, want error")
		}
		if err := oer.UnmarshalRead(plainReader{bytes.NewReader([]byte{0x00})}, &n); err == nil {
			t.Error("UnmarshalRead(NULL + trailing) = nil, want error")
		}
	})

	t.Run("UnmarshalDecodeBackToBack", func(t *testing.T) {
		t.Parallel()
		stream := []byte{
			0xFF,                // bool true
			0x03, 'a', 'b', 'c', // OCTET STRING "abc"
			0x00, // bool false
		}
		for name, mkReader := range map[string]func() io.Reader{
			"bytes.Reader": func() io.Reader { return bytes.NewReader(stream) },
			"bufio.Reader": func() io.Reader { return bufio.NewReader(plainReader{bytes.NewReader(stream)}) },
			"plainReader":  func() io.Reader { return plainReader{bytes.NewReader(stream)} },
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				r := mkReader()
				var b1 bool
				if err := oer.UnmarshalDecode(r, &b1); err != nil || !b1 {
					t.Fatalf("1st UnmarshalDecode() = (%t, %v), want (true, nil)", b1, err)
				}
				var bs []byte
				if err := oer.UnmarshalDecode(r, &bs); err != nil || string(bs) != "abc" {
					t.Fatalf("2nd UnmarshalDecode() = (%q, %v), want (\"abc\", nil)", bs, err)
				}
				var b2 bool
				if err := oer.UnmarshalDecode(r, &b2); err != nil || b2 {
					t.Fatalf("3rd UnmarshalDecode() = (%t, %v), want (false, nil)", b2, err)
				}
				// Next read at clean EOF returns io.EOF.
				if err := oer.UnmarshalDecode(r, &b1); err != io.EOF {
					t.Errorf("4th UnmarshalDecode() error = %v, want io.EOF", err)
				}
			})
		}
	})

	t.Run("EmptyInputEOF", func(t *testing.T) {
		t.Parallel()
		var b bool
		if err := oer.Unmarshal(nil, &b); err != io.ErrUnexpectedEOF {
			t.Errorf("Unmarshal(empty) error = %v, want io.ErrUnexpectedEOF", err)
		}
		if err := oer.UnmarshalRead(plainReader{bytes.NewReader(nil)}, &b); err != io.ErrUnexpectedEOF {
			t.Errorf("UnmarshalRead(empty) error = %v, want io.ErrUnexpectedEOF", err)
		}
		if err := oer.UnmarshalDecode(bytes.NewReader(nil), &b); err != io.EOF {
			t.Errorf("UnmarshalDecode(empty) error = %v, want io.EOF", err)
		}
		var fixed [4]byte
		if err := oer.UnmarshalDecode(bytes.NewReader(nil), &fixed); err != io.EOF {
			t.Errorf("UnmarshalDecode(empty, [4]byte) error = %v, want io.EOF", err)
		}
		if err := oer.UnmarshalDecode(bytes.NewReader([]byte{1, 2}), &fixed); err != io.ErrUnexpectedEOF {
			t.Errorf("UnmarshalDecode(truncated, [4]byte) error = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("ZeroByteValuesDoNotRead", func(t *testing.T) {
		t.Parallel()
		r := failReader{t: t}
		var n asn1.Null
		if err := oer.UnmarshalDecode(r, &n); err != nil {
			t.Errorf("UnmarshalDecode(NULL) error = %v", err)
		}
		type emptySeq struct{}
		var es emptySeq
		if err := oer.UnmarshalDecode(r, &es); err != nil {
			t.Errorf("UnmarshalDecode(empty SEQUENCE) error = %v", err)
		}
		var zeroArr [0]byte
		if err := oer.UnmarshalDecode(r, &zeroArr); err != nil {
			t.Errorf("UnmarshalDecode([0]byte) error = %v", err)
		}
		var zeroSlice []byte
		fixedZero := asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 0}})
		if err := oer.UnmarshalDecode(r, &zeroSlice, fixedZero); err != nil || zeroSlice == nil || len(zeroSlice) != 0 {
			t.Errorf("UnmarshalDecode(SIZE(0) []byte) = (%#v, %v), want ([]byte{}, nil)", zeroSlice, err)
		}
	})

	t.Run("ReaderErrorPropagated", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("io boom")
		var b bool
		if err := oer.UnmarshalDecode(&errReader{err: boom}, &b); !errors.Is(err, boom) {
			t.Errorf("UnmarshalDecode() error = %v, want %v", err, boom)
		}
		if err := oer.UnmarshalRead(&errReader{data: []byte{0xFF}, err: boom}, &b); !errors.Is(err, boom) {
			t.Errorf("UnmarshalRead(trailing read error) error = %v, want %v", err, boom)
		}
	})
}

func TestUnmarshalSequenceEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("UnusedPreambleBitsRejected", func(t *testing.T) {
		t.Parallel()
		type S struct {
			A *bool `asn1:"optional"`
		}
		var dst S
		var se *oer.SyntaxError
		if err := oer.Unmarshal([]byte{0x01}, &dst); !errors.As(err, &se) {
			t.Errorf("Unmarshal(non-zero unused preamble) error = %v, want *oer.SyntaxError", err)
		}
	})

	t.Run("ExtensionDefaultsWhenExtBitZeroOrShortBitmap", func(t *testing.T) {
		t.Parallel()
		type S struct {
			A bool
			E bool
		}
		schema := &asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Extensible: true,
			Components: []asn1.Component{{Name: "a", Schema: &asn1.Schema{Builtin: asn1.BuiltinBoolean}}},
			Extensions: []asn1.Component{{Name: "e", Schema: &asn1.Schema{Builtin: asn1.BuiltinBoolean}, Default: true}},
		}
		opt := asn1.WithSchema(schema)

		// extBit == 0 -> E receives default true.
		var dst S
		if err := oer.Unmarshal([]byte{0x00, 0x00}, &dst, opt); err != nil {
			t.Fatalf("Unmarshal(extBit=0) error = %v", err)
		}
		if dst.A || !dst.E {
			t.Errorf("dst = %+v, want {A:false E:true}", dst)
		}

		// extBit == 1 with A=false, extension 0 absent (0) and unknown extension 1 present (1):
		// preamble=0x80, A=0x00, extBitmap: len=2, unused=6, bits=01_000000 (0x40), unknown ext open(len=1, 0xAA).
		dst = S{}
		if err := oer.Unmarshal([]byte{0x80, 0x00, 0x02, 0x06, 0x40, 0x01, 0xAA}, &dst, opt); err != nil {
			t.Fatalf("Unmarshal(unknown ext) error = %v", err)
		}
		if dst.A || !dst.E {
			t.Errorf("dst = %+v, want {A:false E:true}", dst)
		}
	})

	t.Run("ExtensionBitmapValidation", func(t *testing.T) {
		t.Parallel()
		type S struct {
			asn1.Extensible
			E *bool `asn1:"optional"`
		}
		cases := map[string][]byte{
			"Len0":              {0x80, 0x00},
			"Len1NoBitmapBytes": {0x80, 0x01, 0x00},
			"UnusedBitsGT7":     {0x80, 0x02, 0x08, 0x80, 0x01, 0xFF},
			"NonZeroUnusedBits": {0x80, 0x02, 0x07, 0x81, 0x01, 0xFF},
			"AllZeroBitmap":     {0x80, 0x02, 0x07, 0x00},
		}
		for name, data := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var dst S
				var se *oer.SyntaxError
				if err := oer.Unmarshal(data, &dst); !errors.As(err, &se) {
					t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", data, err)
				}
			})
		}
	})

	t.Run("ExtensionOpenTypeExactLength", func(t *testing.T) {
		t.Parallel()
		type S struct {
			asn1.Extensible
			E *bool `asn1:"optional"`
		}
		// Open type has 2 bytes for a 1-byte BOOLEAN (trailing byte inside open type).
		var dst S
		var se *oer.SyntaxError
		if err := oer.Unmarshal([]byte{0x80, 0x02, 0x07, 0x80, 0x02, 0xFF, 0x00}, &dst); !errors.As(err, &se) {
			t.Errorf("Unmarshal(trailing in open type) error = %v, want *oer.SyntaxError", err)
		}
		// Open type has 0 bytes for a 1-byte BOOLEAN (hits open-type boundary early).
		if err := oer.Unmarshal([]byte{0x80, 0x02, 0x07, 0x80, 0x00}, &dst); !errors.As(err, &se) {
			t.Errorf("Unmarshal(short open type) error = %v, want *oer.SyntaxError", err)
		}
		// Same check on streaming reader!
		if err := oer.UnmarshalDecode(bytes.NewReader([]byte{0x80, 0x02, 0x07, 0x80, 0x00}), &dst); !errors.As(err, &se) {
			t.Errorf("UnmarshalDecode(short open type) error = %v, want *oer.SyntaxError", err)
		}
	})

	t.Run("ExtensionGroupEdgeCases", func(t *testing.T) {
		t.Parallel()
		// All-optional group with present bitmap bit and all-zero inner preamble must be rejected.
		type optGroup struct {
			X *bool `asn1:"optional"`
		}
		type SOpt struct {
			asn1.Extensible
			G *optGroup `asn1:"group"`
		}
		var dstOpt SOpt
		var se *oer.SyntaxError
		if err := oer.Unmarshal([]byte{0x80, 0x02, 0x07, 0x80, 0x01, 0x00}, &dstOpt); !errors.As(err, &se) {
			t.Errorf("Unmarshal(all-optional group with 0 inner preamble) error = %v, want *oer.SyntaxError", err)
		}

		// Group with mandatory 0-byte NULL still allocates group pointer.
		type nullGroup struct {
			N asn1.Null
			O *bool `asn1:"optional"`
		}
		type SNull struct {
			asn1.Extensible
			G *nullGroup `asn1:"group"`
		}
		var dstNull SNull
		if err := oer.Unmarshal([]byte{0x80, 0x02, 0x07, 0x80, 0x01, 0x00}, &dstNull); err != nil {
			t.Fatalf("Unmarshal(mandatory NULL group) error = %v", err)
		}
		if dstNull.G == nil {
			t.Error("dstNull.G = nil, want allocated group")
		}
	})
}

func TestUnmarshalChoiceEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("NestedUntaggedChoiceMismatchRejected", func(t *testing.T) {
		t.Parallel()
		type Inner struct {
			asn1.Choice
			X *bool `asn1:"tag:5"`
			Y *bool `asn1:"tag:6"`
		}
		type Outer struct {
			asn1.Choice
			In *Inner
		}
		var dst Outer
		var se *oer.SyntaxError
		// Outer tag [5], inner tag [6] -> mismatch must fail with SyntaxError.
		if err := oer.Unmarshal([]byte{0x85, 0x86, 0xFF}, &dst); !errors.As(err, &se) {
			t.Errorf("Unmarshal(mismatched nested tags) error = %v, want *oer.SyntaxError", err)
		}
	})

	t.Run("UnknownExtensionSkippedAndValidatorSkipped", func(t *testing.T) {
		t.Parallel()
		type ExtChoice struct {
			asn1.Choice
			A *bool `asn1:"tag:0"`
			asn1.Extensible
		}
		dst := ExtChoice{A: new(true)}
		// Unknown extension tag [9] (0x89), open type len=2, 0xAA 0xBB.
		if err := oer.Unmarshal([]byte{0x89, 0x02, 0xAA, 0xBB}, &dst); err != nil {
			t.Fatalf("Unmarshal(unknown CHOICE ext) error = %v", err)
		}
		if dst.A != nil {
			t.Errorf("dst.A = %v, want nil after unknown extension", dst.A)
		}
	})

	t.Run("ClosedChoiceUnknownTagRejected", func(t *testing.T) {
		t.Parallel()
		type ClosedChoice struct {
			asn1.Choice
			A *bool `asn1:"tag:0"`
		}
		var dst ClosedChoice
		var ste *oer.StructuralError
		if err := oer.Unmarshal([]byte{0x81, 0xFF}, &dst); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(unknown closed CHOICE tag) error = %v, want *oer.StructuralError", err)
		}
	})

	t.Run("InvalidTagsRejected", func(t *testing.T) {
		t.Parallel()
		type C struct {
			asn1.Choice
			A *bool `asn1:"tag:0"`
		}
		cases := map[string][]byte{
			"LongFormUnder63": {0xBF, 0x05, 0xFF},
			"NonMinimalVLQ":   {0xBF, 0x80, 0x40, 0xFF},
			"ReservedTag0":    {0x00, 0xFF},
			"ExceedsMaxTag":   {0xBF, 0x81, 0x80, 0x00, 0xFF},
		}
		for name, data := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var dst C
				var se *oer.SyntaxError
				if err := oer.Unmarshal(data, &dst); !errors.As(err, &se) {
					t.Errorf("Unmarshal(% X) error = %v, want *oer.SyntaxError", data, err)
				}
			})
		}
	})
}

func TestUnmarshalOwnershipAndDoSProtection(t *testing.T) {
	t.Parallel()

	t.Run("InputMutationIsolation", func(t *testing.T) {
		t.Parallel()
		in := []byte{0x03, 'a', 'b', 'c'}
		var bs []byte
		if err := oer.Unmarshal(in, &bs); err != nil {
			t.Fatalf("Unmarshal([]byte) error = %v", err)
		}
		in[1] = 'X'
		if string(bs) != "abc" {
			t.Errorf("mutating input mutated decoded []byte: got %q, want \"abc\"", bs)
		}

		in2 := []byte{0x03, 0x01, 0x02, 0x03}
		var rv oer.RawValue
		if err := oer.Unmarshal(in2, &rv); err != nil {
			t.Fatalf("Unmarshal(RawValue) error = %v", err)
		}
		in2[1] = 0xFF
		if !bytes.Equal(rv, []byte{0x01, 0x02, 0x03}) {
			t.Errorf("mutating input mutated decoded RawValue: got % X", rv)
		}
	})

	t.Run("StreamingHugeLengthNoOOM", func(t *testing.T) {
		t.Parallel()
		// Length = 0x7FFFFFFF (2 GiB) followed by only 2 bytes on a streaming reader.
		malicious := []byte{0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0xAA, 0xBB}
		var bs []byte
		if err := oer.UnmarshalRead(plainReader{bytes.NewReader(malicious)}, &bs); err != io.ErrUnexpectedEOF {
			t.Errorf("UnmarshalRead(huge len) error = %v, want io.ErrUnexpectedEOF", err)
		}
		if err := oer.UnmarshalDecode(bytes.NewReader(malicious), &bs); err != io.ErrUnexpectedEOF {
			t.Errorf("UnmarshalDecode(huge len) error = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("MaxIntLength", func(t *testing.T) {
		t.Parallel()
		length := binary.BigEndian.AppendUint64([]byte{0x88}, math.MaxInt)

		var bs []byte
		if err := oer.Unmarshal(append(length, 0xAA), &bs); err != io.ErrUnexpectedEOF {
			t.Errorf("Unmarshal([]byte) error = %v, want io.ErrUnexpectedEOF", err)
		}

		type extChoice struct {
			asn1.Choice
			A *bool `asn1:"tag:0"`
			asn1.Extensible
		}
		var c extChoice
		unknown := slices.Concat([]byte{0x89}, length, []byte{0xAA})
		if err := oer.Unmarshal(unknown, &c); err != io.ErrUnexpectedEOF {
			t.Errorf("Unmarshal(unknown alternative) error = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("ZeroWidthListDoSRejected", func(t *testing.T) {
		t.Parallel()
		// Quantity = 100000 (> maxZeroWidthElements 65536) for SEQUENCE OF NULL.
		malicious := []byte{0x03, 0x01, 0x86, 0xA0}
		var dst []asn1.Null
		var se *oer.SyntaxError
		if err := oer.Unmarshal(malicious, &dst); !errors.As(err, &se) {
			t.Errorf("Unmarshal(100k NULLs) error = %v, want *oer.SyntaxError", err)
		}

		// Array length mismatch is rejected before looping even for huge quantity.
		var arr [2]asn1.Null
		var ste *oer.StructuralError
		if err := oer.Unmarshal(malicious, &arr); !errors.As(err, &ste) {
			t.Errorf("Unmarshal(100k NULLs into [2]Null) error = %v, want *oer.StructuralError", err)
		}
	})

	t.Run("UnmarshalDepthLimit", func(t *testing.T) {
		t.Parallel()
		type node struct {
			Next *node `asn1:"optional"`
		}
		data := bytes.Repeat([]byte{0x80}, 10005)
		data = append(data, 0x00)
		var dst node
		var se *oer.SyntaxError
		if err := oer.Unmarshal(data, &dst); !errors.As(err, &se) {
			t.Errorf("Unmarshal(deep) error = %v, want *oer.SyntaxError", err)
		}
	})
}

func TestUnmarshalInvalidTargets(t *testing.T) {
	t.Parallel()
	for name, target := range map[string]any{
		"Nil":       nil,
		"NonPtr":    true,
		"NilPtr":    (*bool)(nil),
		"BadTarget": new(chan int),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, ok := errors.AsType[*asn1.InvalidDecodeError](oer.Unmarshal([]byte{0x00}, target)); !ok {
				t.Errorf("Unmarshal() did not return *asn1.InvalidDecodeError")
			}
		})
	}
}
