package ber_test

import (
	"bytes"
	"errors"
	"io"
	"math/big"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func TestUnmarshal_Any(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data []byte
		want any
	}{
		"PrintableString": {[]byte{0x13, 0x0b, 'T', 'e', 's', 't', ' ', 'U', 's', 'e', 'r', ' ', '1'}, "Test User 1"},
		"UTCTime":         {timeData("910506234540Z", 0x17), time.Date(1991, 5, 6, 23, 45, 40, 0, time.UTC)},
		"Boolean":         {[]byte{0x01, 0x01, 0x15}, true},
		"Integer":         {[]byte{0x02, 0x01, 0x15}, 0x15},
		"BitString":       {[]byte{0x03, 0x81, 0x04, 0x06, 0x6e, 0x5d, 0xc0}, asn1.BitString{Bytes: []byte{0b01101110, 0b01011101, 0b11000000}, BitLength: 18}},
		"OID":             {[]byte{0x06, 0x05, 0x28, 0xC2, 0x7B, 0x02, 0x01}, asn1.ObjectIdentifier{1, 0, 8571, 2, 1}},
		"OctetString":     {[]byte{0x04, 0x08, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}, []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}},
		"Null":            {[]byte{0x05, 0x81, 0x00}, asn1.Null{}},
		"RawValue":        {[]byte{0x48, 0x04, 0x01, 0x02, 0x03, 0x04}, ber.RawValue{0x48, 0x04, 0x01, 0x02, 0x03, 0x04}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got any
			if err := ber.Unmarshal(tc.data, &got); err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Unmarshal() = (%#v, %v), want %#v", got, err, tc.want)
			}
		})
	}
}

func TestUnmarshal_Options(t *testing.T) {
	t.Parallel()
	ctx0 := asn1.ClassContextSpecific | 0
	testDecode(t, map[string]testCase[int]{
		"Implicit":        {val: 0x15, data: []byte{0x80, 0x01, 0x15}, opts: []asn1.Option{asn1.Implicit(ctx0)}},
		"Explicit":        {val: 0x15, data: []byte{0xA0, 0x03, 0x02, 0x01, 0x15}, opts: []asn1.Option{asn1.Explicit(ctx0)}},
		"LaterOptionWins": {val: 0x15, data: []byte{0x80, 0x01, 0x15}, opts: []asn1.Option{asn1.Explicit(ctx0), asn1.Implicit(ctx0)}},

		"TagMismatch":       {data: []byte{0x81, 0x01, 0x15}, opts: []asn1.Option{asn1.Implicit(ctx0)}, wantErr: new(*ber.StructuralError)},
		"ExplicitMismatch":  {data: []byte{0xA1, 0x03, 0x02, 0x01, 0x15}, opts: []asn1.Option{asn1.Explicit(ctx0)}, wantErr: new(*ber.StructuralError)},
		"ExplicitPrimitive": {data: []byte{0x80, 0x01, 0x15}, opts: []asn1.Option{asn1.Explicit(ctx0)}, wantErr: new(*ber.SyntaxError)},
		"ExplicitTwoValues": {data: []byte{0xA0, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x15}, opts: []asn1.Option{asn1.Explicit(ctx0)}, wantErr: new(*ber.SyntaxError)},
	})
	testDecode(t, map[string]testCase[[]byte]{
		"ImplicitConstructed": {val: []byte{0xAA, 0xBB}, data: []byte{0xA0, 0x06, 0x04, 0x01, 0xAA, 0x04, 0x01, 0xBB}, opts: []asn1.Option{asn1.Implicit(ctx0)}},
	})
}

func TestUnmarshal_InvalidOptions(t *testing.T) {
	t.Parallel()
	opts := []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinOpen}), asn1.Implicit(asn1.ClassContextSpecific | 0)}
	if err := ber.Unmarshal([]byte{0x80, 0x01, 0x15}, new(any), opts...); err == nil {
		t.Error("Unmarshal() = nil, want error")
	}
	d := tlv.NewDecoder(bytes.NewReader([]byte{0x80, 0x01, 0x15}))
	if err := ber.UnmarshalDecodeAll(d, new([]any), opts...); err == nil {
		t.Error("UnmarshalDecodeAll() = nil, want error")
	}
}

func TestUnmarshalDecode(t *testing.T) {
	t.Parallel()
	d := tlv.NewDecoder(bytes.NewReader([]byte{0x02, 0x01, 0x01, 0x02, 0x01, 0x02}))
	for _, want := range []int{1, 2} {
		var got int
		if err := ber.UnmarshalDecode(d, &got); err != nil || got != want {
			t.Fatalf("UnmarshalDecode() = (%d, %v), want %d", got, err, want)
		}
	}
	var i int
	if err := ber.UnmarshalDecode(d, &i); err != io.EOF {
		t.Errorf("UnmarshalDecode() at EOF = %v, want io.EOF", err)
	}

	// Decoder state is positioned right after the value.
	d2 := tlv.NewDecoder(bytes.NewReader([]byte{0x02, 0x01, 0x15, 0x05, 0x00}))
	if err := ber.UnmarshalDecode(d2, &i); err != nil || d2.StackDepth() != 0 || d2.InputOffset() != 3 {
		t.Errorf("state after UnmarshalDecode: depth=%d offset=%d err=%v, want 0, 3, nil", d2.StackDepth(), d2.InputOffset(), err)
	}
}

func TestUnmarshalDecodeAll(t *testing.T) {
	t.Parallel()
	t.Run("TopLevel", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x02, 0x01, 0x01, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x02, 0x01, 0x03}))
		var got []any
		if err := ber.UnmarshalDecodeAll(d, &got); err != nil {
			t.Fatalf("UnmarshalDecodeAll() error = %v", err)
		}
		if want := []any{1, ber.RawValue{0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00}, 3}; !reflect.DeepEqual(got, want) {
			t.Errorf("UnmarshalDecodeAll() = %v, want %v", got, want)
		}
	})

	t.Run("ReadsEndOfContents", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x05, 0x00}))
		if _, _, err := d.ReadHeader(); err != nil {
			t.Fatal(err)
		}
		var got []int
		if err := ber.UnmarshalDecodeAll(d, &got); err != nil || !slices.Equal(got, []int{1, 2}) {
			t.Fatalf("UnmarshalDecodeAll() = (%v, %v), want [1 2]", got, err)
		}
		if h, _, err := d.ReadHeader(); err != nil || h.Tag != asn1.TagNull {
			t.Errorf("next ReadHeader() = (%v, %v), want NULL", h, err)
		}
	})

	t.Run("InsideUnmarshaler", func(t *testing.T) {
		t.Parallel()
		var items []int
		u := unmarshalerFunc(func(d *tlv.Decoder) error {
			if _, _, err := d.ReadHeader(); err != nil {
				return err
			}
			return ber.UnmarshalDecodeAll(d, &items)
		})
		if err := ber.Unmarshal([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00}, &u); err != nil || !slices.Equal(items, []int{1, 2}) {
			t.Errorf("Unmarshal() = (%v, %v), want [1 2]", items, err)
		}
	})
}

func TestUnmarshal_Unmarshaler(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data []byte
		want asn1.Tag
	}{
		"Primitive":         {[]byte{0x02, 0x01, 0x15}, asn1.TagInteger},
		"Constructed":       {[]byte{0x30, 0x03, 0x02, 0x01, 0x15}, asn1.TagSequence},
		"ImplicitTagIsKept": {[]byte{0x80, 0x01, 0x15}, asn1.ClassContextSpecific | 0},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got asn1.Tag
			u := unmarshalerFunc(func(d *tlv.Decoder) error {
				h, r, err := d.ReadRawValue()
				if err != nil {
					return err
				}
				got = h.Tag
				_, err = io.Copy(io.Discard, r)
				return err
			})
			if err := ber.Unmarshal(tc.data, &u); err != nil || got != tc.want {
				t.Errorf("Unmarshal() = (%s, %v), want %s", got, err, tc.want)
			}
		})
	}

	// UnmarshalBER must read exactly one data value.
	for name, u := range map[string]unmarshalerFunc{
		"NoValue": func(*tlv.Decoder) error { return nil },
		"PartialValue": func(d *tlv.Decoder) error {
			_, _, err := d.ReadHeader()
			return err
		},
		"TwoValues": func(d *tlv.Decoder) error {
			return errors.Join(ber.UnmarshalDecode(d, new(int)), ber.UnmarshalDecode(d, new(int)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := ber.Unmarshal([]byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x15}, &struct {
				U *unmarshalerFunc
				asn1.Extensible
			}{U: &u}); err == nil {
				t.Error("Unmarshal() = nil, want error")
			}
		})
	}
}

func TestUnmarshal_ErrorOffset(t *testing.T) {
	t.Parallel()
	t.Run("Syntax", func(t *testing.T) {
		t.Parallel()
		err := ber.Unmarshal([]byte{0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x01}, new([]int))
		se, ok := errors.AsType[*ber.SyntaxError](err)
		if !ok || se.Tag != asn1.TagInteger || se.ByteOffset != 5 {
			t.Errorf("error = %v, want SyntaxError(%s, offset=5)", err, asn1.TagInteger)
		}
	})
	t.Run("Structural", func(t *testing.T) {
		t.Parallel()
		err := ber.Unmarshal([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF}, new([]int))
		ste, ok := errors.AsType[*ber.StructuralError](err)
		if !ok || ste.Tag != asn1.TagBoolean || ste.ByteOffset != 5 {
			t.Errorf("error = %v, want StructuralError(%s, offset=5)", err, asn1.TagBoolean)
		}
	})
	t.Run("Unmarshaler", func(t *testing.T) {
		t.Parallel()
		// The tag and the offset are set for an error without them.
		u := unmarshalerFunc(func(*tlv.Decoder) error { return &ber.SyntaxError{Err: errTest} })
		err := ber.Unmarshal([]byte{0x30, 0x03, 0x01, 0x01, 0xFF}, &struct{ U *unmarshalerFunc }{&u})
		se, ok := errors.AsType[*ber.SyntaxError](err)
		if !ok || se.Tag != asn1.TagBoolean || se.ByteOffset != 2 || !errors.Is(err, errTest) {
			t.Errorf("error = %v, want SyntaxError(%s, offset=2)", err, asn1.TagBoolean)
		}
	})
}

func TestUnmarshal_ExtraData(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data   []byte
		target any
	}{
		"AfterPrimitive":   {[]byte{0x02, 0x01, 0x15, 0x02, 0x01, 0x15}, new(int)},
		"AfterConstructed": {[]byte{0x30, 0x03, 0x02, 0x01, 0x15, 0x05, 0x00}, new([]int)},
		"IncompleteHeader": {[]byte{0x02, 0x01, 0x15, 0x02}, new(int)},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := ber.Unmarshal(tc.data, tc.target); err == nil {
				t.Error("Unmarshal() = nil, want error")
			}
		})
	}
}

func TestUnmarshalRead(t *testing.T) {
	t.Parallel()
	var got int
	if err := ber.UnmarshalRead(bytes.NewReader([]byte{0x02, 0x02, 0x00}), &got); err == nil {
		t.Error("UnmarshalRead(truncated) = nil, want error")
	}
	// An error does not have an effect on the next call.
	if err := ber.UnmarshalRead(iotest.DataErrReader(bytes.NewReader([]byte{0x02, 0x01, 0x07})), &got); err != nil || got != 7 {
		t.Errorf("UnmarshalRead() = (%d, %v), want 7", got, err)
	}
	r := io.MultiReader(bytes.NewReader([]byte{0x02, 0x01, 0x07}), iotest.ErrReader(errTest))
	if err := ber.UnmarshalRead(r, &got); !errors.Is(err, errTest) {
		t.Errorf("UnmarshalRead() error = %v, want %v", err, errTest)
	}
}

// A small input with a large length must not cause a large allocation.
func TestUnmarshal_WrongLength(t *testing.T) { //nolint:paralleltest // Measures runtime.MemStats.TotalAlloc.
	header := func(tag ...byte) []byte {
		return append(tag, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00)
	}
	tests := map[string]struct {
		data []byte
		val  any
	}{
		"BigInt":    {header(0x02), new(big.Int)},
		"Real":      {header(0x09), new(float64)},
		"BigReal":   {header(0x09), new(big.Float)},
		"BitString": {header(0x03), new(asn1.BitString)},
		"String":    {header(0x0C), new(string)},
		"Bytes":     {header(0x04), new([]byte)},
		"Time":      {header(0x0E), new(asn1.Time)},
		"Date":      {header(0x1F, 0x1F), new(asn1.Date)},
		"RawValue":  {header(0x04), new(ber.RawValue)},
		"OID":       {header(0x06), new(asn1.ObjectIdentifier)},
		"RelOID":    {header(0x0D), new(asn1.RelativeOID)},
	}
	for name, tt := range tests { //nolint:paralleltest // Measures runtime.MemStats.TotalAlloc.
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := ber.Unmarshal(tt.data, tt.val)
			runtime.ReadMemStats(&after)
			if err == nil {
				t.Error("Unmarshal() = nil, want error")
			}
			if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
				t.Errorf("Unmarshal() allocated %d bytes", n)
			}
		})
	}
}

// A small input must not cause a stack overflow.
func TestUnmarshal_MaxDepth(t *testing.T) {
	t.Parallel()
	type tree struct{ Kids []tree }
	for name, tt := range map[string]struct {
		depth   int
		wantErr bool
	}{
		"Reasonable": {100, false},
		"Excessive":  {1 << 20, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data := slices.Concat(bytes.Repeat([]byte{0x30, 0x80}, tt.depth-1), []byte{0x30, 0x00}, bytes.Repeat([]byte{0x00, 0x00}, tt.depth-1))
			var v tree
			err := ber.Unmarshal(data, &v)
			if _, ok := errors.AsType[*ber.SyntaxError](err); ok != tt.wantErr {
				t.Errorf("Unmarshal() error = %v, want SyntaxError: %t", err, tt.wantErr)
			}
		})
	}
}
