// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"errors"
	"math/big"
	"reflect"
	"strconv"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

// schemaTagTest returns a test that the schema of T has the tags that Marshal
// writes for v.
func schemaTagTest[T any](v T) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		s, err := asn1.SchemaFor[T]()
		if err != nil {
			t.Fatalf("SchemaFor() error = %v", err)
		}
		b, err := Marshal(v)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		h, _, err := RawValue(b).Header()
		if err != nil {
			t.Fatalf("Header() error = %v", err)
		}
		if tags := s.Tags(); len(tags) != 1 || tags[0] != h.Tag {
			t.Errorf("schema tags = %v, want %v", tags, h.Tag)
		}
	}
}

// TestSchema tests that the schema has the tags that Marshal writes.
func TestSchema(t *testing.T) {
	t.Parallel()
	now := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []func(t *testing.T){
		schemaTagTest(true),
		schemaTagTest(1),
		schemaTagTest(uint8(1)),
		schemaTagTest(big.NewInt(1)),
		schemaTagTest(asn1.Enumerated(1)),
		schemaTagTest(1.5),
		schemaTagTest(big.NewFloat(1.5)),
		schemaTagTest(asn1.BitString{}),
		schemaTagTest([]byte{1}),
		schemaTagTest([2]byte{}),
		schemaTagTest(asn1.Null{}),
		schemaTagTest(asn1.ObjectIdentifier{1, 2}),
		schemaTagTest(asn1.RelativeOID{1}),
		schemaTagTest("a"),
		schemaTagTest(asn1.UTF8String("a")),
		schemaTagTest(asn1.NumericString("1")),
		schemaTagTest(asn1.PrintableString("a")),
		schemaTagTest(asn1.IA5String("a")),
		schemaTagTest(asn1.VisibleString("a")),
		schemaTagTest(asn1.UniversalString("a")),
		schemaTagTest(asn1.BMPString("a")),
		schemaTagTest(now),
		schemaTagTest(asn1.Time(now)),
		schemaTagTest(asn1.UTCTime(now)),
		schemaTagTest(asn1.GeneralizedTime(now)),
		schemaTagTest(asn1.Date(time.Date(2020, 1, 2, 0, 0, 0, 0, asn1.LocalTime))),
		schemaTagTest(asn1.TimeOfDay(time.Date(1, 1, 1, 3, 4, 5, 0, asn1.LocalTime))),
		schemaTagTest(asn1.DateTime(now)),
		schemaTagTest(time.Second),
		schemaTagTest(asn1.Duration(time.Second)),
		schemaTagTest([]int{1}),
		schemaTagTest([1]int{1}),
		schemaTagTest(asn1.SetOf[int]{1}),
		schemaTagTest(struct{ A int }{1}),
	}
	for i, test := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			test(t)
		})
	}
}

func TestWithSchema(t *testing.T) {
	t.Parallel()
	ctx1 := asn1.ClassContextSpecific | 1
	ctx2 := asn1.ClassContextSpecific | 2
	app5 := asn1.ClassApplication | 5

	t.Run("Strings", func(t *testing.T) {
		t.Parallel()
		s := &asn1.Schema{Builtin: asn1.BuiltinPrintableString}
		got, err := Marshal("Hello 123", asn1.WithSchema(s))
		want := []byte{0x13, 0x09, 'H', 'e', 'l', 'l', 'o', ' ', '1', '2', '3'}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec string
		if err = Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || dec != "Hello 123" {
			t.Fatalf("Unmarshal() = (%q, %v), want (%q, nil)", dec, err, "Hello 123")
		}
		// Rejects invalid characters on encode.
		if _, err = Marshal("bad@char", asn1.WithSchema(s)); !errors.As(err, new(*EncodeError)) {
			t.Errorf("Marshal(invalid PrintableString) error = %v, want EncodeError", err)
		}
		// Rejects wrong tag (UTF8String instead of PrintableString).
		utf8Data := []byte{0x0C, 0x02, 'h', 'i'}
		if err = Unmarshal(utf8Data, &dec, asn1.WithSchema(s)); !errors.As(err, new(*StructuralError)) {
			t.Errorf("Unmarshal(UTF8String as PrintableString) error = %v, want StructuralError", err)
		}
		// Plain string without schema strictly requires UTF8String.
		if err = Unmarshal(want, &dec); !errors.As(err, new(*StructuralError)) {
			t.Errorf("Unmarshal(PrintableString into plain string) error = %v, want StructuralError", err)
		}
	})

	t.Run("Times", func(t *testing.T) {
		t.Parallel()
		s := &asn1.Schema{Builtin: asn1.BuiltinUTCTime}
		tm := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
		got, err := Marshal(tm, asn1.WithSchema(s))
		want := append([]byte{0x17, 0x0D}, []byte("260615123000Z")...)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec time.Time
		if err = Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || !dec.Equal(tm) {
			t.Fatalf("Unmarshal() = (%v, %v), want (%v, nil)", dec, err, tm)
		}
		// Plain time.Time without schema strictly requires TIME.
		if err = Unmarshal(want, &dec); !errors.As(err, new(*StructuralError)) {
			t.Errorf("Unmarshal(UTCTime into plain time.Time) error = %v, want StructuralError", err)
		}
	})

	t.Run("SetStruct", func(t *testing.T) {
		t.Parallel()
		type pair struct {
			A int
			B string
		}
		s := &asn1.Schema{
			Builtin: asn1.BuiltinSet,
			Components: []asn1.Component{
				{Name: "a", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
				{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinIA5String}},
			},
		}
		in := pair{A: 7, B: "ok"}
		got, err := Marshal(in, asn1.WithSchema(s))
		want := []byte{0x31, 0x07, 0x02, 0x01, 0x07, 0x16, 0x02, 'o', 'k'}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec pair
		if err = Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || dec != in {
			t.Fatalf("Unmarshal() = (%+v, %v), want (%+v, nil)", dec, err, in)
		}
	})

	t.Run("TaggedElem", func(t *testing.T) {
		t.Parallel()
		s := &asn1.Schema{
			Builtin: asn1.BuiltinSequenceOf,
			Elem: &asn1.Component{
				Taggings: []asn1.Tagging{{Tag: ctx1}},
				Schema:   &asn1.Schema{Builtin: asn1.BuiltinInteger},
			},
		}
		in := []int{1, 2}
		got, err := Marshal(in, asn1.WithSchema(s))
		want := []byte{0x30, 0x06, 0x81, 0x01, 0x01, 0x81, 0x01, 0x02}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec []int
		if err = Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || !reflect.DeepEqual(dec, in) {
			t.Fatalf("Unmarshal() = (%v, %v), want (%v, nil)", dec, err, in)
		}
	})

	t.Run("AnyWithSchema", func(t *testing.T) {
		t.Parallel()
		s := (&asn1.Schema{Builtin: asn1.BuiltinPrintableString}).With(asn1.Implicit(app5))
		var v any = "abc"
		got, err := Marshal(v, asn1.WithSchema(s))
		want := []byte{0x45, 0x03, 'a', 'b', 'c'}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec any
		if err = Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || dec != "abc" {
			t.Fatalf("Unmarshal() = (%#v, %v), want (%q, nil)", dec, err, "abc")
		}
		// List schema into nil any.
		listSchema := &asn1.Schema{
			Builtin: asn1.BuiltinSequenceOf,
			Elem:    &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
		}
		var listDec any
		if err = Unmarshal([]byte{0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04}, &listDec, asn1.WithSchema(listSchema)); err != nil {
			t.Fatalf("Unmarshal(list into any) error = %v", err)
		}
		if wantList := []any{3, 4}; !reflect.DeepEqual(listDec, wantList) {
			t.Errorf("Unmarshal(list into any) = %#v, want %#v", listDec, wantList)
		}
	})

	t.Run("FlagWithSchema", func(t *testing.T) {
		t.Parallel()
		s := (&asn1.Schema{Builtin: asn1.BuiltinInteger}).With(asn1.Implicit(ctx1))
		var f Flag
		if err := Unmarshal([]byte{0x81, 0x01, 0x05}, &f, asn1.WithSchema(s)); err != nil || !f {
			t.Fatalf("Unmarshal(Flag) = (%v, %v), want (true, nil)", f, err)
		}
		// Empty EXPLICIT tag into Flag.
		var f2 Flag
		if err := Unmarshal([]byte{0xA2, 0x00}, &f2, asn1.Explicit(ctx2)); err != nil || !f2 {
			t.Fatalf("Unmarshal(empty explicit Flag) = (%v, %v), want (true, nil)", f2, err)
		}
	})

	t.Run("SliceRejectsSetTag", func(t *testing.T) {
		t.Parallel()
		var s []int
		if err := Unmarshal([]byte{0x31, 0x03, 0x02, 0x01, 0x01}, &s); !errors.As(err, new(*StructuralError)) {
			t.Errorf("Unmarshal(SET into []int) error = %v, want StructuralError", err)
		}
	})
}

func TestMultiTagTaggings(t *testing.T) {
	t.Parallel()
	ctx0 := asn1.ClassContextSpecific | 0
	ctx1 := asn1.ClassContextSpecific | 1
	ctx2 := asn1.ClassContextSpecific | 2
	ctx3 := asn1.ClassContextSpecific | 3

	t.Run("ExplicitImplicit", func(t *testing.T) {
		t.Parallel()
		// [1] EXPLICIT [2] IMPLICIT INTEGER
		s := (&asn1.Schema{Builtin: asn1.BuiltinInteger}).With(asn1.Implicit(ctx2), asn1.Explicit(ctx1))
		got, err := Marshal(5, asn1.WithSchema(s))
		want := []byte{0xA1, 0x03, 0x82, 0x01, 0x05}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec int
		if err = Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || dec != 5 {
			t.Fatalf("Unmarshal() = (%d, %v), want (5, nil)", dec, err)
		}
		// Stacked outer [3] EXPLICIT on top: [3] EXPLICIT [1] EXPLICIT [2] IMPLICIT INTEGER
		got2, err := Marshal(5, asn1.WithSchema(s), asn1.Explicit(ctx3))
		want2 := []byte{0xA3, 0x05, 0xA1, 0x03, 0x82, 0x01, 0x05}
		if err != nil || !bytes.Equal(got2, want2) {
			t.Fatalf("Marshal(stacked) = (% X, %v), want (% X, nil)", got2, err, want2)
		}
		var dec2 int
		if err = Unmarshal(want2, &dec2, asn1.WithSchema(s), asn1.Explicit(ctx3)); err != nil || dec2 != 5 {
			t.Fatalf("Unmarshal(stacked) = (%d, %v), want (5, nil)", dec2, err)
		}
	})

	t.Run("ImplicitOverExplicitOpen", func(t *testing.T) {
		t.Parallel()
		// [1] IMPLICIT [0] EXPLICIT <open> -> [1] constructed wrapping the open value
		s := (&asn1.Schema{Builtin: asn1.BuiltinOpen}).With(asn1.Explicit(ctx0), asn1.Implicit(ctx1))
		got, err := Marshal(any(5), asn1.WithSchema(s))
		want := []byte{0xA1, 0x03, 0x02, 0x01, 0x05}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec any
		if err = Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || dec != 5 {
			t.Fatalf("Unmarshal() = (%#v, %v), want (5, nil)", dec, err)
		}
	})
}

// valuerInt implements asn1.Valuer and asn1.ValueSetter for INTEGER.
type valuerInt struct {
	n int
}

func (*valuerInt) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }

func (v *valuerInt) ASN1Value() (any, error) { return v.n * 10, nil }

func (v *valuerInt) SetASN1Value(decode func(any) error) error {
	var raw int
	if err := decode(&raw); err != nil {
		return err
	}
	v.n = raw / 10
	return nil
}

// valuerSeq implements asn1.Valuer and asn1.ValueSetter for a SEQUENCE.
type valuerSeq struct {
	label string
	count int
}

type valuerSeqWire struct {
	Label string
	Count int
}

func (*valuerSeq) ASN1Schema() *asn1.Schema { return asn1.ReflectSchema[valuerSeqWire]() }

func (v *valuerSeq) ASN1Value() (any, error) { return valuerSeqWire{v.label, v.count}, nil }

func (v *valuerSeq) SetASN1Value(decode func(any) error) error {
	var w valuerSeqWire
	if err := decode(&w); err != nil {
		return err
	}
	v.label, v.count = w.Label, w.Count
	return nil
}

// berOverridesValuer implements both ber.Marshaler/Unmarshaler and asn1.Valuer/ValueSetter.
type berOverridesValuer struct {
	v int
}

func (*berOverridesValuer) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinInteger}
}

func (*berOverridesValuer) ASN1Value() (any, error) {
	return nil, errors.New("Valuer should not be called")
}

func (*berOverridesValuer) SetASN1Value(func(any) error) error {
	return errors.New("ValueSetter should not be called")
}

func (b *berOverridesValuer) MarshalBER(asn1.Options) (tlv.Header, DataValue, error) {
	return MarshalPrimitive(asn1.TagInteger, 1, bytes.NewReader([]byte{byte(b.v)}))
}

func (b *berOverridesValuer) UnmarshalBER(d *tlv.Decoder) error {
	_, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	bt, err := r.ReadByte()
	if err != nil {
		return err
	}
	b.v = int(bt)
	return nil
}

// badValuer returns another Valuer (chaining is disallowed).
type badValuer struct{}

func (badValuer) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }
func (badValuer) ASN1Value() (any, error)  { return valuerInt{n: 1}, nil }

// noCallSetter returns nil without calling decode.
type noCallSetter struct{}

func (*noCallSetter) ASN1Schema() *asn1.Schema           { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }
func (*noCallSetter) SetASN1Value(func(any) error) error { return nil }

// doubleCallSetter calls decode twice.
type doubleCallSetter struct{}

func (*doubleCallSetter) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }
func (*doubleCallSetter) SetASN1Value(decode func(any) error) error {
	var a, b int
	if err := decode(&a); err != nil {
		return err
	}
	return decode(&b)
}

func TestValuerAndValueSetter(t *testing.T) {
	t.Parallel()
	t.Run("Scalar", func(t *testing.T) {
		t.Parallel()
		got, err := Marshal(valuerInt{n: 3})
		want := []byte{0x02, 0x01, 30}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec valuerInt
		if err = Unmarshal(want, &dec); err != nil || dec.n != 3 {
			t.Fatalf("Unmarshal() = (%+v, %v), want ({n:3}, nil)", dec, err)
		}
	})

	t.Run("Composite", func(t *testing.T) {
		t.Parallel()
		in := valuerSeq{label: "hi", count: 4}
		got, err := Marshal(in)
		want := []byte{0x30, 0x07, 0x0C, 0x02, 'h', 'i', 0x02, 0x01, 0x04}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec valuerSeq
		if err = Unmarshal(want, &dec); err != nil || dec != in {
			t.Fatalf("Unmarshal() = (%+v, %v), want (%+v, nil)", dec, err, in)
		}
	})

	t.Run("BERPrecedence", func(t *testing.T) {
		t.Parallel()
		got, err := Marshal(berOverridesValuer{v: 7})
		want := []byte{0x02, 0x01, 0x07}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec berOverridesValuer
		if err = Unmarshal(want, &dec); err != nil || dec.v != 7 {
			t.Fatalf("Unmarshal() = (%+v, %v), want ({v:7}, nil)", dec, err)
		}
	})

	t.Run("Errors", func(t *testing.T) {
		t.Parallel()
		if _, err := Marshal(badValuer{}); !errors.As(err, new(*EncodeError)) {
			t.Errorf("Marshal(badValuer) error = %v, want EncodeError", err)
		}
		var nc noCallSetter
		if err := Unmarshal([]byte{0x02, 0x01, 0x01}, &nc); err == nil {
			t.Error("Unmarshal(noCallSetter) error = nil, want error")
		}
		var dc doubleCallSetter
		if err := Unmarshal([]byte{0x02, 0x01, 0x01}, &dc); err == nil {
			t.Error("Unmarshal(doubleCallSetter) error = nil, want error")
		}
	})
}

type defaultGroup struct {
	Flag bool
	Code int // DEFAULT 7
}

type defaultSeq struct {
	Version int       `asn1:"tag:0,explicit"` // DEFAULT 1
	Custom  valuerInt `asn1:"tag:1"`          // DEFAULT 20 (n=2)
	Name    string
	_       asn1.Extensible
	Group   *defaultGroup `asn1:"group"`
}

func (defaultSeq) ASN1Schema() *asn1.Schema {
	s := asn1.ReflectSchema[defaultSeq]()
	s.Components[0].Default = 1
	s.Components[1].Default = 20
	s.Components[4].Default = 7
	return s
}

func TestDefaultValues(t *testing.T) {
	t.Parallel()
	t.Run("OmitOnEncodeAndPopulateOnDecode", func(t *testing.T) {
		t.Parallel()
		in := defaultSeq{Version: 1, Custom: valuerInt{n: 2}, Name: "ok"}
		got, err := Marshal(in)
		// Both Version (==1) and Custom (==20) are omitted.
		want := []byte{0x30, 0x04, 0x0C, 0x02, 'o', 'k'}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec defaultSeq
		if err = Unmarshal(want, &dec); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if dec != in {
			t.Errorf("Unmarshal() = %+v, want %+v", dec, in)
		}
	})

	t.Run("NonDefaultEncoded", func(t *testing.T) {
		t.Parallel()
		in := defaultSeq{Version: 2, Custom: valuerInt{n: 3}, Name: "ok"}
		got, err := Marshal(in)
		want := []byte{0x30, 0x0C, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x81, 0x01, 30, 0x0C, 0x02, 'o', 'k'}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want (% X, nil)", got, err, want)
		}
		var dec defaultSeq
		if err = Unmarshal(want, &dec); err != nil || dec != in {
			t.Fatalf("Unmarshal() = (%+v, %v), want (%+v, nil)", dec, err, in)
		}
	})

	t.Run("GroupDefaultPopulatedOnlyWhenGroupPresent", func(t *testing.T) {
		t.Parallel()
		// Group present with Flag=true, Code omitted -> Code gets default 7.
		data := []byte{0x30, 0x07, 0x0C, 0x02, 'o', 'k', 0x01, 0x01, 0xFF}
		var dec defaultSeq
		if err := Unmarshal(data, &dec); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if dec.Group == nil || !dec.Group.Flag || dec.Group.Code != 7 {
			t.Errorf("Unmarshal() group = %+v, want {Flag:true Code:7}", dec.Group)
		}
		// Encoding omits Code because Code == 7.
		got, err := Marshal(dec)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("Marshal() = (% X, %v), want (% X, nil)", got, err, data)
		}
	})
}
