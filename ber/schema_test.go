// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"errors"
	"io"
	"math/big"
	"reflect"
	"strconv"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func schemaTagTest[T any](v T) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		s, err := asn1.SchemaFor[T]()
		if err != nil {
			t.Fatalf("SchemaFor() error = %v", err)
		}
		b, err := ber.Marshal(v)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		h, _, err := ber.RawValue(b).Header()
		if err != nil {
			t.Fatalf("Header() error = %v", err)
		}
		if got := s.Tag(); got != h.Tag {
			t.Errorf("schema tag = %v, want %v", got, h.Tag)
		}
	}
}

// TestSchema verifies that SchemaFor's outermost tag matches what Marshal writes.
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

type (
	taggedStruct struct{ A int }
	bmpName      string
	boolCustom   struct{ tag asn1.Tag }
)

func (taggedStruct) ASN1Schema() *asn1.Schema {
	return asn1.ReflectSchema[taggedStruct](asn1.Implicit(asn1.ClassApplication | 1))
}

func (bmpName) ASN1Schema() *asn1.Schema     { return &asn1.Schema{Builtin: asn1.BuiltinBMPString} }
func (*boolCustom) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinBoolean} }
func (b *boolCustom) UnmarshalBER(d *tlv.Decoder) error {
	h, r, err := d.ReadRawValue()
	if err != nil {
		return err
	}
	b.tag = h.Tag
	_, err = io.Copy(io.Discard, r)
	return err
}

func TestSchemaDefiner(t *testing.T) {
	t.Parallel()

	t.Run("OptionalBuiltInSchemaTag", func(t *testing.T) {
		t.Parallel()
		type target struct {
			M *taggedStruct `asn1:"optional"`
			B int
		}
		var v target
		// SEQUENCE matches Go struct intrinsic tag, not taggedStruct's [APPLICATION 1].
		if err := ber.Unmarshal([]byte{0x30, 0x08, 0x30, 0x03, 0x02, 0x01, 0x07, 0x02, 0x01, 0x15}, &v); err == nil {
			t.Fatal("Unmarshal(unmatched SEQUENCE) succeeded, want error")
		}
		if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x15}, &v); err != nil || v.M != nil || v.B != 0x15 {
			t.Errorf("absent = (%+v, %v)", v, err)
		}
		if err := ber.Unmarshal([]byte{0x30, 0x08, 0x61, 0x03, 0x02, 0x01, 0x07, 0x02, 0x01, 0x15}, &v); err != nil || v.M == nil || v.M.A != 7 || v.B != 0x15 {
			t.Errorf("present = (%+v, %v)", v, err)
		}
	})

	t.Run("OptionalUnmarshalerSchemaTag", func(t *testing.T) {
		t.Parallel()
		type target struct {
			A *boolCustom `asn1:"optional"`
			B int
		}
		var absent target
		if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x15}, &absent); err != nil || absent.A != nil || absent.B != 0x15 {
			t.Errorf("absent = (%+v, %v)", absent, err)
		}
		var present target
		if err := ber.Unmarshal([]byte{0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x15}, &present); err != nil || present.A == nil || present.A.tag != asn1.TagBoolean || present.B != 0x15 {
			t.Errorf("present = (%+v, %v)", present, err)
		}
	})

	t.Run("SelectsEncoding", func(t *testing.T) {
		t.Parallel()
		var got bmpName
		if err := ber.Unmarshal([]byte{0x1E, 0x02, 0x00, 0x41}, &got); err != nil || got != "A" {
			t.Errorf("Unmarshal(bmpName) = (%q, %v), want \"A\"", got, err)
		}
	})
}

func TestWithSchema(t *testing.T) {
	t.Parallel()
	ctx0 := asn1.ClassContextSpecific | 0
	ctx1 := asn1.ClassContextSpecific | 1
	ctx2 := asn1.ClassContextSpecific | 2
	ctx3 := asn1.ClassContextSpecific | 3
	app5 := asn1.ClassApplication | 5

	type pair struct {
		A int
		B string
	}
	tm := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)

	roundTrips := map[string]struct {
		val  any
		data []byte
		opts []asn1.Option
	}{
		"PrintableString": {
			val:  "Hello 123",
			data: []byte{0x13, 0x09, 'H', 'e', 'l', 'l', 'o', ' ', '1', '2', '3'},
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinPrintableString})},
		},
		"UTCTime": {
			val:  tm,
			data: timeData("260615123000Z", 0x17),
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinUTCTime})},
		},
		"SetStruct": {
			val:  pair{A: 7, B: "ok"},
			data: []byte{0x31, 0x07, 0x02, 0x01, 0x07, 0x16, 0x02, 'o', 'k'},
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{
				Builtin: asn1.BuiltinSet,
				Components: []asn1.Component{
					{Name: "a", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
					{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinIA5String}},
				},
			})},
		},
		"TaggedElem": {
			val:  []int{1, 2},
			data: []byte{0x30, 0x06, 0x81, 0x01, 0x01, 0x81, 0x01, 0x02},
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{
				Builtin: asn1.BuiltinSequenceOf,
				Elem:    &asn1.Component{Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
			})},
		},
		"ExplicitImplicit": {
			val:  5,
			data: []byte{0xA1, 0x03, 0x82, 0x01, 0x05},
			opts: []asn1.Option{asn1.WithSchema((&asn1.Schema{Builtin: asn1.BuiltinInteger}).With(asn1.Implicit(ctx2), asn1.Explicit(ctx1)))},
		},
		"StackedExplicit": {
			val:  5,
			data: []byte{0xA3, 0x05, 0xA1, 0x03, 0x82, 0x01, 0x05},
			opts: []asn1.Option{asn1.WithSchema((&asn1.Schema{Builtin: asn1.BuiltinInteger}).With(asn1.Implicit(ctx2), asn1.Explicit(ctx1))), asn1.Explicit(ctx3)},
		},
	}
	for name, tt := range roundTrips {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ber.Marshal(tt.val, tt.opts...)
			if err != nil || !bytes.Equal(got, tt.data) {
				t.Fatalf("Marshal() = (% X, %v), want % X", got, err, tt.data)
			}
			dst := reflectNew(tt.val)
			if err = ber.Unmarshal(tt.data, dst, tt.opts...); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if gotVal := reflect.ValueOf(dst).Elem().Interface(); !reflect.DeepEqual(gotVal, tt.val) {
				t.Errorf("Unmarshal() = %+v, want %+v", gotVal, tt.val)
			}
		})
	}

	t.Run("StrictTagEnforcement", func(t *testing.T) {
		t.Parallel()
		ps := &asn1.Schema{Builtin: asn1.BuiltinPrintableString}
		if _, err := ber.Marshal("bad@char", asn1.WithSchema(ps)); !errors.As(err, new(*ber.EncodeError)) {
			t.Errorf("Marshal(invalid PrintableString) error = %v, want EncodeError", err)
		}
		var s string
		if err := ber.Unmarshal([]byte{0x0C, 0x02, 'h', 'i'}, &s, asn1.WithSchema(ps)); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(UTF8 into PrintableString) error = %v, want StructuralError", err)
		}
		if err := ber.Unmarshal([]byte{0x13, 0x02, 'h', 'i'}, &s); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(Printable into plain string) error = %v, want StructuralError", err)
		}
		var gotTM time.Time
		if err := ber.Unmarshal(timeData("260615123000Z", 0x17), &gotTM); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(UTCTime into plain time.Time) error = %v, want StructuralError", err)
		}
		var sl []int
		if err := ber.Unmarshal([]byte{0x31, 0x03, 0x02, 0x01, 0x01}, &sl); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(SET into []int) error = %v, want StructuralError", err)
		}
	})

	t.Run("AnyWithSchema", func(t *testing.T) {
		t.Parallel()
		s := (&asn1.Schema{Builtin: asn1.BuiltinPrintableString}).With(asn1.Implicit(app5))
		want := []byte{0x45, 0x03, 'a', 'b', 'c'}
		if got, err := ber.Marshal(any("abc"), asn1.WithSchema(s)); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want % X", got, err, want)
		}
		var dec any
		if err := ber.Unmarshal(want, &dec, asn1.WithSchema(s)); err != nil || dec != "abc" {
			t.Fatalf("Unmarshal() = (%#v, %v), want \"abc\"", dec, err)
		}
		// Implicit over EXPLICIT open type.
		openTagged := (&asn1.Schema{Builtin: asn1.BuiltinOpen}).With(asn1.Explicit(ctx0), asn1.Implicit(ctx1))
		openBytes := []byte{0xA1, 0x03, 0x02, 0x01, 0x05}
		if got, err := ber.Marshal(any(5), asn1.WithSchema(openTagged)); err != nil || !bytes.Equal(got, openBytes) {
			t.Fatalf("Marshal(open) = (% X, %v), want % X", got, err, openBytes)
		}
		dec = nil
		if err := ber.Unmarshal(openBytes, &dec, asn1.WithSchema(openTagged)); err != nil || dec != 5 {
			t.Fatalf("Unmarshal(open) = (%#v, %v), want 5", dec, err)
		}
		// List schema into nil any.
		listS := &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}}}
		var listDec any
		if err := ber.Unmarshal([]byte{0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04}, &listDec, asn1.WithSchema(listS)); err != nil || !reflect.DeepEqual(listDec, []any{3, 4}) {
			t.Errorf("Unmarshal(list into any) = (%#v, %v), want [3 4]", listDec, err)
		}
	})

	t.Run("FlagWithSchema", func(t *testing.T) {
		t.Parallel()
		s := (&asn1.Schema{Builtin: asn1.BuiltinInteger}).With(asn1.Implicit(ctx1))
		var f ber.Flag
		if err := ber.Unmarshal([]byte{0x81, 0x01, 0x05}, &f, asn1.WithSchema(s)); err != nil || !f {
			t.Errorf("Unmarshal(Flag) = (%v, %v), want true", f, err)
		}
		var f2 ber.Flag
		if err := ber.Unmarshal([]byte{0xA2, 0x00}, &f2, asn1.Explicit(ctx2)); err != nil || !f2 {
			t.Errorf("Unmarshal(empty explicit Flag) = (%v, %v), want true", f2, err)
		}
	})
}

type valuerInt struct{ n int }

func (*valuerInt) ASN1Schema() *asn1.Schema  { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }
func (v *valuerInt) ASN1Value() (any, error) { return v.n * 10, nil }
func (v *valuerInt) SetASN1Value(decode func(any) error) error {
	var raw int
	if err := decode(&raw); err != nil {
		return err
	}
	v.n = raw / 10
	return nil
}

type valuerSeqWire struct {
	Label string
	Count int
}

type valuerSeq struct {
	label string
	count int
}

func (*valuerSeq) ASN1Schema() *asn1.Schema  { return asn1.ReflectSchema[valuerSeqWire]() }
func (v *valuerSeq) ASN1Value() (any, error) { return valuerSeqWire{v.label, v.count}, nil }
func (v *valuerSeq) SetASN1Value(decode func(any) error) error {
	var w valuerSeqWire
	if err := decode(&w); err != nil {
		return err
	}
	v.label, v.count = w.Label, w.Count
	return nil
}

type berOverridesValuer struct{ v int }

func (*berOverridesValuer) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinInteger}
}
func (*berOverridesValuer) ASN1Value() (any, error) { return nil, errors.New("Valuer should not run") }
func (*berOverridesValuer) SetASN1Value(func(any) error) error {
	return errors.New("ValueSetter should not run")
}
func (b *berOverridesValuer) MarshalBER(asn1.Options) (tlv.Header, ber.DataValue, error) {
	return ber.MarshalPrimitive(asn1.TagInteger, 1, bytes.NewReader([]byte{byte(b.v)}))
}
func (b *berOverridesValuer) UnmarshalBER(d *tlv.Decoder) error {
	_, r, err := d.ReadHeader()
	if err != nil {
		return err
	}
	bt, err := r.ReadByte()
	b.v = int(bt)
	return err
}

type noCallSetter struct{}

func (*noCallSetter) ASN1Schema() *asn1.Schema           { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }
func (*noCallSetter) SetASN1Value(func(any) error) error { return nil }

type errValueSetter struct{ err error }

func (*errValueSetter) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }
func (s *errValueSetter) SetASN1Value(decode func(any) error) error {
	var raw int
	if err := decode(&raw); err != nil {
		return err
	}
	return s.err
}

func TestValuerAndValueSetter(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		val  any
		want []byte
	}{
		"Scalar":        {valuerInt{n: 3}, []byte{0x02, 0x01, 30}},
		"Composite":     {valuerSeq{label: "hi", count: 4}, []byte{0x30, 0x07, 0x0C, 0x02, 'h', 'i', 0x02, 0x01, 0x04}},
		"BERPrecedence": {berOverridesValuer{v: 7}, []byte{0x02, 0x01, 0x07}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ber.Marshal(tt.val)
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Fatalf("Marshal() = (% X, %v), want % X", got, err, tt.want)
			}
			dst := reflectNew(tt.val)
			if err = ber.Unmarshal(tt.want, dst); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if gotVal := reflect.ValueOf(dst).Elem().Interface(); !reflect.DeepEqual(gotVal, tt.val) {
				t.Errorf("Unmarshal() = %+v, want %+v", gotVal, tt.val)
			}
		})
	}
	if err := ber.Unmarshal([]byte{0x02, 0x01, 0x01}, new(noCallSetter)); err == nil {
		t.Error("Unmarshal(noCallSetter) = nil, want error")
	}

	sentinel := errors.New("rejected value")
	err := ber.Unmarshal([]byte{0x02, 0x01, 0x01}, &errValueSetter{err: sentinel})
	if ste, ok := errors.AsType[*ber.StructuralError](err); !ok || !errors.Is(err, sentinel) || ste.Tag != asn1.TagInteger {
		t.Errorf("Unmarshal(errValueSetter) = %T (%v), want *ber.StructuralError wrapping sentinel with tag INTEGER", err, err)
	}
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
	s.Extensions[1].Default = 7
	return s
}

func TestDefaultValues(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		val  defaultSeq
		data []byte
	}{
		"AllDefaults":  {defaultSeq{Version: 1, Custom: valuerInt{n: 2}, Name: "ok"}, []byte{0x30, 0x04, 0x0C, 0x02, 'o', 'k'}},
		"NonDefaults":  {defaultSeq{Version: 2, Custom: valuerInt{n: 3}, Name: "ok"}, []byte{0x30, 0x0C, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x81, 0x01, 30, 0x0C, 0x02, 'o', 'k'}},
		"GroupDefault": {defaultSeq{Version: 1, Custom: valuerInt{n: 2}, Name: "ok", Group: &defaultGroup{Flag: true, Code: 7}}, []byte{0x30, 0x07, 0x0C, 0x02, 'o', 'k', 0x01, 0x01, 0xFF}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ber.Marshal(tt.val)
			if err != nil || !bytes.Equal(got, tt.data) {
				t.Fatalf("Marshal() = (% X, %v), want % X", got, err, tt.data)
			}
			var dec defaultSeq
			if err = ber.Unmarshal(tt.data, &dec); err != nil || !reflect.DeepEqual(dec, tt.val) {
				t.Errorf("Unmarshal() = (%+v, %v), want %+v", dec, err, tt.val)
			}
		})
	}
}
