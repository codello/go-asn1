package ber_test

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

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
	testDecode(t, map[string]testCase[bmpName]{
		"SelectsEncoding": {val: "A", data: []byte{0x1E, 0x02, 0x00, 0x41}},
	})

	// The tag of the schema decides if an OPTIONAL component is present.
	type optionalStruct struct {
		M *taggedStruct `asn1:"optional"`
		B int
	}
	testDecode(t, map[string]testCase[optionalStruct]{
		"Absent":   {val: optionalStruct{B: 0x15}, data: []byte{0x30, 0x03, 0x02, 0x01, 0x15}},
		"Present":  {val: optionalStruct{M: &taggedStruct{7}, B: 0x15}, data: []byte{0x30, 0x08, 0x61, 0x03, 0x02, 0x01, 0x07, 0x02, 0x01, 0x15}},
		"OtherTag": {data: []byte{0x30, 0x08, 0x30, 0x03, 0x02, 0x01, 0x07, 0x02, 0x01, 0x15}, wantErr: new(*ber.StructuralError)},
	})
	type optionalUnmarshaler struct {
		A *boolCustom `asn1:"optional"`
		B int
	}
	testDecode(t, map[string]testCase[optionalUnmarshaler]{
		"UnmarshalerAbsent":  {val: optionalUnmarshaler{B: 0x15}, data: []byte{0x30, 0x03, 0x02, 0x01, 0x15}},
		"UnmarshalerPresent": {val: optionalUnmarshaler{A: &boolCustom{asn1.TagBoolean}, B: 0x15}, data: []byte{0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x15}},
	})
}

func TestWithSchema(t *testing.T) {
	t.Parallel()
	ctx0 := asn1.ClassContextSpecific | 0
	ctx1 := asn1.ClassContextSpecific | 1
	ctx2 := asn1.ClassContextSpecific | 2
	ctx3 := asn1.ClassContextSpecific | 3

	type pair struct {
		A int
		B string
	}
	integer := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	stacked := asn1.WithSchema(integer.With(asn1.Implicit(ctx2), asn1.Explicit(ctx1)))
	testCodec(t, map[string]testCase[any]{
		"PrintableString": {
			val:  "Hello 123",
			data: []byte{0x13, 0x09, 'H', 'e', 'l', 'l', 'o', ' ', '1', '2', '3'},
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinPrintableString})},
		},
		"UTCTime": {
			val:  time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC),
			data: timeData("260615123000Z", 0x17),
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinUTCTime})},
		},
		"Set": {
			val:  pair{A: 7, B: "ok"},
			data: []byte{0x31, 0x07, 0x02, 0x01, 0x07, 0x16, 0x02, 'o', 'k'},
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{
				Builtin: asn1.BuiltinSet,
				Components: []asn1.Component{
					{Name: "a", Schema: integer},
					{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinIA5String}},
				},
			})},
		},
		"TaggedElem": {
			val:  []int{1, 2},
			data: []byte{0x30, 0x06, 0x81, 0x01, 0x01, 0x81, 0x01, 0x02},
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{
				Builtin: asn1.BuiltinSequenceOf,
				Elem:    &asn1.Component{Taggings: []asn1.Tagging{{Tag: ctx1}}, Schema: integer},
			})},
		},
		"ExplicitImplicit": {val: 5, data: []byte{0xA1, 0x03, 0x82, 0x01, 0x05}, opts: []asn1.Option{stacked}},
		"StackedExplicit":  {val: 5, data: []byte{0xA3, 0x05, 0xA1, 0x03, 0x82, 0x01, 0x05}, opts: []asn1.Option{stacked, asn1.Explicit(ctx3)}},
	})
	testDecode(t, map[string]testCase[any]{
		"OtherStringType": {val: "", data: []byte{0x13, 0x02, 'h', 'i'}, wantErr: new(*ber.StructuralError)},
		"OtherTimeType":   {val: time.Time{}, data: timeData("260615123000Z", 0x17), wantErr: new(*ber.StructuralError)},
		"OtherListType":   {val: []int{}, data: []byte{0x31, 0x03, 0x02, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
	})

	// A pointer keeps the interface type of the value.
	openTagged := (&asn1.Schema{Builtin: asn1.BuiltinOpen}).With(asn1.Explicit(ctx0), asn1.Implicit(ctx1))
	testCodec(t, map[string]testCase[*any]{
		"AnyString": {
			val:  new(any("abc")),
			data: []byte{0x81, 0x03, 'a', 'b', 'c'},
			opts: []asn1.Option{asn1.WithSchema((&asn1.Schema{Builtin: asn1.BuiltinPrintableString}).With(asn1.Implicit(ctx1)))},
		},
		"AnyList": {
			val:  new(any([]any{3, 4})),
			data: []byte{0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04},
			opts: []asn1.Option{asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: integer}})},
		},
		"AnyTagged": {
			val:  new(any(5)),
			data: []byte{0xA1, 0x03, 0x02, 0x01, 0x05},
			opts: []asn1.Option{asn1.WithSchema(openTagged)},
		},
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
	testCodec(t, map[string]testCase[any]{
		"Scalar":        {val: valuerInt{n: 3}, data: []byte{0x02, 0x01, 30}},
		"Composite":     {val: valuerSeq{label: "hi", count: 4}, data: []byte{0x30, 0x07, 0x0C, 0x02, 'h', 'i', 0x02, 0x01, 0x04}},
		"BERPrecedence": {val: berOverridesValuer{v: 7}, data: []byte{0x02, 0x01, 0x07}},
	})

	err := ber.Unmarshal([]byte{0x02, 0x01, 0x01}, &errValueSetter{err: errTest})
	if ste, ok := errors.AsType[*ber.StructuralError](err); !ok || !errors.Is(err, errTest) || ste.Tag != asn1.TagInteger {
		t.Errorf("Unmarshal(errValueSetter) error = %v, want StructuralError that wraps %v", err, errTest)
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
	testCodec(t, map[string]testCase[defaultSeq]{
		"AllDefaults":  {val: defaultSeq{Version: 1, Custom: valuerInt{n: 2}, Name: "ok"}, data: []byte{0x30, 0x04, 0x0C, 0x02, 'o', 'k'}},
		"NonDefaults":  {val: defaultSeq{Version: 2, Custom: valuerInt{n: 3}, Name: "ok"}, data: []byte{0x30, 0x0C, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x81, 0x01, 30, 0x0C, 0x02, 'o', 'k'}},
		"GroupDefault": {val: defaultSeq{Version: 1, Custom: valuerInt{n: 2}, Name: "ok", Group: &defaultGroup{Flag: true, Code: 7}}, data: []byte{0x30, 0x07, 0x0C, 0x02, 'o', 'k', 0x01, 0x01, 0xFF}},
	})
}
