package ber_test

import (
	"reflect"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

type (
	choiceDNSName   asn1.IA5String
	choiceBindReq   struct{ Version int }
	choiceSearchReq struct{ Base string }
	choiceUnlisted  struct{}

	protocolOpAlts struct {
		asn1.Choice
		Bind   *choiceBindReq   `asn1:"application,tag:0"`
		Search *choiceSearchReq `asn1:"application,tag:3"`
		asn1.Extensible
		DNS *choiceDNSName `asn1:"tag:2"`
	}
	protocolOp interface {
		isProtocolOp(_ asn1.ChoiceOf[protocolOpAlts])
	}

	// Tagged choice interface via SchemaDefiner on its alternatives struct;
	// also shares choiceBindReq and choiceDNSName with protocolOp.
	taggedOpAlts struct {
		asn1.Choice
		Bind *choiceBindReq `asn1:"application,tag:0"`
		DNS  *choiceDNSName `asn1:"tag:2"`
	}
	taggedOp interface {
		isTaggedOp(_ asn1.ChoiceOf[taggedOpAlts])
	}

	// Choice struct that is nested untagged in other CHOICE types.
	innerChoiceStruct struct {
		asn1.Choice
		A *string `asn1:"tag:1"`
		B *bool   `asn1:"tag:2"`
	}
	outerChoiceIfaceAlts struct {
		asn1.Choice
		Inner *innerChoiceStruct
		Bind  *choiceBindReq `asn1:"application,tag:0"`
	}
	outerChoiceIface interface {
		isOuterChoiceIface(_ asn1.ChoiceOf[outerChoiceIfaceAlts])
	}

	// Custom Valuer/ValueSetter delegating to a choice interface.
	customChoiceIfaceVal struct{ op protocolOp }
)

func (*choiceBindReq) isProtocolOp(asn1.ChoiceOf[protocolOpAlts])   {}
func (*choiceSearchReq) isProtocolOp(asn1.ChoiceOf[protocolOpAlts]) {}
func (choiceDNSName) isProtocolOp(asn1.ChoiceOf[protocolOpAlts])    {}
func (choiceUnlisted) isProtocolOp(asn1.ChoiceOf[protocolOpAlts])   {}

func (taggedOpAlts) ASN1Schema() *asn1.Schema {
	return asn1.ReflectSchema[taggedOpAlts](asn1.Explicit(asn1.ClassApplication | 9))
}
func (*choiceBindReq) isTaggedOp(asn1.ChoiceOf[taggedOpAlts]) {}
func (choiceDNSName) isTaggedOp(asn1.ChoiceOf[taggedOpAlts])  {}

func (*choiceBindReq) isOuterChoiceIface(asn1.ChoiceOf[outerChoiceIfaceAlts])     {}
func (*innerChoiceStruct) isOuterChoiceIface(asn1.ChoiceOf[outerChoiceIfaceAlts]) {}

func (*customChoiceIfaceVal) ASN1Schema() *asn1.Schema { return asn1.ReflectSchema[protocolOp]() }
func (c *customChoiceIfaceVal) ASN1Value() (any, error) {
	op := c.op
	return &op, nil
}
func (c *customChoiceIfaceVal) SetASN1Value(decode func(any) error) error {
	return decode(&c.op)
}

func TestChoice_Struct(t *testing.T) {
	t.Parallel()

	type generalName struct {
		asn1.Choice
		DNS  *asn1.IA5String `asn1:"tag:2"`
		IP   []byte          `asn1:"tag:7"`
		Null *asn1.Null      `asn1:"tag:8"`
		asn1.Extensible
		Num *int `asn1:"tag:9"`
	}
	explicit := []asn1.Option{asn1.Explicit(asn1.ClassContextSpecific | 0)}
	testCodec(t, map[string]testCase[generalName]{
		"RootString":           {val: generalName{DNS: new(asn1.IA5String("a.b"))}, data: []byte{0x82, 0x03, 'a', '.', 'b'}},
		"RootBytes":            {val: generalName{IP: []byte{127, 0, 0, 1}}, data: []byte{0x87, 0x04, 127, 0, 0, 1}},
		"EmptyBytes":           {val: generalName{IP: []byte{}}, data: []byte{0x87, 0x00}},
		"NullAlternative":      {val: generalName{Null: new(asn1.Null)}, data: []byte{0x88, 0x00}},
		"ExtensionAlternative": {val: generalName{Num: new(7)}, data: []byte{0x89, 0x01, 0x07}},
		"Explicit":             {val: generalName{Num: new(4)}, data: []byte{0xA0, 0x03, 0x89, 0x01, 0x04}, opts: explicit},
	})

	type filter struct {
		asn1.Choice
		And []filter `asn1:"tag:0"`
		Not *filter  `asn1:"tag:2"`
		Eq  *string  `asn1:"tag:3"`
	}
	testCodec(t, map[string]testCase[filter]{
		"RecursiveExplicit": {val: filter{Not: &filter{Eq: new("x")}}, data: []byte{0xA2, 0x03, 0x83, 0x01, 'x'}},
		"RecursiveList":     {val: filter{And: []filter{{Eq: new("a")}, {Not: &filter{Eq: new("b")}}}}, data: []byte{0xA0, 0x08, 0x83, 0x01, 'a', 0xA2, 0x03, 0x83, 0x01, 'b'}},
	})

	type outerChoice struct {
		asn1.Choice
		Inner *innerChoiceStruct
		Num   *int
	}
	testCodec(t, map[string]testCase[outerChoice]{
		"NestedUntagged": {val: outerChoice{Inner: &innerChoiceStruct{B: new(true)}}, data: []byte{0x82, 0x01, 0xFF}},
	})

	type plain struct {
		N *int
		S *string
	}
	schema := asn1.WithSchema(&asn1.Schema{
		Builtin: asn1.BuiltinChoice,
		Components: []asn1.Component{
			{Name: "n", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
			{Name: "s", Schema: &asn1.Schema{Builtin: asn1.BuiltinUTF8String}},
		},
	})
	testCodec(t, map[string]testCase[plain]{
		"WithSchema": {val: plain{S: new("ok")}, data: []byte{0x0C, 0x02, 'o', 'k'}, opts: []asn1.Option{schema}},
	})
}

func TestChoice_InSequence(t *testing.T) {
	t.Parallel()
	type ch struct {
		asn1.Choice
		A *string `asn1:"tag:0"`
		B *bool   `asn1:"tag:1"`
	}
	type grp struct {
		C ch
		X int
	}
	type msg struct {
		Opt    *ch `asn1:"optional"`
		Tagged *ch `asn1:"explicit,tag:2,optional"`
		Tail   int
		asn1.Extensible
		G   *grp `asn1:"group"`
		_   asn1.Extensible
		End ch
	}
	testCodec(t, map[string]testCase[msg]{
		"Full": {
			val: msg{
				Opt:    &ch{A: new("hi")},
				Tagged: &ch{B: new(false)},
				Tail:   9,
				G:      &grp{C: ch{A: new("g")}, X: 2},
				End:    ch{A: new("e")},
			},
			data: []byte{
				0x30, 0x15,
				0x80, 0x02, 'h', 'i', // Opt
				0xA2, 0x03, 0x81, 0x01, 0x00, // Tagged
				0x02, 0x01, 0x09, // Tail
				0x80, 0x01, 'g', 0x02, 0x01, 0x02, // G
				0x80, 0x01, 'e', // End
			},
		},
	})
	testDecode(t, map[string]testCase[msg]{
		"Absent": {
			val: msg{Tail: 5, End: ch{B: new(true)}},
			data: []byte{
				0x30, 0x09,
				0x02, 0x01, 0x05, // Tail
				0x85, 0x01, 0xAA, // unknown extension
				0x81, 0x01, 0xFF, // End
			},
		},
	})
}

func TestChoice_Interface(t *testing.T) {
	t.Parallel()

	type structWithIface struct {
		asn1.Choice
		Untagged protocolOp
		Tagged   protocolOp `asn1:"explicit,tag:5"`
	}
	// A pointer keeps the interface type of the value.
	testCodec(t, map[string]testCase[any]{
		"PointerReceiver":              {val: new(protocolOp(&choiceBindReq{Version: 3})), data: []byte{0x60, 0x03, 0x02, 0x01, 0x03}},
		"ValueReceiverExtension":       {val: new(protocolOp(choiceDNSName("a.com"))), data: []byte{0x82, 0x05, 'a', '.', 'c', 'o', 'm'}},
		"TaggedSchemaDefiner":          {val: new(taggedOp(choiceDNSName("x"))), data: []byte{0x69, 0x03, 0x82, 0x01, 'x'}},
		"NestedChoiceStructUntagged":   {val: new(outerChoiceIface(&innerChoiceStruct{B: new(true)})), data: []byte{0x82, 0x01, 0xFF}},
		"NestedInChoiceStructUntagged": {val: structWithIface{Untagged: &choiceBindReq{Version: 1}}, data: []byte{0x60, 0x03, 0x02, 0x01, 0x01}},
		"NestedInChoiceStructTagged":   {val: structWithIface{Tagged: choiceDNSName("hi")}, data: []byte{0xA5, 0x04, 0x82, 0x02, 'h', 'i'}},
		"ValuerAndValueSetter":         {val: customChoiceIfaceVal{op: choiceDNSName("hi")}, data: []byte{0x82, 0x02, 'h', 'i'}},
	})
	testEncode(t, map[string]testCase[any]{
		"PointerToValueReceiver": {val: new(protocolOp(new(choiceDNSName("ptr")))), data: []byte{0x82, 0x03, 'p', 't', 'r'}},
	})

	type ldapMsg struct {
		ID     int
		Op     protocolOp
		OptOp  protocolOp            `asn1:"optional"`
		TagOp  protocolOp            `asn1:"explicit,tag:4,optional"`
		Custom *customChoiceIfaceVal `asn1:"optional"`
		Tail   bool
	}
	testCodec(t, map[string]testCase[ldapMsg]{
		"InSequence": {
			val: ldapMsg{ID: 1, Op: &choiceSearchReq{Base: "x"}, TagOp: choiceDNSName("d"), Tail: true},
			data: []byte{
				0x30, 0x10,
				0x02, 0x01, 0x01, // ID
				0x63, 0x03, 0x0C, 0x01, 'x', // Op
				0xA4, 0x03, 0x82, 0x01, 'd', // TagOp
				0x01, 0x01, 0xFF, // Tail
			},
		},
	})
}

// Decoding selects exactly one alternative, also if the target has another one.
func TestChoice_Reuse(t *testing.T) {
	t.Parallel()
	s := innerChoiceStruct{A: new("old")}
	if err := ber.Unmarshal([]byte{0x82, 0x01, 0xFF}, &s); err != nil || s.A != nil || s.B == nil || !*s.B {
		t.Errorf("Unmarshal(choice struct) = (%+v, %v), want only B", s, err)
	}
	var op protocolOp = &choiceBindReq{Version: 1}
	if err := ber.Unmarshal([]byte{0x82, 0x02, 'o', 'k'}, &op); err != nil || op != choiceDNSName("ok") {
		t.Errorf("Unmarshal(choice interface) = (%#v, %v), want choiceDNSName(\"ok\")", op, err)
	}
}

func TestChoice_Errors(t *testing.T) {
	t.Parallel()
	testEncode(t, map[string]testCase[any]{
		"StructEmpty":       {val: innerChoiceStruct{}, wantErr: new(*ber.EncodeError)},
		"StructMultiple":    {val: innerChoiceStruct{A: new("x"), B: new(true)}, wantErr: new(*ber.EncodeError)},
		"InterfaceNil":      {val: new(protocolOp), wantErr: new(*ber.EncodeError)},
		"InterfaceTypedNil": {val: new(protocolOp((*choiceBindReq)(nil))), wantErr: new(*ber.EncodeError)},
		"InterfaceUnlisted": {val: new(protocolOp(choiceUnlisted{})), wantErr: new(*ber.EncodeError)},
	})
	testDecode(t, map[string]testCase[any]{
		"StructUnknownTag":    {val: innerChoiceStruct{}, data: []byte{0x85, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
		"InterfaceUnknownTag": {val: new(outerChoiceIface), data: []byte{0x85, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
	})
}

func TestChoice_UnknownAlternative(t *testing.T) {
	t.Parallel()
	type ch struct {
		asn1.Choice
		A *int `asn1:"tag:0"`
		asn1.Extensible
		B *string `asn1:"tag:1"`
	}
	type msg struct {
		Opt  *ch `asn1:"tag:0,optional"`
		List []ch
		Op   protocolOp
		Tail int
	}

	wire := []byte{
		0x30, 0x17,
		0xA0, 0x05, 0xA5, 0x03, 0x02, 0x01, 0x01, // Opt: unknown constructed alternative
		0x30, 0x08, 0x80, 0x01, 0x07, 0x85, 0x01, 0xAA, 0x81, 0x00, // List: A, unknown, B
		0x85, 0x01, 0x01, // Op: unknown alternative
		0x02, 0x01, 0x09, // Tail
	}
	got := msg{Op: choiceDNSName("old")}
	if err := ber.Unmarshal(wire, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	want := msg{Opt: &ch{}, List: []ch{{A: new(7)}, {}, {B: new("")}}, Tail: 9}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Unmarshal() = %+v, want %+v", got, want)
	}

	// An unknown alternative clears the alternative in the target.
	v := ch{A: new(1)}
	if err := ber.Unmarshal([]byte{0x85, 0x01, 0x01}, &v); err != nil || v != (ch{}) {
		t.Errorf("Unmarshal() = (%+v, %v), want empty CHOICE", v, err)
	}
}
