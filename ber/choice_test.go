// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"bytes"
	"errors"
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
		OpName() string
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

	// Choice struct nested untagged inside a choice interface.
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

func (*choiceBindReq) OpName() string   { return "bind" }
func (*choiceSearchReq) OpName() string { return "search" }
func (choiceDNSName) OpName() string    { return "dns" }
func (choiceUnlisted) OpName() string   { return "unlisted" }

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
	type filter struct {
		asn1.Choice
		And []filter `asn1:"tag:0"`
		Not *filter  `asn1:"tag:2"`
		Eq  *string  `asn1:"tag:3"`
	}
	type innerChoice struct {
		asn1.Choice
		A *string `asn1:"tag:0"`
		B *bool   `asn1:"tag:1"`
	}
	type outerChoice struct {
		asn1.Choice
		Inner *innerChoice
		Num   *int
	}

	tests := map[string]struct {
		val  any
		want []byte
	}{
		"RootString":           {generalName{DNS: new(asn1.IA5String("a.b"))}, []byte{0x82, 0x03, 'a', '.', 'b'}},
		"RootBytes":            {generalName{IP: []byte{127, 0, 0, 1}}, []byte{0x87, 0x04, 127, 0, 0, 1}},
		"EmptyBytes":           {generalName{IP: []byte{}}, []byte{0x87, 0x00}},
		"NullAlternative":      {generalName{Null: new(asn1.Null)}, []byte{0x88, 0x00}},
		"ExtensionAlternative": {generalName{Num: new(7)}, []byte{0x89, 0x01, 0x07}},
		"RecursiveExplicit":    {filter{Not: &filter{Eq: new("x")}}, []byte{0xA2, 0x03, 0x83, 0x01, 'x'}},
		"RecursiveList":        {filter{And: []filter{{Eq: new("a")}, {Not: &filter{Eq: new("b")}}}}, []byte{0xA0, 0x08, 0x83, 0x01, 'a', 0xA2, 0x03, 0x83, 0x01, 'b'}},
		"NestedUntaggedInner":  {outerChoice{Inner: &innerChoice{B: new(true)}}, []byte{0x81, 0x01, 0xFF}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ber.Marshal(tc.val)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("Marshal() = % X, want % X", got, tc.want)
			}
			dst := reflect.New(reflect.TypeOf(tc.val))
			if err := ber.Unmarshal(got, dst.Interface()); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if !reflect.DeepEqual(dst.Elem().Interface(), tc.val) {
				t.Errorf("Unmarshal() = %#v, want %#v", dst.Elem().Interface(), tc.val)
			}
		})
	}

	t.Run("ReuseClearsPrevious", func(t *testing.T) {
		t.Parallel()
		c := generalName{DNS: new(asn1.IA5String("old"))}
		if err := ber.Unmarshal([]byte{0x89, 0x01, 0x03}, &c); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if c.DNS != nil || c.Num == nil || *c.Num != 3 {
			t.Errorf("reused choice = %+v, want DNS=nil, Num=3", c)
		}
	})

	t.Run("WithSchemaPlainStruct", func(t *testing.T) {
		t.Parallel()
		type plain struct {
			N *int
			S *string
		}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinChoice,
			Components: []asn1.Component{
				{Name: "n", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
				{Name: "s", Schema: &asn1.Schema{Builtin: asn1.BuiltinUTF8String}},
			},
		}
		b, err := ber.Marshal(plain{S: new("ok")}, asn1.WithSchema(schema))
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		var got plain
		if err := ber.Unmarshal(b, &got, asn1.WithSchema(schema)); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if got.N != nil || got.S == nil || *got.S != "ok" {
			t.Errorf("Unmarshal() = %+v, want S=\"ok\"", got)
		}
	})

	t.Run("ExplicitOption", func(t *testing.T) {
		t.Parallel()
		ctx0 := asn1.ClassContextSpecific | 0
		in := generalName{Num: new(4)}
		b, err := ber.Marshal(in, asn1.Explicit(ctx0))
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		if want := []byte{0xA0, 0x03, 0x89, 0x01, 0x04}; !bytes.Equal(b, want) {
			t.Fatalf("Marshal() = % X, want % X", b, want)
		}
		var out generalName
		if err := ber.Unmarshal(b, &out, asn1.Explicit(ctx0)); err != nil || out.Num == nil || *out.Num != 4 {
			t.Errorf("Unmarshal() = (%+v, %v), want Num=4", out, err)
		}
		if _, err := ber.Marshal(in, asn1.Implicit(ctx0)); err == nil {
			t.Error("Marshal(Implicit on untagged CHOICE) = nil, want error")
		}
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

	// Absent optionals + unknown extension skipped before trailing root CHOICE.
	wire := []byte{
		0x30, 0x09,
		0x02, 0x01, 0x05, // Tail=5
		0x85, 0x01, 0xAA, // unknown extension
		0x81, 0x01, 0xFF, // End=B(true)
	}
	var got msg
	if err := ber.Unmarshal(wire, &got); err != nil {
		t.Fatalf("Unmarshal(absent) error = %v", err)
	}
	if got.Opt != nil || got.Tagged != nil || got.G != nil || got.Tail != 5 || got.End.B == nil || !*got.End.B {
		t.Errorf("Unmarshal(absent) = %+v", got)
	}

	// All present, including group starting with untagged CHOICE.
	full := msg{
		Opt:    &ch{A: new("hi")},
		Tagged: &ch{B: new(false)},
		Tail:   9,
		G:      &grp{C: ch{A: new("g")}, X: 2},
		End:    ch{A: new("e")},
	}
	b, err := ber.Marshal(full)
	if err != nil {
		t.Fatalf("Marshal(full) error = %v", err)
	}
	var round msg
	if err := ber.Unmarshal(b, &round); err != nil {
		t.Fatalf("Unmarshal(full) error = %v", err)
	}
	if !reflect.DeepEqual(round, full) {
		t.Errorf("round-trip = %#v, want %#v", round, full)
	}
}

func TestChoice_Interface(t *testing.T) {
	t.Parallel()

	type structWithIface struct {
		asn1.Choice
		Untagged protocolOp
		Tagged   protocolOp `asn1:"explicit,tag:5"`
	}
	tests := map[string]struct {
		in      any // pointer to value/interface to marshal and unmarshal into same type
		want    []byte
		wantVal any // expected dereferenced result; defaults to *in
	}{
		"PointerReceiver": {
			in:   new(protocolOp(&choiceBindReq{Version: 3})),
			want: []byte{0x60, 0x03, 0x02, 0x01, 0x03},
		},
		"ValueReceiverExtension": {
			in:   new(protocolOp(choiceDNSName("example.com"))),
			want: []byte{0x82, 0x0B, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'},
		},
		"PointerToValueReceiver": {
			in:      new(protocolOp(new(choiceDNSName("ptr.example")))),
			want:    []byte{0x82, 0x0B, 'p', 't', 'r', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'},
			wantVal: choiceDNSName("ptr.example"),
		},
		"TaggedSchemaDefiner": {
			in:   new(taggedOp(choiceDNSName("x"))),
			want: []byte{0x69, 0x03, 0x82, 0x01, 'x'},
		},
		"NestedChoiceStructUntagged": {
			in:   new(outerChoiceIface(&innerChoiceStruct{B: new(true)})),
			want: []byte{0x82, 0x01, 0xFF},
		},
		"NestedInChoiceStructUntagged": {
			in:   &structWithIface{Untagged: &choiceBindReq{Version: 1}},
			want: []byte{0x60, 0x03, 0x02, 0x01, 0x01},
		},
		"NestedInChoiceStructTagged": {
			in:   &structWithIface{Tagged: choiceDNSName("hi")},
			want: []byte{0xA5, 0x04, 0x82, 0x02, 'h', 'i'},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ber.Marshal(tc.in)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("Marshal() = % X, want % X", got, tc.want)
			}
			dst := reflect.New(reflect.TypeOf(tc.in).Elem())
			if err := ber.Unmarshal(got, dst.Interface()); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			wantVal := tc.wantVal
			if wantVal == nil {
				wantVal = reflect.ValueOf(tc.in).Elem().Interface()
			}
			if !reflect.DeepEqual(dst.Elem().Interface(), wantVal) {
				t.Errorf("Unmarshal() = %#v, want %#v", dst.Elem().Interface(), wantVal)
			}
		})
	}

	t.Run("ReuseReplacesPrevious", func(t *testing.T) {
		t.Parallel()
		var got protocolOp = &choiceBindReq{Version: 1}
		if err := ber.Unmarshal([]byte{0x82, 0x02, 'o', 'k'}, &got); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if dns, ok := got.(choiceDNSName); !ok || dns != "ok" {
			t.Errorf("got = %#v, want choiceDNSName(\"ok\")", got)
		}
	})

	t.Run("InSequence", func(t *testing.T) {
		t.Parallel()
		type ldapMsg struct {
			ID    int
			Op    protocolOp
			OptOp protocolOp `asn1:"optional"`
			TagOp protocolOp `asn1:"explicit,tag:4,optional"`
			Tail  bool
		}
		in := ldapMsg{
			ID:    1,
			Op:    &choiceSearchReq{Base: "dc=x"},
			TagOp: choiceDNSName("d"),
			Tail:  true,
		}
		b, err := ber.Marshal(in)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		var out ldapMsg
		if err := ber.Unmarshal(b, &out); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if !reflect.DeepEqual(out, in) {
			t.Errorf("round-trip = %#v, want %#v", out, in)
		}
	})

	t.Run("ValuerAndValueSetter", func(t *testing.T) {
		t.Parallel()
		in := customChoiceIfaceVal{op: choiceDNSName("hi")}
		b, err := ber.Marshal(&in)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		if want := []byte{0x82, 0x02, 'h', 'i'}; !bytes.Equal(b, want) {
			t.Fatalf("Marshal() = % X, want % X", b, want)
		}
		var out customChoiceIfaceVal
		if err := ber.Unmarshal(b, &out); err != nil || out.op != choiceDNSName("hi") {
			t.Errorf("Unmarshal() = (%#v, %v), want choiceDNSName(\"hi\")", out, err)
		}
		// Absent optional CHOICE with Valuer/ValueSetter does not consume the following component.
		var seq struct {
			Opt *customChoiceIfaceVal `asn1:"optional"`
			N   int
		}
		if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x07}, &seq); err != nil || seq.Opt != nil || seq.N != 7 {
			t.Errorf("Unmarshal(optional custom CHOICE) = (%+v, %v), want Opt=nil, N=7", seq, err)
		}
	})
}

func TestChoice_Errors(t *testing.T) {
	t.Parallel()
	type ch struct {
		asn1.Choice
		A *int    `asn1:"tag:0"`
		B *string `asn1:"tag:1"`
	}

	t.Run("Encode", func(t *testing.T) {
		t.Parallel()
		for name, val := range map[string]any{
			"StructEmpty":       ch{},
			"StructMultiple":    ch{A: new(1), B: new("x")},
			"InterfaceNil":      new(protocolOp),
			"InterfaceTypedNil": new(protocolOp((*choiceBindReq)(nil))),
			"InterfaceUnlisted": new(protocolOp(choiceUnlisted{})),
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if _, err := ber.Marshal(val); !errors.As(err, new(*ber.EncodeError)) {
					t.Errorf("Marshal() error = %v, want EncodeError", err)
				}
			})
		}
	})

	t.Run("Decode", func(t *testing.T) {
		t.Parallel()
		for name, target := range map[string]func() any{
			"StructUnknownTag":    func() any { return new(ch) },
			"InterfaceUnknownTag": func() any { return new(outerChoiceIface) },
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if err := ber.Unmarshal([]byte{0x85, 0x01, 0x01}, target()); !errors.As(err, new(*ber.StructuralError)) {
					t.Errorf("Unmarshal() error = %v, want StructuralError", err)
				}
			})
		}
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
