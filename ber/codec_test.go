package ber_test

import (
	"errors"
	"fmt"
	"iter"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

type (
	extensionPair struct {
		A int
		_ asn1.Extensible
		B bool
		_ asn1.Extensible
		C string
	}
	extensionGroup struct {
		B bool
		C int `asn1:"optional"`
	}
	groupStruct struct {
		A int
		_ asn1.Extensible
		G *extensionGroup `asn1:"group"`
		_ asn1.Extensible
		D string
	}
	recursiveList struct {
		Value int
		Next  *recursiveList `asn1:"optional"`
	}
	recursiveTree struct {
		Value    int
		Children []recursiveTree
	}
)

func TestStruct(t *testing.T) {
	t.Parallel()
	type unexportedBase struct{ A int }
	type ExportedBase struct{ A int }
	type inlineSub struct{ C int }
	type optionalExplicit struct {
		A int  `asn1:"optional,explicit,tag:0"`
		B *int `asn1:"optional,explicit,tag:1"`
		C int
		D int `asn1:"optional,explicit,tag:2"`
	}
	testCodec(t, map[string]testCase[any]{
		"Simple": {val: struct{ A, B int }{5, 6}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06}},
		"Explicit": {val: struct {
			A int `asn1:"explicit,tag:2"`
		}{2}, data: []byte{0x30, 0x05, 0xA2, 0x03, 0x02, 0x01, 0x02}},
		"OptionalNil": {val: struct {
			B *string `asn1:"optional"`
			A int
		}{nil, 6}, data: []byte{0x30, 0x03, 0x02, 0x01, 0x06}},
		"OptionalExplicitAll": {val: optionalExplicit{1, new(2), 3, 4},
			data: []byte{0x30, 0x12, 0xA0, 0x03, 0x02, 0x01, 0x01, 0xA1, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03, 0xA2, 0x03, 0x02, 0x01, 0x04}},
		"TagOverride": {val: struct {
			A string `asn1:"universal,tag:18"`
		}{"1234"}, data: []byte{0x30, 0x06, 0x12, 0x04, '1', '2', '3', '4'}},
		"ExtensionPair": {val: extensionPair{A: 1, B: true, C: "x"}, data: []byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x'}},
		"GroupAbsent":   {val: groupStruct{A: 1, D: "x"}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 'x'}},
		"GroupPresent":  {val: groupStruct{A: 1, G: &extensionGroup{B: true, C: 7}, D: "x"}, data: []byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x07, 0x0C, 0x01, 'x'}},
		"Inline": {val: struct {
			A int
			B inlineSub `asn1:"inline"`
		}{1, inlineSub{2}}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}},
		"InlinePointer": {val: struct {
			A int
			B *inlineSub `asn1:"inline"`
		}{1, &inlineSub{2}}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}},
		"EmbeddedUnexported": {val: struct {
			unexportedBase
			B bool
		}{unexportedBase{5}, true}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}},
		"EmbeddedPointer": {val: struct {
			*ExportedBase
			B bool
		}{&ExportedBase{5}, true}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}},
	})
	testEncode(t, map[string]testCase[any]{
		"NilPointer": {val: struct{ A *int }{}, wantErr: new(*ber.EncodeError)},
		"NilInlinePointer": {val: struct {
			A int
			B *inlineSub `asn1:"inline"`
		}{A: 1}, wantErr: new(*ber.EncodeError)},
		"NilEmbeddedPointer": {val: struct {
			*ExportedBase
			B bool
		}{nil, true}, wantErr: new(*ber.EncodeError)},
	})
	testDecode(t, map[string]testCase[any]{
		"OptionalExplicitFirstAbsent": {val: optionalExplicit{B: new(2), C: 3}, data: []byte{0x30, 0x08, 0xA1, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03}},
		"OptionalExplicitMismatch":    {val: optionalExplicit{}, data: []byte{0x30, 0x08, 0xA0, 0x03, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x03}, wantErr: new(*ber.StructuralError)},

		"Primitive":     {val: struct{ A, B int }{}, data: []byte{0x10, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, wantErr: new(*ber.SyntaxError)},
		"Mismatch":      {val: struct{ A, B string }{}, data: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
		"NotEnough":     {val: struct{ A, B int }{}, data: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
		"TooMany":       {val: struct{ A int }{}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, wantErr: new(*ber.StructuralError)},
		"NilUnexported": {val: struct{ *unexportedBase }{}, data: []byte{0x30, 0x03, 0x02, 0x01, 0x05}, wantErr: new(*asn1.InvalidDecodeError)},
	})
}

func TestStruct_Extensible(t *testing.T) {
	t.Parallel()
	testDecode(t, map[string]testCase[any]{
		"UnknownAtEnd": {val: struct {
			A int
			asn1.Extensible
		}{A: 1}, data: []byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03}},
		"AdditionAbsent":     {val: extensionPair{A: 1, C: "x"}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 'x'}},
		"Unknown":            {val: extensionPair{A: 1, B: true, C: "x"}, data: []byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x04, 0x01, 0xAA, 0x0C, 0x01, 'x'}},
		"UnknownConstructed": {val: extensionPair{A: 1, C: "x"}, data: []byte{0x30, 0x0D, 0x02, 0x01, 0x01, 0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00, 0x0C, 0x01, 'x'}},
		"UnknownBeforeOptional": {val: struct {
			A int
			_ asn1.Extensible
			_ asn1.Extensible
			B string `asn1:"optional"`
			C int
		}{A: 1, C: 2}, data: []byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x04, 0x01, 0xAA, 0x02, 0x01, 0x02}},
		"LeadingMarker": {val: struct {
			_ asn1.Extensible
			A bool
			_ asn1.Extensible
			B int
		}{B: 2}, data: []byte{0x30, 0x06, 0x04, 0x01, 0xAA, 0x02, 0x01, 0x02}},
		"MissingRootComponent": {val: extensionPair{}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF}, wantErr: new(*ber.StructuralError)},
		"TooManyAfterRoot":     {val: extensionPair{}, data: []byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x', 0x02, 0x01, 0x02}, wantErr: new(*ber.StructuralError)},

		"GroupWithoutOptional": {val: groupStruct{A: 1, G: &extensionGroup{B: true}, D: "x"}, data: []byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x0C, 0x01, 'x'}},
		"GroupIncomplete":      {val: groupStruct{}, data: []byte{0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x07, 0x0C, 0x01, 'x'}, wantErr: new(*ber.StructuralError)},
		"UnknownAfterGroup":    {val: groupStruct{A: 1, G: &extensionGroup{B: true}, D: "x"}, data: []byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x01, 0x01, 0xFF, 0x04, 0x01, 0xAA, 0x0C, 0x01, 'x'}},
	})
}

func TestSequenceOf(t *testing.T) {
	t.Parallel()
	data := []byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x02, 0x01, 0x02}
	testCodec(t, map[string]testCase[any]{
		"Slice": {val: []int{0x15, 0x02}, data: data},
		"Array": {val: [2]int{0x15, 0x02}, data: data},
		"Empty": {val: []int{}, data: []byte{0x30, 0x00}},
		"Any":   {val: []any{0x15, false}, data: []byte{0x30, 0x06, 0x02, 0x01, 0x15, 0x01, 0x01, 0x00}},
	})
	testDecode(t, map[string]testCase[any]{
		"TooManyValues": {val: [1]int{}, data: data, wantErr: new(*ber.StructuralError)},
		"TooFewValues":  {val: [3]int{}, data: data, wantErr: new(*ber.StructuralError)},
		"Primitive":     {val: []int{}, data: []byte{0x10, 0x03, 0x02, 0x01, 0x15}, wantErr: new(*ber.SyntaxError)},
		"TypeMismatch":  {val: []int{}, data: []byte{0x30, 0x03, 0x01, 0x01, 0x00}, wantErr: new(*ber.StructuralError)},
	})
}

func TestSequenceOf_IterSeq(t *testing.T) {
	t.Parallel()
	testEncode(t, map[string]testCase[any]{
		"Values": {val: slices.Values([]int{1, 2}), data: []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00}},
		"Implicit": {val: struct {
			S iter.Seq[bool] `asn1:"tag:1"`
		}{slices.Values([]bool{true})}, data: []byte{0x30, 0x80, 0xA1, 0x80, 0x01, 0x01, 0xFF, 0x00, 0x00, 0x00, 0x00}},
		"SeqOfSeq": {val: slices.Values([]iter.Seq[int]{slices.Values([]int{1})}),
			data: []byte{0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00}},
		"UnsupportedElement": {val: slices.Values([]any{1, make(chan int)}), wantErr: new(*asn1.UnsupportedTypeError)},
	})
}

func TestPointers(t *testing.T) {
	t.Parallel()
	type pointers struct {
		A **int
		B []*int
	}
	testCodec(t, map[string]testCase[pointers]{
		"Nested": {val: pointers{new(new(1)), []*int{new(1), new(2)}}, data: []byte{0x30, 0x0B, 0x02, 0x01, 0x01, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}},
	})
}

func TestInterfaces(t *testing.T) {
	t.Parallel()
	type open struct{ A any }
	testCodec(t, map[string]testCase[open]{
		"Integer": {val: open{5}, data: []byte{0x30, 0x03, 0x02, 0x01, 0x05}},
		"Null":    {val: open{asn1.Null{}}, data: []byte{0x30, 0x02, 0x05, 0x00}},
	})
	testEncode(t, map[string]testCase[open]{
		"Nil": {val: open{}, wantErr: new(*ber.EncodeError)},
	})

	// Only an empty interface can be decoded.
	type stringer struct{ A fmt.Stringer }
	data := []byte{0x30, 0x04, 0x06, 0x02, 0x2A, 0x03}
	testEncode(t, map[string]testCase[stringer]{
		"Stringer": {val: stringer{asn1.ObjectIdentifier{1, 2, 3}}, data: data},
	})
	testDecode(t, map[string]testCase[stringer]{
		"Stringer": {data: data, wantErr: new(*asn1.InvalidDecodeError)},
	})

	// The type of the previous value has no effect.
	v := open{int8(5)}
	if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x07}, &v); err != nil || v.A != 7 {
		t.Errorf("Unmarshal(non-nil interface) = (%#v, %v), want 7", v.A, err)
	}
}

func TestRecursive(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[any]{
		"Pointer": {val: recursiveList{1, &recursiveList{2, nil}}, data: []byte{0x30, 0x08, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x02}},
		"Slice":   {val: recursiveTree{1, []recursiveTree{{2, []recursiveTree{}}}}, data: []byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x30, 0x07, 0x30, 0x05, 0x02, 0x01, 0x02, 0x30, 0x00}},
	})
}

func TestMarshal_Cycle(t *testing.T) {
	t.Parallel()
	type setNode struct{ Children asn1.SetOf[*setNode] }
	type seqNode struct{ Children iter.Seq[*seqNode] }

	list := &recursiveList{}
	list.Next = list
	set := &setNode{}
	set.Children = asn1.SetOf[*setNode]{set}
	seq := &seqNode{}
	seq.Children = func(yield func(*seqNode) bool) { yield(seq) }
	var self any
	self = &self

	testEncode(t, map[string]testCase[any]{
		"Pointer":     {val: list, wantErr: new(*ber.EncodeError)},
		"SortedSetOf": {val: set, opts: []asn1.Option{ber.RequireSortedSetOf(true)}, wantErr: new(*ber.EncodeError)},
		"IterSeq":     {val: seq, wantErr: new(*ber.EncodeError)},
		"Interface":   {val: self, wantErr: new(*ber.EncodeError)},
	})
}

func TestInvalidTypes(t *testing.T) {
	t.Parallel()
	type badTag struct {
		A int `asn1:"optinal"`
	}
	type nestedBadTag struct{ B badTag }

	testEncode(t, map[string]testCase[any]{
		"Chan":         {val: make(chan int), wantErr: new(*asn1.UnsupportedTypeError)},
		"NestedBadTag": {val: nestedBadTag{}, wantErr: new(*asn1.UnsupportedTypeError)},
	})
	for name, v := range map[string]any{
		"Nil":                nil,
		"NilPointer":         (*string)(nil),
		"NonPointer":         "",
		"NilInterface":       new(ber.Unmarshaler),
		"Chan":               new(chan int),
		"IterSeq":            new(iter.Seq[int]),
		"NestedNilInterface": &struct{ A ber.Unmarshaler }{},
		"NestedBadTag":       &nestedBadTag{},
	} {
		t.Run("Decode/"+name, func(t *testing.T) {
			t.Parallel()
			if err := ber.Unmarshal([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, v); !errors.As(err, new(*asn1.InvalidDecodeError)) {
				t.Errorf("Unmarshal() error = %v, want InvalidDecodeError", err)
			}
		})
	}
}
