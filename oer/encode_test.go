package oer_test

import (
	"bytes"
	"errors"
	"io"
	"iter"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func TestSequence(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[struct{}]{"Empty": {data: []byte{}}})

	type mandatory struct {
		A bool
		B [2]byte
	}
	testCodec(t, map[string]testCase[mandatory]{
		"NoPreamble": {val: mandatory{A: true, B: [2]byte{0x12, 0x34}}, data: []byte{0xFF, 0x12, 0x34}},
	})

	type optional struct {
		A bool
		B *bool
		C bool // DEFAULT TRUE
	}
	boolean := &asn1.Schema{Builtin: asn1.BuiltinBoolean}
	opts := []asn1.Option{asn1.WithSchema(&asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "a", Schema: boolean},
			{Name: "b", Schema: boolean, Optional: true},
			{Name: "c", Schema: boolean, Default: true},
		},
	})}
	testCodec(t, map[string]testCase[optional]{
		"OptionalAbsent":  {val: optional{A: true, C: true}, data: []byte{0x00, 0xFF}, opts: opts},
		"OptionalPresent": {val: optional{A: true, B: new(false), C: true}, data: []byte{0x80, 0xFF, 0x00}, opts: opts},
		"NotDefault":      {val: optional{A: true, C: false}, data: []byte{0x40, 0xFF, 0x00}, opts: opts},
	})
	testDecode(t, map[string]testCase[optional]{
		"UnusedPreambleBit": {data: []byte{0x01, 0xFF}, opts: opts, wantErr: new(*oer.SyntaxError)},
	})

	type long struct {
		A, B, C, D, E, F, G, H, I []bool `asn1:"optional"`
	}
	testCodec(t, map[string]testCase[long]{
		"TwoOctetPreamble": {val: long{A: []bool{}, I: []bool{true}}, data: []byte{0x80, 0x80, 0x01, 0x00, 0x01, 0x01, 0xFF}},
	})
}

func TestSequence_Extensible(t *testing.T) {
	t.Parallel()
	type group struct {
		X bool
		Y *bool `asn1:"optional"`
	}
	type sequence struct {
		A *bool `asn1:"optional"`
		_ asn1.Extensible
		E *bool  `asn1:"optional"`
		G *group `asn1:"group"`
		_ asn1.Extensible
		Z *bool `asn1:"optional"`
	}
	testCodec(t, map[string]testCase[sequence]{
		"NoAdditions": {val: sequence{A: new(true), Z: new(false)}, data: []byte{0x60, 0xFF, 0x00}},
		"Addition":    {val: sequence{E: new(true)}, data: []byte{0x80, 0x02, 0x06, 0x80, 0x01, 0xFF}},
		"Group":       {val: sequence{G: &group{X: true}}, data: []byte{0x80, 0x02, 0x06, 0x40, 0x02, 0x00, 0xFF}},
		"Both": {val: sequence{Z: new(true), E: new(false), G: &group{Y: new(true)}}, data: []byte{
			0xA0, 0xFF, // preamble, z
			0x02, 0x06, 0xC0, // presence bitmap
			0x01, 0x00, // e
			0x03, 0x80, 0x00, 0xFF, // g
		}},
	})
	testDecode(t, map[string]testCase[sequence]{
		"UnknownAddition": {val: sequence{E: new(true)}, data: []byte{0x80, 0x02, 0x05, 0xA0, 0x01, 0xFF, 0x02, 0xAA, 0xBB}},
		"ShortBitmap":     {val: sequence{E: new(true)}, data: []byte{0x80, 0x02, 0x07, 0x80, 0x01, 0xFF}},

		"BitmapNoOctets":     {data: []byte{0x80, 0x00}, wantErr: new(*oer.SyntaxError)},
		"BitmapNoBits":       {data: []byte{0x80, 0x01, 0x00}, wantErr: new(*oer.SyntaxError)},
		"BitmapUnusedCount":  {data: []byte{0x80, 0x02, 0x08, 0x80, 0x01, 0xFF}, wantErr: new(*oer.SyntaxError)},
		"BitmapUnusedBitSet": {data: []byte{0x80, 0x02, 0x07, 0x81, 0x01, 0xFF}, wantErr: new(*oer.SyntaxError)},
		"BitmapAllZero":      {data: []byte{0x80, 0x02, 0x07, 0x00}, wantErr: new(*oer.SyntaxError)},
		"AdditionTooLong":    {data: []byte{0x80, 0x02, 0x07, 0x80, 0x02, 0xFF, 0x00}, wantErr: new(*oer.SyntaxError)},
		"AdditionTooShort":   {data: []byte{0x80, 0x02, 0x07, 0x80, 0x00}, wantErr: new(*oer.SyntaxError)},
	})

	// A group is absent if all its components are absent (Rec. ITU-T X.696,
	// section 16.5.3).
	type optionalGroup struct {
		X *bool `asn1:"optional"`
	}
	type withOptionalGroup struct {
		_ asn1.Extensible
		G *optionalGroup `asn1:"group"`
	}
	testEncode(t, map[string]testCase[withOptionalGroup]{
		"EmptyGroup": {val: withOptionalGroup{G: &optionalGroup{}}, data: []byte{0x00}},
	})
	testDecode(t, map[string]testCase[withOptionalGroup]{
		"EmptyGroup": {data: []byte{0x80, 0x02, 0x07, 0x80, 0x01, 0x00}, wantErr: new(*oer.SyntaxError)},
	})

	type withDefault struct{ E bool }
	opts := []asn1.Option{asn1.WithSchema(&asn1.Schema{
		Builtin:    asn1.BuiltinSequence,
		Extensible: true,
		Extensions: []asn1.Component{{Name: "e", Schema: &asn1.Schema{Builtin: asn1.BuiltinBoolean}, Default: true}},
	})}
	testDecode(t, map[string]testCase[withDefault]{
		"DefaultNoAdditions":     {val: withDefault{E: true}, data: []byte{0x00}, opts: opts},
		"DefaultUnknownAddition": {val: withDefault{E: true}, data: []byte{0x80, 0x02, 0x06, 0x40, 0x01, 0xAA}, opts: opts},
	})
}

// The components of the extension root use the canonical tag order, and the
// extension additions use the textual order (Rec. ITU-T X.696, section 18).
func TestSet(t *testing.T) {
	t.Parallel()
	type choice struct {
		asn1.Choice
		X *bool `asn1:"tag:5"`
		_ asn1.Extensible
		Y *bool `asn1:"tag:1"` // not part of the extension root
	}
	type set struct {
		asn1.Set
		C choice
		B bool `asn1:"tag:3"`
		_ asn1.Extensible
		F *bool `asn1:"tag:9"`
		E *bool `asn1:"tag:8"`
		_ asn1.Extensible
		A [1]byte `asn1:"tag:2"`
	}
	testCodec(t, map[string]testCase[set]{
		"Order": {val: set{A: [1]byte{0xAA}, B: true, C: choice{X: new(true)}, E: new(false), F: new(true)}, data: []byte{
			0x80, 0xAA, 0xFF, 0x85, 0xFF, // preamble, a, b, c
			0x02, 0x06, 0xC0, // presence bitmap
			0x01, 0xFF, // f
			0x01, 0x00, // e
		}},
	})
}

func TestSequenceOf(t *testing.T) {
	t.Parallel()
	size := []asn1.Option{asn1.WithConstraints(sizeRange(2, 2))}
	testCodec(t, map[string]testCase[[]bool]{
		"Empty":            {val: []bool{}, data: []byte{0x01, 0x00}},
		"OneOctetQuantity": {val: make([]bool, 128), data: append([]byte{0x01, 0x80}, make([]byte, 128)...)},
		"TwoOctetQuantity": {val: make([]bool, 256), data: append([]byte{0x02, 0x01, 0x00}, make([]byte, 256)...)},
		// A size constraint has no effect on the encoding.
		"FixedSize": {val: []bool{true, false}, data: []byte{0x01, 0x02, 0xFF, 0x00}, opts: size},
	})
	testEncode(t, map[string]testCase[[]bool]{
		"WrongSize": {val: []bool{true}, opts: size, wantErr: new(*oer.EncodeError)},
	})
	testDecode(t, map[string]testCase[[]bool]{
		"WrongSize":        {data: []byte{0x01, 0x01, 0xFF}, opts: size, wantErr: new(*oer.StructuralError)},
		"QuantityNoOctets": {data: []byte{0x00}, wantErr: new(*oer.SyntaxError)},
	})

	testCodec(t, map[string]testCase[[2]bool]{
		"Array": {val: [2]bool{false, true}, data: []byte{0x01, 0x02, 0x00, 0xFF}},
	})
	testDecode(t, map[string]testCase[[2]bool]{
		"ArrayWrongSize": {data: []byte{0x01, 0x01, 0xFF}, wantErr: new(*oer.StructuralError)},
	})
	testCodec(t, map[string]testCase[[]asn1.Null]{
		"Null": {val: make([]asn1.Null, 3), data: []byte{0x01, 0x03}},
	})
	testEncode(t, map[string]testCase[iter.Seq[bool]]{
		"Seq":     {val: slices.Values([]bool{true, false}), data: []byte{0x01, 0x02, 0xFF, 0x00}},
		"SeqLong": {val: slices.Values(make([]bool, 256)), data: append([]byte{0x02, 0x01, 0x00}, make([]byte, 256)...)},
	})
}

type (
	choiceInterface interface {
		isChoice(_ asn1.ChoiceOf[choiceAlternatives])
	}
	choiceAlternatives struct {
		asn1.Choice
		A *choiceBool `asn1:"tag:0"`
		_ asn1.Extensible
		B *choiceStruct `asn1:"tag:1"`
	}
	choiceBool   bool
	choiceStruct struct{ X bool }
)

func (choiceBool) isChoice(asn1.ChoiceOf[choiceAlternatives])    {}
func (*choiceStruct) isChoice(asn1.ChoiceOf[choiceAlternatives]) {}

func TestChoice(t *testing.T) {
	t.Parallel()
	type choice struct {
		asn1.Choice
		A *bool `asn1:"tag:0"`
		B *bool `asn1:"application,tag:62"`
		C *bool `asn1:"application,tag:63"`
		D *bool `asn1:"tag:128"`
		_ asn1.Extensible
		E *bool `asn1:"private,tag:3"`
	}
	testCodec(t, map[string]testCase[choice]{
		"ShortTag":       {val: choice{A: new(true)}, data: []byte{0x80, 0xFF}},
		"LongestShort":   {val: choice{B: new(true)}, data: []byte{0x7E, 0xFF}},
		"ShortestLong":   {val: choice{C: new(true)}, data: []byte{0x7F, 0x3F, 0xFF}},
		"TwoOctetNumber": {val: choice{D: new(true)}, data: []byte{0xBF, 0x81, 0x00, 0xFF}},
		"Extension":      {val: choice{E: new(true)}, data: []byte{0xC3, 0x01, 0xFF}},
	})
	testDecode(t, map[string]testCase[choice]{
		"UnknownExtension": {data: []byte{0x89, 0x02, 0xAA, 0xBB}},
		"LongFormSmallTag": {data: []byte{0xBF, 0x05, 0xFF}, wantErr: new(*oer.SyntaxError)},
		"PaddedTagNumber":  {data: []byte{0xBF, 0x80, 0x40, 0xFF}, wantErr: new(*oer.SyntaxError)},
		"LargeTagNumber":   {data: []byte{0xBF, 0x81, 0x80, 0x80, 0x00, 0xFF}, wantErr: new(*oer.SyntaxError)},
	})

	type closed struct {
		asn1.Choice
		A *bool `asn1:"tag:0"`
	}
	testDecode(t, map[string]testCase[closed]{
		"UnknownAlternative": {data: []byte{0x81, 0xFF}, wantErr: new(*oer.StructuralError)},
	})

	type message struct{ C choiceInterface }
	testCodec(t, map[string]testCase[message]{
		"Interface":          {val: message{choiceBool(true)}, data: []byte{0x80, 0xFF}},
		"InterfaceExtension": {val: message{&choiceStruct{X: true}}, data: []byte{0x81, 0x01, 0xFF}},
	})

	// The tag of an untagged CHOICE is that of the selected alternative (Rec.
	// ITU-T X.696, section 20.1, Note 3).
	type nested struct {
		asn1.Choice
		Untagged *closed
		Tagged   *closed `asn1:"tag:1,explicit"`
	}
	testCodec(t, map[string]testCase[nested]{
		"NestedUntagged": {val: nested{Untagged: &closed{A: new(true)}}, data: []byte{0x80, 0x80, 0xFF}},
		"NestedTagged":   {val: nested{Tagged: &closed{A: new(true)}}, data: []byte{0x81, 0x80, 0xFF}},
	})
	type twoAlternatives struct {
		asn1.Choice
		A *bool `asn1:"tag:0"`
		B *bool `asn1:"tag:1"`
	}
	type outer struct {
		asn1.Choice
		Inner *twoAlternatives
	}
	testDecode(t, map[string]testCase[outer]{
		"NestedTagMismatch": {data: []byte{0x80, 0x81, 0xFF}, wantErr: new(*oer.SyntaxError)},
	})

	type untaggedOpen struct {
		asn1.Choice
		A any
	}
	testEncode(t, map[string]testCase[untaggedOpen]{
		"UntaggedOpen": {val: untaggedOpen{A: true}, wantErr: new(*asn1.UnsupportedTypeError)},
	})
	testDecode(t, map[string]testCase[untaggedOpen]{
		"UntaggedOpen": {data: []byte{0x01, 0xFF}, wantErr: new(*asn1.InvalidDecodeError)},
	})
}

func TestOpenType(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[oer.RawValue]{
		"Empty":    {val: oer.RawValue{}, data: []byte{0x00}},
		"RawValue": {val: oer.RawValue{0xDE, 0xAD}, data: []byte{0x02, 0xDE, 0xAD}},
	})

	type message struct{ Body any }
	octets := bytes.Repeat([]byte{0xAB}, 300)
	testCodec(t, map[string]testCase[message]{
		"AnyRawValue": {val: message{oer.RawValue{0xFF}}, data: []byte{0x01, 0xFF}},
	})
	testEncode(t, map[string]testCase[message]{
		"Any":            {val: message{true}, data: []byte{0x01, 0xFF}},
		"ShortLength":    {val: message{octets[:126]}, data: slices.Concat([]byte{0x7F, 0x7E}, octets[:126])},
		"OneOctetLength": {val: message{octets[:127]}, data: slices.Concat([]byte{0x81, 0x80, 0x7F}, octets[:127])},
		"TwoOctetLength": {val: message{octets}, data: slices.Concat([]byte{0x82, 0x01, 0x2F, 0x82, 0x01, 0x2C}, octets)},
		"Valuer":         {val: message{openValue{true}}, data: []byte{0x01, 0xFF}},
		"ValuerRawValue": {val: message{openValue{oer.RawValue{0xAA}}}, data: []byte{0x01, 0xAA}},
	})

	octetString := withSchema(asn1.BuiltinOctetString, asn1.Constraints{})
	testEncode(t, map[string]testCase[oer.RawValue]{
		"WrongSchema": {val: oer.RawValue{1}, opts: octetString, wantErr: new(*asn1.UnsupportedTypeError)},
	})
	testDecode(t, map[string]testCase[oer.RawValue]{
		"WrongSchema": {data: []byte{0x01, 0x01}, opts: octetString, wantErr: new(*asn1.InvalidDecodeError)},
	})
}

// openValue is an open type that converts to and from its field.
type openValue struct{ v any }

func (*openValue) ASN1Schema() *asn1.Schema  { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }
func (o *openValue) ASN1Value() (any, error) { return o.v, nil }
func (o *openValue) SetASN1Value(decode func(any) error) error {
	var b bool
	err := decode(&b)
	o.v = b
	return err
}

// onOff is a BOOLEAN that only permits the values "on" and "off".
type onOff string

func (*onOff) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinBoolean} }

func (s *onOff) ASN1Value() (any, error) {
	if *s != "on" && *s != "off" {
		return nil, errors.New("invalid value")
	}
	return *s == "on", nil
}

func (s *onOff) SetASN1Value(decode func(any) error) error {
	var b bool
	err := decode(&b)
	*s = "off"
	if b {
		*s = "on"
	}
	return err
}

func TestValuer(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[onOff]{"Boolean": {val: "on", data: []byte{0xFF}}})
	testCodec(t, map[string]testCase[openValue]{"Open": {val: openValue{true}, data: []byte{0x01, 0xFF}}})
	testEncode(t, map[string]testCase[onOff]{"Error": {val: "", wantErr: new(*oer.EncodeError)}})
}

type validatedBool bool

func (v validatedBool) ASN1Validate() error {
	if !v {
		return errors.New("must be true")
	}
	return nil
}

func TestValidator(t *testing.T) {
	t.Parallel()
	testCodec(t, map[string]testCase[validatedBool]{
		"Valid": {val: true, data: []byte{0xFF}},
		"Skip":  {val: false, data: []byte{0x00}, opts: []asn1.Option{asn1.SkipValidation(true)}},
	})
	testEncode(t, map[string]testCase[validatedBool]{"Invalid": {val: false, wantErr: new(*oer.EncodeError)}})
	testDecode(t, map[string]testCase[validatedBool]{"Invalid": {data: []byte{0x00}, wantErr: new(*oer.StructuralError)}})
}

func TestMarshalWrite(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := oer.MarshalWrite(&buf, []byte("hi"), oer.Canonical); err != nil || buf.String() != "\x02hi" {
		t.Errorf("MarshalWrite() = (%q, %v), want %q", buf.String(), err, "\x02hi")
	}

	if err := oer.MarshalWrite(&buf, validatedBool(false)); !errors.As(err, new(*oer.EncodeError)) {
		t.Errorf("MarshalWrite(invalid value) error = %v, want *oer.EncodeError", err)
	}

	errWrite := errors.New("write failed")
	r, w := io.Pipe()
	r.CloseWithError(errWrite)
	if err := oer.MarshalWrite(w, true); !errors.Is(err, errWrite) {
		t.Errorf("MarshalWrite() error = %v, want %v", err, errWrite)
	}
}

func TestMarshal_Cycle(t *testing.T) {
	t.Parallel()
	type node struct {
		Next *node `asn1:"optional"`
	}
	n := &node{}
	n.Next = n
	if _, err := oer.Marshal(n); err == nil {
		t.Error("Marshal(cyclic value) succeeded, want error")
	}
}
