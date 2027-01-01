package ber_test

import (
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

// x690ExampleSet models the SET example from Rec. ITU-T X.690, section 9.3.
type x690ChoiceB struct {
	asn1.Choice
	C *int `asn1:"tag:2"`
	D *int `asn1:"tag:4"`
}

type x690ChoiceF struct {
	asn1.Choice
	G *int `asn1:"tag:5"`
	H *int `asn1:"tag:6"`
}

type x690ChoiceI struct {
	asn1.Choice
	J *int `asn1:"tag:0"`
}

type x690ChoiceE struct {
	asn1.Choice
	F *x690ChoiceF
	I *x690ChoiceI
}

type x690ExampleSet struct {
	asn1.Set
	A int         `asn1:"tag:3"`
	B x690ChoiceB `asn1:"tag:1,explicit"`
	E x690ChoiceE
}

type setExtGroupDefault struct {
	G1 int `asn1:"tag:10"`
	G2 int `asn1:"tag:11"`
}

type setWithDefault struct {
	asn1.Set
	Flag bool `asn1:"tag:1"`
	Num  int  `asn1:"tag:0"`
	_    asn1.Extensible
	Ext  int                 `asn1:"tag:2"`
	Grp  *setExtGroupDefault `asn1:"group"`
}

func (setWithDefault) ASN1Schema() *asn1.Schema {
	s := asn1.ReflectSchema[setWithDefault]()
	s.Components[0].Default = true
	s.Extensions[0].Default = 7
	s.Extensions[2].Default = 42
	return s
}

func TestSet_Order(t *testing.T) {
	t.Parallel()
	// Declaration order is intentionally reverse of canonical tag order (Rec.
	// ITU-T X.680, section 8.6): PRIVATE 0 > CONTEXT 1 > CONTEXT 0 >
	// APPLICATION 2 > UNIVERSAL 2.
	type classSet struct {
		asn1.Set
		Priv int `asn1:"private,tag:0"`
		Ctx1 int `asn1:"tag:1"`
		Ctx0 int `asn1:"tag:0"`
		App2 int `asn1:"application,tag:2"`
		Univ int
	}
	v := classSet{Priv: 5, Ctx1: 4, Ctx0: 3, App2: 2, Univ: 1}

	unsorted := []byte{
		0x31, 0x0F,
		0xC0, 0x01, 0x05, // [PRIVATE 0]
		0x81, 0x01, 0x04, // [1]
		0x80, 0x01, 0x03, // [0]
		0x42, 0x01, 0x02, // [APPLICATION 2]
		0x02, 0x01, 0x01, // [UNIVERSAL 2]
	}
	derWant := []byte{
		0x31, 0x0F,
		0x02, 0x01, 0x01, // [UNIVERSAL 2]
		0x42, 0x01, 0x02, // [APPLICATION 2]
		0x80, 0x01, 0x03, // [0]
		0x81, 0x01, 0x04, // [1]
		0xC0, 0x01, 0x05, // [PRIVATE 0]
	}
	cerWant := []byte{
		0x31, 0x80,
		0x02, 0x01, 0x01, // [UNIVERSAL 2]
		0x42, 0x01, 0x02, // [APPLICATION 2]
		0x80, 0x01, 0x03, // [0]
		0x81, 0x01, 0x04, // [1]
		0xC0, 0x01, 0x05, // [PRIVATE 0]
		0x00, 0x00,
	}

	der, cer := []asn1.Option{ber.DER}, []asn1.Option{ber.CER}
	testCodec(t, map[string]testCase[classSet]{
		"DER": {val: v, data: derWant, opts: der},
		"CER": {val: v, data: cerWant, opts: cer},
	})
	testDecode(t, map[string]testCase[classSet]{
		"BERCanonical": {val: v, data: derWant},
		"BERUnsorted":  {val: v, data: unsorted},
		"DERUnsorted":  {data: unsorted, opts: der, wantErr: new(*ber.SyntaxError)},
		"DERAnyOrder":  {val: v, data: unsorted, opts: []asn1.Option{ber.DER, ber.WithSetOrder(ber.SetOrderAny)}},
	})

	// BER permits any order, so only the result of decoding is checked.
	got, err := ber.Marshal(v)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var dst classSet
	if err := ber.Unmarshal(got, &dst); err != nil || dst != v {
		t.Errorf("Unmarshal(Marshal()) = (%+v, %v), want %+v", dst, err, v)
	}
}

func TestSet_UntaggedChoiceOrder(t *testing.T) {
	t.Parallel()
	// Rec. ITU-T X.690, section 9.3 vs 10.3:
	// E is an untagged CHOICE whose smallest possible tag is [0], while the
	// chosen alternative here is G with tag [5].
	v := x690ExampleSet{
		A: 1,
		B: x690ChoiceB{C: new(2)},
		E: x690ChoiceE{F: &x690ChoiceF{G: new(3)}},
	}

	// DER (10.3) orders by encoded tag: B ([1]), A ([3]), E.F.G ([5]).
	derWant := []byte{
		0x31, 0x0B,
		0xA1, 0x03, 0x82, 0x01, 0x02, // B: [1] EXPLICIT [2] 2
		0x83, 0x01, 0x01, // A: [3] 1
		0x85, 0x01, 0x03, // E.F.G: [5] 3
	}
	// CER (9.3) orders by smallest possible tag: E (min [0]), B ([1]), A ([3]).
	cerWant := []byte{
		0x31, 0x80,
		0x85, 0x01, 0x03, // E.F.G: [5] 3 (min tag [0])
		0xA1, 0x80, 0x82, 0x01, 0x02, 0x00, 0x00, // B: [1] EXPLICIT [2] 2
		0x83, 0x01, 0x01, // A: [3] 1
		0x00, 0x00,
	}
	testCodec(t, map[string]testCase[x690ExampleSet]{
		"DER": {val: v, data: derWant, opts: []asn1.Option{ber.DER}},
		"CER": {val: v, data: cerWant, opts: []asn1.Option{ber.CER}},
	})

	cerDefinite := []byte{
		0x31, 0x0B,
		0x85, 0x01, 0x03,
		0xA1, 0x03, 0x82, 0x01, 0x02,
		0x83, 0x01, 0x01,
	}
	testDecode(t, map[string]testCase[x690ExampleSet]{
		"CEROrderInDER": {data: cerDefinite, opts: []asn1.Option{ber.DER}, wantErr: new(*ber.SyntaxError)},
		"DEROrderInCER": {data: derWant, opts: []asn1.Option{ber.WithSetOrder(ber.SetOrderCER)}, wantErr: new(*ber.SyntaxError)},
	})
}

func TestSet_Default(t *testing.T) {
	t.Parallel()
	der := []asn1.Option{ber.DER}
	testCodec(t, map[string]testCase[setWithDefault]{
		// The DEFAULT value of an absent extension addition group is not used.
		"Absent": {val: setWithDefault{Flag: true, Num: 9, Ext: 7}, data: []byte{0x31, 0x03, 0x80, 0x01, 0x09}, opts: der},
		"Group": {val: setWithDefault{Flag: true, Num: 9, Ext: 7, Grp: &setExtGroupDefault{G1: 5, G2: 42}},
			data: []byte{0x31, 0x06, 0x80, 0x01, 0x09, 0x8A, 0x01, 0x05}, opts: der},
	})
}

func TestSet_Extensible(t *testing.T) {
	t.Parallel()
	type extGroup struct {
		G1 int  `asn1:"tag:10"`
		G2 *int `asn1:"tag:11,optional"`
		G3 int  `asn1:"tag:12"`
	}
	type extSet struct {
		asn1.Set
		A int  `asn1:"tag:2"`
		B *int `asn1:"tag:1,optional"`
		_ asn1.Extensible
		E *int      `asn1:"tag:5"`
		G *extGroup `asn1:"group"`
		_ asn1.Extensible
		C int `asn1:"tag:3"`
	}
	unknownLast := []byte{0x31, 0x0A, 0x82, 0x01, 0x02, 0x83, 0x01, 0x04, 0x9F, 0x63, 0x01, 0xFF}
	unknownFirst := []byte{0x31, 0x0A, 0x9F, 0x63, 0x01, 0xFF, 0x82, 0x01, 0x02, 0x83, 0x01, 0x04}
	der := []asn1.Option{ber.DER}
	testDecode(t, map[string]testCase[extSet]{
		"Interleaved": {
			val: extSet{A: 2, E: new(5), G: &extGroup{G1: 1, G3: 3}, C: 4},
			data: []byte{
				0x31, 0x13,
				0x8C, 0x01, 0x03, // G3 [12]
				0x83, 0x01, 0x04, // C [3]
				0x9F, 0x63, 0x01, 0xFF, // unknown [99]
				0x8A, 0x01, 0x01, // G1 [10]
				0x82, 0x01, 0x02, // A [2]
				0x85, 0x01, 0x05, // E [5]
			},
		},
		"OnlyRoot":         {val: extSet{A: 2, C: 4}, data: []byte{0x31, 0x06, 0x83, 0x01, 0x04, 0x82, 0x01, 0x02}},
		"IncompleteGroup":  {data: []byte{0x31, 0x09, 0x82, 0x01, 0x02, 0x83, 0x01, 0x04, 0x8A, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
		"DuplicateUnknown": {data: []byte{0x31, 0x0E, 0x82, 0x01, 0x02, 0x9F, 0x63, 0x01, 0x01, 0x83, 0x01, 0x04, 0x9F, 0x63, 0x01, 0x02}, wantErr: new(*ber.SyntaxError)},

		"DERUnknown":         {val: extSet{A: 2, C: 4}, data: unknownLast, opts: der},
		"DERUnknownUnsorted": {data: unknownFirst, opts: der, wantErr: new(*ber.SyntaxError)},
		// An unknown component can be an untagged CHOICE with a smaller tag.
		"CERUnknown": {val: extSet{A: 2, C: 4}, data: unknownFirst, opts: []asn1.Option{ber.WithSetOrder(ber.SetOrderCER)}},
	})
}

func TestSet_Errors(t *testing.T) {
	t.Parallel()
	type simpleSet struct {
		asn1.Set
		A int `asn1:"tag:0"`
		B int `asn1:"tag:1"`
	}
	testDecode(t, map[string]testCase[simpleSet]{
		"Primitive":     {data: []byte{0x11, 0x00}, wantErr: new(*ber.SyntaxError)},
		"Duplicate":     {data: []byte{0x31, 0x06, 0x80, 0x01, 0x01, 0x80, 0x01, 0x02}, wantErr: new(*ber.SyntaxError)},
		"Missing":       {data: []byte{0x31, 0x03, 0x80, 0x01, 0x01}, wantErr: new(*ber.StructuralError)},
		"UnexpectedTag": {data: []byte{0x31, 0x09, 0x80, 0x01, 0x01, 0x81, 0x01, 0x02, 0x82, 0x01, 0x03}, wantErr: new(*ber.StructuralError)},
	})
}
