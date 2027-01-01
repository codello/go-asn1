package oer_test

import (
	"bytes"
	"errors"
	"iter"
	"net/netip"
	"slices"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func TestMarshalPrimitives(t *testing.T) {
	t.Parallel()

	t.Run("Boolean", func(t *testing.T) {
		t.Parallel()
		roundTripCheck(t, false, []byte{0x00})
		roundTripCheck(t, true, []byte{0xFF})
	})

	t.Run("Null", func(t *testing.T) {
		t.Parallel()
		roundTripCheck(t, asn1.Null{}, []byte{})
	})

	t.Run("OctetStringVariable", func(t *testing.T) {
		t.Parallel()
		roundTripCheck(t, []byte{}, []byte{0x00})
		roundTripCheck(t, []byte{0xDE, 0xAD, 0xBE, 0xEF}, []byte{0x04, 0xDE, 0xAD, 0xBE, 0xEF})

		long := bytes.Repeat([]byte{0xAB}, 130)
		wantLong := append([]byte{0x81, 0x82}, long...)
		roundTripCheck(t, long, wantLong)

		veryLong := bytes.Repeat([]byte{0xCD}, 300)
		wantVeryLong := append([]byte{0x82, 0x01, 0x2C}, veryLong...)
		roundTripCheck(t, veryLong, wantVeryLong)
	})

	t.Run("OctetStringFixed", func(t *testing.T) {
		t.Parallel()
		roundTripCheck(t, [0]byte{}, []byte{})
		roundTripCheck(t, [4]byte{1, 2, 3, 4}, []byte{1, 2, 3, 4})

		fixedOpt := asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 3, Upper: 3}})
		roundTripCheck(t, []byte{7, 8, 9}, []byte{7, 8, 9}, fixedOpt)
	})

	t.Run("OctetStringAsString", func(t *testing.T) {
		t.Parallel()
		opt := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinOctetString})
		roundTripCheck(t, "hello", []byte{0x05, 'h', 'e', 'l', 'l', 'o'}, opt)

		fixedOpt := asn1.WithSchema(&asn1.Schema{
			Builtin:     asn1.BuiltinOctetString,
			Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 2}},
		})
		roundTripCheck(t, "ok", []byte{'o', 'k'}, fixedOpt)
	})

	t.Run("OctetStringBinaryAppender", func(t *testing.T) {
		t.Parallel()
		addr := netip.MustParseAddr("192.0.2.1")
		roundTripCheck(t, addr, []byte{0x04, 192, 0, 2, 1})

		fixedOpt := asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 4, Upper: 4}})
		roundTripCheck(t, addr, []byte{192, 0, 2, 1}, fixedOpt)

		badSizeOpt := asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 2}})
		if _, err := oer.Marshal(addr, badSizeOpt); err == nil {
			t.Error("Marshal(BinaryAppender, wrong fixed size) = nil, want error")
		}
	})
}

func TestMarshalSequence(t *testing.T) {
	t.Parallel()

	t.Run("Empty", func(t *testing.T) {
		t.Parallel()
		type empty struct{}
		roundTripCheck(t, empty{}, []byte{})
	})

	t.Run("MandatoryOnlyNoPreamble", func(t *testing.T) {
		t.Parallel()
		type S struct {
			A bool
			B [2]byte
		}
		roundTripCheck(t, S{A: true, B: [2]byte{0x12, 0x34}}, []byte{0xFF, 0x12, 0x34})
	})

	t.Run("OptionalAndDefaultPreamble", func(t *testing.T) {
		t.Parallel()
		type S struct {
			A bool
			B *bool `asn1:"optional"`
			C bool
		}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "a", Schema: &asn1.Schema{Builtin: asn1.BuiltinBoolean}},
				{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinBoolean}, Optional: true},
				{Name: "c", Schema: &asn1.Schema{Builtin: asn1.BuiltinBoolean}, Default: true},
			},
		}
		opt := asn1.WithSchema(schema)

		// B absent, C == default (true) -> preamble 0b00_000000 = 0x00, A = 0xFF.
		roundTripCheck(t, S{A: true, B: nil, C: true}, []byte{0x00, 0xFF}, opt)
		// B present (false), C == default -> preamble 0b10_000000 = 0x80, A = 0x00, B = 0x00.
		roundTripCheck(t, S{A: false, B: new(false), C: true}, []byte{0x80, 0x00, 0x00}, opt)
		// B absent, C != default (false) -> preamble 0b01_000000 = 0x40, A = 0xFF, C = 0x00.
		roundTripCheck(t, S{A: true, B: nil, C: false}, []byte{0x40, 0xFF, 0x00}, opt)
		// Both present -> preamble 0b11_000000 = 0xC0, A = 0xFF, B = 0xFF, C = 0x00.
		roundTripCheck(t, S{A: true, B: new(true), C: false}, []byte{0xC0, 0xFF, 0xFF, 0x00}, opt)
	})

	t.Run("MultiBytePreamble", func(t *testing.T) {
		t.Parallel()
		type S struct {
			O1 *bool `asn1:"optional"`
			O2 *bool `asn1:"optional"`
			O3 *bool `asn1:"optional"`
			O4 *bool `asn1:"optional"`
			O5 *bool `asn1:"optional"`
			O6 *bool `asn1:"optional"`
			O7 *bool `asn1:"optional"`
			O8 *bool `asn1:"optional"`
			O9 *bool `asn1:"optional"`
		}
		// O1 (bit 7 of byte 0) and O9 (bit 7 of byte 1) present.
		roundTripCheck(t, S{O1: new(true), O9: new(false)}, []byte{0x80, 0x80, 0xFF, 0x00})
	})

	t.Run("ExtensibleWithComponents2AndGroup", func(t *testing.T) {
		t.Parallel()
		type extGroup struct {
			G1 bool
			G2 *bool `asn1:"optional"`
		}
		type S struct {
			A *bool `asn1:"optional"`
			asn1.Extensible
			E1 *bool     `asn1:"optional"`
			G  *extGroup `asn1:"group"`
			_  asn1.Extensible
			Z  *bool `asn1:"optional"`
		}

		// No extensions present: preamble = [ext=0, A=1, Z=1, 00000] = 0x60, A=true, Z=false.
		roundTripCheck(t, S{A: new(true), Z: new(false)}, []byte{0x60, 0xFF, 0x00})

		// E1 present, G absent:
		// preamble = [ext=1, A=0, Z=0] = 0x80
		// ext bitmap: len=2, unused=6, bits=10_000000 (0x80)
		// E1 open type: len=1, 0xFF
		roundTripCheck(t, S{E1: new(true)}, []byte{0x80, 0x02, 0x06, 0x80, 0x01, 0xFF})

		// E1 absent, G present with G1=true, G2=nil:
		// preamble = 0x80
		// ext bitmap: 0x02, 0x06, 0x40
		// G open type: inner SEQUENCE { G1 bool, G2 bool OPTIONAL }:
		//   inner preamble=0x00, G1=0xFF -> len=2, 0x00, 0xFF
		roundTripCheck(t, S{G: &extGroup{G1: true}}, []byte{0x80, 0x02, 0x06, 0x40, 0x02, 0x00, 0xFF})

		// Both E1 and G (with G2 present):
		// G open type: inner preamble=0x80, G1=0x00, G2=0xFF -> len=3, 0x80, 0x00, 0xFF
		roundTripCheck(t, S{E1: new(false), G: &extGroup{G1: false, G2: new(true)}}, []byte{
			0x80,
			0x02, 0x06, 0xC0,
			0x01, 0x00,
			0x03, 0x80, 0x00, 0xFF,
		})
	})

	t.Run("AllOptionalExtensionGroupAbsent", func(t *testing.T) {
		t.Parallel()
		// Rec. ITU-T X.696, section 16.5.3: if all components in an
		// ExtensionAdditionGroup are OPTIONAL/DEFAULT and absent, the group bit
		// is 0 and no open type is written.
		type allOptGroup struct {
			X *bool `asn1:"optional"`
			Y *bool `asn1:"optional"`
		}
		type S struct {
			A bool
			asn1.Extensible
			G *allOptGroup `asn1:"group"`
		}
		got, err := oer.Marshal(S{A: true, G: &allOptGroup{}})
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		want := []byte{0x00, 0xFF} // extBit = 0, A = true
		if !bytes.Equal(got, want) {
			t.Errorf("Marshal() = % X, want % X", got, want)
		}
	})
}

func TestMarshalSet(t *testing.T) {
	t.Parallel()

	t.Run("CanonicalRootOrderWithUntaggedChoiceAndExtensions", func(t *testing.T) {
		t.Parallel()
		type ExtChoice struct {
			asn1.Choice
			Root *bool `asn1:"tag:5"`
			asn1.Extensible
			Ext *[]byte `asn1:"tag:1"` // extension tag [1] must NOT affect SET root sorting (Rec. ITU-T X.696, section 18.2)
		}
		type S struct {
			asn1.Set
			C ExtChoice // min root tag = [5]
			B *bool     `asn1:"tag:3,optional"`
			asn1.Extensible
			E2 *bool `asn1:"tag:9,optional"`
			E1 *bool `asn1:"tag:8,optional"`
			_  asn1.Extensible
			A  *bool `asn1:"tag:2,optional"`
		}

		// Canonical root order: A ([2]), B ([3]), C ([5]).
		// Preamble bits: [ext=1, A=1, B=0, 00000] = 0xC0.
		// Root body: A (0xFF), C (tag [5]=0x85, true=0xFF).
		// Extensions stay in textual order (E2 then E1):
		//   bitmap: len=2, unused=6, bits=[E2=0, E1=1] = 0x40.
		//   E1 open type: len=1, 0x00.
		val := S{
			C:  ExtChoice{Root: new(true)},
			E1: new(false),
			A:  new(true),
		}
		want := []byte{
			0xC0,
			0xFF,
			0x85, 0xFF,
			0x02, 0x06, 0x40,
			0x01, 0x00,
		}
		roundTripCheck(t, val, want)
	})
}

func TestMarshalList(t *testing.T) {
	t.Parallel()

	t.Run("SliceAndArray", func(t *testing.T) {
		t.Parallel()
		roundTripCheck(t, []bool{}, []byte{0x01, 0x00})
		roundTripCheck(t, []bool{true, false, true}, []byte{0x01, 0x03, 0xFF, 0x00, 0xFF})
		roundTripCheck(t, [2]bool{false, true}, []byte{0x01, 0x02, 0x00, 0xFF})

		// Quantity >= 128 uses 1 unsigned byte (0x80), NOT signed 2 bytes!
		bigSlice := make([]bool, 128)
		bigSlice[0] = true
		wantBig := append([]byte{0x01, 0x80, 0xFF}, make([]byte, 127)...)
		roundTripCheck(t, bigSlice, wantBig)

		// Quantity == 256 uses 2 unsigned bytes (0x01, 0x00).
		slice256 := make([]bool, 256)
		want256 := append([]byte{0x02, 0x01, 0x00}, make([]byte, 256)...)
		roundTripCheck(t, slice256, want256)
	})

	t.Run("SizeConstraintDoesNotOmitQuantity", func(t *testing.T) {
		t.Parallel()
		// Rec. ITU-T X.696, section 17: SIZE constraint on SEQUENCE OF is
		// validated, but quantity is ALWAYS encoded on the wire.
		opt := asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 2}})
		roundTripCheck(t, []bool{true, false}, []byte{0x01, 0x02, 0xFF, 0x00}, opt)
		if _, err := oer.Marshal([]bool{true}, opt); err == nil {
			t.Error("Marshal(below SIZE min) = nil, want error")
		}
	})

	t.Run("IterSeq", func(t *testing.T) {
		t.Parallel()
		seq := iter.Seq[bool](func(yield func(bool) bool) {
			if !yield(true) {
				return
			}
			yield(false)
		})
		got, err := oer.Marshal(seq)
		if err != nil {
			t.Fatalf("Marshal(iter.Seq) error = %v", err)
		}
		if want := []byte{0x01, 0x02, 0xFF, 0x00}; !bytes.Equal(got, want) {
			t.Errorf("Marshal(iter.Seq) = % X, want % X", got, want)
		}

		// iter.Seq with > 255 elements exercises the multi-byte quantity shift path.
		seq260 := iter.Seq[bool](func(yield func(bool) bool) {
			for i := range 260 {
				if !yield(i == 0) {
					return
				}
			}
		})
		got, err = oer.Marshal(seq260)
		if err != nil {
			t.Fatalf("Marshal(iter.Seq 260) error = %v", err)
		}
		want := append([]byte{0x02, 0x01, 0x04, 0xFF}, make([]byte, 259)...)
		if !bytes.Equal(got, want) {
			t.Errorf("Marshal(iter.Seq 260) len=%d prefix=% X, want len=%d", len(got), got[:6], len(want))
		}
	})

	t.Run("SequenceOfNull", func(t *testing.T) {
		t.Parallel()
		roundTripCheck(t, []asn1.Null{{}, {}, {}}, []byte{0x01, 0x03})
	})
}

type (
	oerChoiceBool bool
	oerChoiceData []byte
	oerChoiceAlts struct {
		asn1.Choice
		B *oerChoiceBool `asn1:"tag:0"`
		D *oerChoiceData `asn1:"application,tag:65"`
		asn1.Extensible
		E *oerChoiceExt `asn1:"private,tag:2"`
	}
	oerChoiceExt   struct{ Flag bool }
	oerChoiceIface interface {
		isOERChoice(_ asn1.ChoiceOf[oerChoiceAlts])
	}
)

func (oerChoiceBool) isOERChoice(asn1.ChoiceOf[oerChoiceAlts]) {}
func (oerChoiceData) isOERChoice(asn1.ChoiceOf[oerChoiceAlts]) {}
func (*oerChoiceExt) isOERChoice(asn1.ChoiceOf[oerChoiceAlts]) {}

func TestMarshalChoice(t *testing.T) {
	t.Parallel()

	t.Run("StructRootExtensionAndLongTag", func(t *testing.T) {
		t.Parallel()
		type C struct {
			asn1.Choice
			A *bool   `asn1:"tag:0"`
			B *[]byte `asn1:"application,tag:128"` // long tag: 0x40|0x3F = 0x7F, VLQ(128) = 0x81 0x00
			asn1.Extensible
			E *bool `asn1:"private,tag:3"`
		}

		// Root alternative [0]: tag 0x80, value 0xFF.
		roundTripCheck(t, C{A: new(true)}, []byte{0x80, 0xFF})
		// Long tag [APPLICATION 128]: tag 0x7F 0x81 0x00, OCTET STRING len=2, 0xAA 0xBB.
		roundTripCheck(t, C{B: &[]byte{0xAA, 0xBB}}, []byte{0x7F, 0x81, 0x00, 0x02, 0xAA, 0xBB})
		// Extension alternative [PRIVATE 3]: tag 0xC3, open-type len=1, value 0x00.
		roundTripCheck(t, C{E: new(false)}, []byte{0xC3, 0x01, 0x00})
	})

	t.Run("InterfaceChoice", func(t *testing.T) {
		t.Parallel()
		for name, tt := range map[string]struct {
			val  oerChoiceIface
			want []byte
		}{
			"RootBool":   {oerChoiceBool(true), []byte{0x80, 0xFF}},
			"LongAppTag": {oerChoiceData{0x5A}, []byte{0x7F, 0x41, 0x01, 0x5A}},
			"Extension":  {&oerChoiceExt{Flag: true}, []byte{0xC2, 0x01, 0xFF}},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				v := tt.val
				got, err := oer.Marshal(&v)
				if err != nil || !bytes.Equal(got, tt.want) {
					t.Fatalf("Marshal(&v) = (% X, %v), want % X", got, err, tt.want)
				}
				var dst oerChoiceIface
				if err := oer.Unmarshal(tt.want, &dst); err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				if got2, err := oer.Marshal(&dst); err != nil || !bytes.Equal(got2, tt.want) {
					t.Errorf("re-Marshal() = (% X, %v), want % X", got2, err, tt.want)
				}
			})
		}
	})

	t.Run("NestedUntaggedChoiceDoubleTag", func(t *testing.T) {
		t.Parallel()
		// Rec. ITU-T X.696, section 20.1, Note 3: nested untagged CHOICE
		// repeats outermost tag.
		type Inner struct {
			asn1.Choice
			X *bool `asn1:"tag:5"`
			Y *bool `asn1:"tag:6"`
		}
		type Outer struct {
			asn1.Choice
			In *Inner
			Z  *bool `asn1:"tag:1"`
		}
		roundTripCheck(t, Outer{In: &Inner{X: new(true)}}, []byte{0x85, 0x85, 0xFF})
	})

	t.Run("NestedTaggedChoiceDistinctTags", func(t *testing.T) {
		t.Parallel()
		type Inner struct {
			asn1.Choice
			X *bool `asn1:"tag:5"`
		}
		type Outer struct {
			asn1.Choice
			In *Inner `asn1:"tag:0,explicit"`
		}
		// Outer tag [0] (0x80) followed by Inner tag [5] (0x85) + true (0xFF).
		roundTripCheck(t, Outer{In: &Inner{X: new(true)}}, []byte{0x80, 0x85, 0xFF})
	})

	t.Run("UntaggedOpenAlternativeRejected", func(t *testing.T) {
		t.Parallel()
		type BadChoice struct {
			asn1.Choice
			Open any
		}
		var ue *asn1.UnsupportedTypeError
		if _, err := oer.Marshal(BadChoice{Open: true}); !errors.As(err, &ue) {
			t.Errorf("Marshal(untagged open in CHOICE) error = %v, want *asn1.UnsupportedTypeError", err)
		}
		var dst BadChoice
		var ie *asn1.InvalidDecodeError
		if err := oer.Unmarshal([]byte{0x01, 0xFF}, &dst); !errors.As(err, &ie) {
			t.Errorf("Unmarshal(untagged open in CHOICE) error = %v, want *asn1.InvalidDecodeError", err)
		}
	})
}

func TestMarshalOpenAndRawValue(t *testing.T) {
	t.Parallel()

	t.Run("RawValueDirect", func(t *testing.T) {
		t.Parallel()
		roundTripCheck(t, oer.RawValue{0xDE, 0xAD}, []byte{0x02, 0xDE, 0xAD})
		roundTripCheck(t, oer.RawValue{}, []byte{0x00})
	})

	t.Run("AnyHoldsConcreteAndDecodesAsRawValue", func(t *testing.T) {
		t.Parallel()
		type Envelope struct {
			Present bool
			Body    any
		}
		// Encode concrete bool inside open type Body:
		// Present=true (0xFF), Body=open(bool(true)) = 0x01 0xFF.
		got, err := oer.Marshal(Envelope{Present: true, Body: true})
		if err != nil {
			t.Fatalf("Marshal(Envelope{bool}) error = %v", err)
		}
		want := []byte{0xFF, 0x01, 0xFF}
		if !bytes.Equal(got, want) {
			t.Fatalf("Marshal(Envelope{bool}) = % X, want % X", got, want)
		}

		// Decode back into Envelope: Body becomes oer.RawValue{0xFF}.
		var dst Envelope
		if err := oer.Unmarshal(want, &dst); err != nil {
			t.Fatalf("Unmarshal(Envelope) error = %v", err)
		}
		rv, ok := dst.Body.(oer.RawValue)
		if !ok || !bytes.Equal(rv, []byte{0xFF}) {
			t.Fatalf("dst.Body = %#v, want oer.RawValue{0xFF}", dst.Body)
		}

		// Re-encoding Envelope with Body holding oer.RawValue must NOT double-frame!
		got2, err := oer.Marshal(dst)
		if err != nil {
			t.Fatalf("Marshal(Envelope{RawValue}) error = %v", err)
		}
		if !bytes.Equal(got2, want) {
			t.Errorf("Marshal(Envelope{RawValue}) = % X, want % X (double-framed?)", got2, want)
		}
	})

	t.Run("LongOpenType", func(t *testing.T) {
		t.Parallel()
		type Envelope struct {
			Body any
			Tail bool
		}
		tests := map[string]struct {
			n      int    // size of the OCTET STRING in Body
			prefix []byte // length determinants of Body and the OCTET STRING
		}{
			"ShortForm":     {n: 126, prefix: []byte{0x7F, 0x7E}},
			"OneOctetLong":  {n: 127, prefix: []byte{0x81, 0x80, 0x7F}},
			"TwoOctetsLong": {n: 300, prefix: []byte{0x82, 0x01, 0x2F, 0x82, 0x01, 0x2C}},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				body := bytes.Repeat([]byte{0xAB}, tt.n)
				got, err := oer.Marshal(Envelope{Body: body, Tail: true})
				if err != nil {
					t.Fatalf("Marshal() error = %v", err)
				}
				if want := slices.Concat(tt.prefix, body, []byte{0xFF}); !bytes.Equal(got, want) {
					t.Errorf("Marshal() = % X, want % X", got, want)
				}
			})
		}
	})

	t.Run("RawValueWithNonOpenSchemaRejected", func(t *testing.T) {
		t.Parallel()
		octetOpt := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinOctetString})
		var ue *asn1.UnsupportedTypeError
		if _, err := oer.Marshal(oer.RawValue{1, 2}, octetOpt); !errors.As(err, &ue) {
			t.Errorf("Marshal(RawValue, OCTET STRING) error = %v, want *asn1.UnsupportedTypeError", err)
		}
		var rv oer.RawValue
		var ie *asn1.InvalidDecodeError
		if err := oer.Unmarshal([]byte{0x02, 0x01, 0x02}, &rv, octetOpt); !errors.As(err, &ie) {
			t.Errorf("Unmarshal(RawValue, OCTET STRING) error = %v, want *asn1.InvalidDecodeError", err)
		}
	})
}

type customBoolValuer struct {
	v   bool
	err error
}

func (*customBoolValuer) ASN1Schema() *asn1.Schema  { return &asn1.Schema{Builtin: asn1.BuiltinBoolean} }
func (c *customBoolValuer) ASN1Value() (any, error) { return c.v, c.err }
func (c *customBoolValuer) SetASN1Value(decode func(any) error) error {
	var b bool
	if err := decode(&b); err != nil {
		return err
	}
	c.v = b
	return c.err
}

type customOpenValuer struct {
	v any
}

func (*customOpenValuer) ASN1Schema() *asn1.Schema  { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }
func (c *customOpenValuer) ASN1Value() (any, error) { return c.v, nil }
func (c *customOpenValuer) SetASN1Value(decode func(any) error) error {
	var b bool
	if err := decode(&b); err != nil {
		return err
	}
	c.v = b
	return nil
}

type validatedBool bool

func (v validatedBool) ASN1Validate() error {
	if !v {
		return errors.New("must be true")
	}
	return nil
}

func TestValuerValueSetterAndValidator(t *testing.T) {
	t.Parallel()

	t.Run("ValuerAndValueSetter", func(t *testing.T) {
		t.Parallel()
		roundTripCheck(t, customBoolValuer{v: true}, []byte{0xFF})
	})

	t.Run("OpenValuerNoDoubleFrame", func(t *testing.T) {
		t.Parallel()
		// Open-type Valuer directly, inside any, and returning RawValue all
		// emit a single open-type length determinant.
		roundTripCheck(t, customOpenValuer{v: true}, []byte{0x01, 0xFF})

		type holder struct{ X any }
		got, err := oer.Marshal(holder{X: customOpenValuer{v: true}})
		if err != nil || !bytes.Equal(got, []byte{0x01, 0xFF}) {
			t.Fatalf("Marshal(any(openValuer)) = (% X, %v), want 01 FF", got, err)
		}
		got, err = oer.Marshal(holder{X: customOpenValuer{v: oer.RawValue{0xAA, 0xBB}}})
		if err != nil || !bytes.Equal(got, []byte{0x02, 0xAA, 0xBB}) {
			t.Fatalf("Marshal(any(openValuer(RawValue))) = (% X, %v), want 02 AA BB", got, err)
		}
	})

	t.Run("ValidatorAndSkipValidation", func(t *testing.T) {
		t.Parallel()
		var encErr *oer.EncodeError
		if _, err := oer.Marshal(validatedBool(false)); !errors.As(err, &encErr) {
			t.Errorf("Marshal(invalid) error = %v, want *oer.EncodeError", err)
		}
		if got, err := oer.Marshal(validatedBool(false), asn1.SkipValidation(true)); err != nil || !bytes.Equal(got, []byte{0x00}) {
			t.Errorf("Marshal(SkipValidation) = (% X, %v), want 00", got, err)
		}

		var dst validatedBool
		var structErr *oer.StructuralError
		if err := oer.Unmarshal([]byte{0x00}, &dst); !errors.As(err, &structErr) {
			t.Errorf("Unmarshal(invalid) error = %v, want *oer.StructuralError", err)
		}
		if err := oer.Unmarshal([]byte{0x00}, &dst, asn1.SkipValidation(true)); err != nil || dst != false {
			t.Errorf("Unmarshal(SkipValidation) = (%t, %v), want (false, nil)", dst, err)
		}
	})
}

func TestMarshalWriteError(t *testing.T) {
	t.Parallel()
	boom := errors.New("write failed")
	if err := oer.MarshalWrite(errWriter{err: boom}, true); !errors.Is(err, boom) {
		t.Errorf("MarshalWrite() error = %v, want %v", err, boom)
	}
	// On encode error, nothing is written to w.
	var buf bytes.Buffer
	if err := oer.MarshalWrite(&buf, validatedBool(false)); err == nil {
		t.Fatal("MarshalWrite(invalid) = nil, want error")
	}
	if buf.Len() != 0 {
		t.Errorf("MarshalWrite(invalid) wrote %d bytes, want 0", buf.Len())
	}
}

func TestMarshalDepthLimit(t *testing.T) {
	t.Parallel()
	type node struct {
		Next *node `asn1:"optional"`
	}
	head := &node{}
	cur := head
	for range 10005 {
		cur.Next = &node{}
		cur = cur.Next
	}
	var encErr *oer.EncodeError
	if _, err := oer.Marshal(head); !errors.As(err, &encErr) {
		t.Errorf("Marshal(deep) error = %v, want *oer.EncodeError", err)
	}
}

func TestMarshalSetOfDoesNotMutateInput(t *testing.T) {
	t.Parallel()
	in := asn1.SetOf[[]byte]{{0x02}, {0x01}}
	orig := slices.Clone(in)
	if _, err := oer.Marshal(in, oer.Canonical); err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if !bytes.Equal(in[0], orig[0]) || !bytes.Equal(in[1], orig[1]) {
		t.Errorf("Marshal mutated input slice: got %v, want %v", in, orig)
	}
}
