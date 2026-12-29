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
	// Declaration order is intentionally reverse of canonical X.680 8.6 order:
	// PRIVATE 0 > CONTEXT 1 > CONTEXT 0 > APPLICATION 2 > UNIVERSAL 2.
	type classSet struct {
		asn1.Set
		Priv int `asn1:"private,tag:0"`
		Ctx1 int `asn1:"tag:1"`
		Ctx0 int `asn1:"tag:0"`
		App2 int `asn1:"application,tag:2"`
		Univ int
	}
	v := classSet{Priv: 5, Ctx1: 4, Ctx0: 3, App2: 2, Univ: 1}

	berWant := []byte{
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

	// BER encodes in declaration order and decodes any order.
	got, err := ber.Marshal(v)
	if err != nil || !bytes.Equal(got, berWant) {
		t.Fatalf("BER Marshal() = (% X, %v), want % X", got, err, berWant)
	}
	for name, data := range map[string][]byte{"DeclOrder": berWant, "CanonicalOrder": derWant} {
		var dst classSet
		if err := ber.Unmarshal(data, &dst); err != nil || dst != v {
			t.Errorf("BER Unmarshal(%s) = (%+v, %v), want %+v", name, dst, err, v)
		}
	}

	// DER sorts by canonical tag order and rejects out-of-order input unless disabled.
	got, err = ber.Marshal(v, ber.DER)
	if err != nil || !bytes.Equal(got, derWant) {
		t.Fatalf("DER Marshal() = (% X, %v), want % X", got, err, derWant)
	}
	var dst classSet
	if err := ber.Unmarshal(derWant, &dst, ber.DER); err != nil || dst != v {
		t.Errorf("DER Unmarshal(canonical) = (%+v, %v), want %+v", dst, err, v)
	}
	if err := ber.Unmarshal(berWant, &dst, ber.DER); !errors.As(err, new(*ber.SyntaxError)) {
		t.Errorf("DER Unmarshal(unsorted) error = %v, want SyntaxError", err)
	}
	dst = classSet{}
	if err := ber.Unmarshal(berWant, &dst, ber.DER, ber.WithSetOrder(ber.SetOrderAny)); err != nil || dst != v {
		t.Errorf("DER+SetOrderAny Unmarshal(unsorted) = (%+v, %v), want %+v", dst, err, v)
	}

	// CER sorts by canonical tag order as well.
	got, err = ber.Marshal(v, ber.CER)
	if err != nil || !bytes.Equal(got, cerWant) {
		t.Fatalf("CER Marshal() = (% X, %v), want % X", got, err, cerWant)
	}
	dst = classSet{}
	if err := ber.Unmarshal(cerWant, &dst, ber.CER); err != nil || dst != v {
		t.Errorf("CER Unmarshal(canonical) = (%+v, %v), want %+v", dst, err, v)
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
	got, err := ber.Marshal(v, ber.DER)
	if err != nil || !bytes.Equal(got, derWant) {
		t.Fatalf("DER Marshal() = (% X, %v), want % X", got, err, derWant)
	}
	var dst x690ExampleSet
	if err := ber.Unmarshal(derWant, &dst, ber.DER); err != nil || !reflect.DeepEqual(dst, v) {
		t.Errorf("DER Unmarshal() = (%+v, %v), want %+v", dst, err, v)
	}

	// CER (9.3) orders by smallest possible tag: E (min [0]), B ([1]), A ([3]).
	cerWant := []byte{
		0x31, 0x80,
		0x85, 0x01, 0x03, // E.F.G: [5] 3 (min tag [0])
		0xA1, 0x80, 0x82, 0x01, 0x02, 0x00, 0x00, // B: [1] EXPLICIT [2] 2
		0x83, 0x01, 0x01, // A: [3] 1
		0x00, 0x00,
	}
	got, err = ber.Marshal(v, ber.CER)
	if err != nil || !bytes.Equal(got, cerWant) {
		t.Fatalf("CER Marshal() = (% X, %v), want % X", got, err, cerWant)
	}
	dst = x690ExampleSet{}
	if err := ber.Unmarshal(cerWant, &dst, ber.CER); err != nil || !reflect.DeepEqual(dst, v) {
		t.Errorf("CER Unmarshal() = (%+v, %v), want %+v", dst, err, v)
	}

	// Cross-check: DER rejects CER order ([5], [1], [3]) and CER rejects DER order ([1], [3], [5]).
	cerDefinite := []byte{
		0x31, 0x0B,
		0x85, 0x01, 0x03,
		0xA1, 0x03, 0x82, 0x01, 0x02,
		0x83, 0x01, 0x01,
	}
	if err := ber.Unmarshal(cerDefinite, new(x690ExampleSet), ber.DER); !errors.As(err, new(*ber.SyntaxError)) {
		t.Errorf("DER Unmarshal(CER order) error = %v, want SyntaxError", err)
	}
	if err := ber.Unmarshal(derWant, new(x690ExampleSet), ber.WithSetOrder(ber.SetOrderCER)); !errors.As(err, new(*ber.SyntaxError)) {
		t.Errorf("CER Unmarshal(DER order) error = %v, want SyntaxError", err)
	}
}

func TestSet_OptionalDefaultAndExtensions(t *testing.T) {
	t.Parallel()
	t.Run("Default", func(t *testing.T) {
		t.Parallel()
		// Absent root and non-grouped extension defaults are omitted on encode and restored on decode;
		// absent extension group stays nil.
		v := setWithDefault{Flag: true, Num: 9, Ext: 7}
		got, err := ber.Marshal(v, ber.DER)
		want := []byte{0x31, 0x03, 0x80, 0x01, 0x09}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want % X", got, err, want)
		}
		var dst setWithDefault
		if err := ber.Unmarshal(want, &dst, ber.DER); err != nil || !reflect.DeepEqual(dst, v) {
			t.Errorf("Unmarshal() = (%+v, %v), want %+v", dst, err, v)
		}

		// Present extension group populates its absent DEFAULT member.
		withGrp := []byte{0x31, 0x06, 0x80, 0x01, 0x09, 0x8A, 0x01, 0x05}
		dst = setWithDefault{}
		wantGrp := setWithDefault{Flag: true, Num: 9, Ext: 7, Grp: &setExtGroupDefault{G1: 5, G2: 42}}
		if err := ber.Unmarshal(withGrp, &dst, ber.DER); err != nil || !reflect.DeepEqual(dst, wantGrp) {
			t.Errorf("Unmarshal(withGrp) = (%+v, %v), want %+v", dst, err, wantGrp)
		}
	})

	t.Run("ExtensionsAndGroups", func(t *testing.T) {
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

		// Interleaved root, extensions, group members, unknown extension [99], and root2.
		wire := []byte{
			0x31, 0x13,
			0x8C, 0x01, 0x03, // G3 [12]
			0x83, 0x01, 0x04, // C [3]
			0x9F, 0x63, 0x01, 0xFF, // unknown [99]
			0x8A, 0x01, 0x01, // G1 [10]
			0x82, 0x01, 0x02, // A [2]
			0x85, 0x01, 0x05, // E [5]
		}
		var dst extSet
		if err := ber.Unmarshal(wire, &dst); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		want := extSet{A: 2, E: new(5), G: &extGroup{G1: 1, G3: 3}, C: 4}
		if !reflect.DeepEqual(dst, want) {
			t.Errorf("Unmarshal() = %+v, want %+v", dst, want)
		}

		// Absent extension group leaves pointer nil.
		minimal := []byte{0x31, 0x06, 0x83, 0x01, 0x04, 0x82, 0x01, 0x02}
		dst = extSet{}
		if err := ber.Unmarshal(minimal, &dst); err != nil || dst.G != nil || dst.A != 2 || dst.C != 4 {
			t.Errorf("Unmarshal(minimal) = (%+v, %v), want A=2 C=4 G=nil", dst, err)
		}

		// Incomplete extension group returns StructuralError.
		incomplete := []byte{0x31, 0x09, 0x82, 0x01, 0x02, 0x83, 0x01, 0x04, 0x8A, 0x01, 0x01}
		if err := ber.Unmarshal(incomplete, new(extSet)); !errors.As(err, new(*ber.StructuralError)) {
			t.Errorf("Unmarshal(incomplete group) error = %v, want StructuralError", err)
		}

		// Duplicate unknown extension tag is rejected in BER, CER, and DER.
		dupUnknown := []byte{0x31, 0x0E, 0x82, 0x01, 0x02, 0x9F, 0x63, 0x01, 0x01, 0x83, 0x01, 0x04, 0x9F, 0x63, 0x01, 0x02}
		if err := ber.Unmarshal(dupUnknown, new(extSet)); !errors.As(err, new(*ber.SyntaxError)) {
			t.Errorf("Unmarshal(duplicate unknown ext) error = %v, want SyntaxError", err)
		}

		// DER enforces order on unknown extension tags; CER allows an unknown
		// extension before a lower-tagged known component (it may be an untagged CHOICE).
		derUnknownOrdered := []byte{0x31, 0x0A, 0x82, 0x01, 0x02, 0x83, 0x01, 0x04, 0x9F, 0x63, 0x01, 0xFF}
		if err := ber.Unmarshal(derUnknownOrdered, new(extSet), ber.DER); err != nil {
			t.Errorf("DER Unmarshal(ordered unknown ext) error = %v", err)
		}
		derUnknownUnordered := []byte{0x31, 0x0A, 0x9F, 0x63, 0x01, 0xFF, 0x82, 0x01, 0x02, 0x83, 0x01, 0x04}
		if err := ber.Unmarshal(derUnknownUnordered, new(extSet), ber.DER); !errors.As(err, new(*ber.SyntaxError)) {
			t.Errorf("DER Unmarshal(unordered unknown ext) error = %v, want SyntaxError", err)
		}
		if err := ber.Unmarshal(derUnknownUnordered, new(extSet), ber.WithSetOrder(ber.SetOrderCER)); err != nil {
			t.Errorf("CER Unmarshal(unknown ext before lower known tag) error = %v", err)
		}
	})
}

func TestSet_Errors(t *testing.T) {
	t.Parallel()
	type simpleSet struct {
		asn1.Set
		A int `asn1:"tag:0"`
		B int `asn1:"tag:1"`
	}

	tests := map[string]struct {
		data    []byte
		wantErr any // target for errors.As
	}{
		"Primitive":     {[]byte{0x11, 0x00}, new(*ber.SyntaxError)},
		"Duplicate":     {[]byte{0x31, 0x06, 0x80, 0x01, 0x01, 0x80, 0x01, 0x02}, new(*ber.SyntaxError)},
		"Missing":       {[]byte{0x31, 0x03, 0x80, 0x01, 0x01}, new(*ber.StructuralError)},
		"UnexpectedTag": {[]byte{0x31, 0x09, 0x80, 0x01, 0x01, 0x81, 0x01, 0x02, 0x82, 0x01, 0x03}, new(*ber.StructuralError)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := ber.Unmarshal(tt.data, new(simpleSet)); !errors.As(err, tt.wantErr) {
				t.Errorf("Unmarshal() error = %v, want %T", err, tt.wantErr)
			}
		})
	}
}
