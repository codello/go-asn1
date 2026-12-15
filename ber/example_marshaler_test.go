// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"errors"
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// Identifier models an ASN.1 CHOICE type:
//
//	Identifier ::= CHOICE {
//	    name [0] IMPLICIT UTF8String,
//	    id   [1] IMPLICIT INTEGER
//	}
type Identifier struct {
	Name *string
	ID   *int
}

// ASN1Schema marks Identifier as an open type because its tag depends on the
// selected alternative.
func (*Identifier) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinOpen}
}

func (c *Identifier) MarshalBER(opts asn1.Options) (tlv.Header, ber.DataValue, error) {
	var (
		tag asn1.Tag
		val any
	)
	switch {
	case c.Name != nil && c.ID == nil:
		tag, val = asn1.ClassContextSpecific|0, *c.Name
	case c.ID != nil && c.Name == nil:
		tag, val = asn1.ClassContextSpecific|1, *c.ID
	default:
		return tlv.Header{}, nil, errors.New("exactly one alternative must be set")
	}
	raw, err := ber.Marshal(val, opts, asn1.Implicit(tag))
	if err != nil {
		return tlv.Header{}, nil, err
	}
	h, _, err := ber.RawValue(raw).Header()
	if err != nil {
		return tlv.Header{}, nil, err
	}
	return h, ber.DataValueFunc(func(e *tlv.Encoder, _ tlv.Header) error {
		return e.WriteRawValue(raw)
	}), nil
}

func (c *Identifier) UnmarshalBER(d *tlv.Decoder) error {
	h, err := d.PeekHeader()
	if err != nil {
		return err
	}
	switch h.Tag {
	case asn1.ClassContextSpecific | 0:
		var name string
		if err := ber.UnmarshalDecode(d, &name, asn1.Implicit(h.Tag)); err != nil {
			return err
		}
		*c = Identifier{Name: &name}
	case asn1.ClassContextSpecific | 1:
		var id int
		if err := ber.UnmarshalDecode(d, &id, asn1.Implicit(h.Tag)); err != nil {
			return err
		}
		*c = Identifier{ID: &id}
	default:
		return &ber.StructuralError{Tag: h.Tag, Err: errors.New("unexpected CHOICE tag")}
	}
	return nil
}

func ExampleMarshaler() {
	name := "alice"
	b, err := ber.Marshal(Identifier{Name: &name})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)

	var decoded Identifier
	if err := ber.Unmarshal(b, &decoded); err != nil {
		panic(err)
	}
	fmt.Println(*decoded.Name)
	// Output:
	// 80 05 61 6C 69 63 65
	// alice
}
