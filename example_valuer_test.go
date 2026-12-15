// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

// Color encodes an RGB triple as a 3-byte OCTET STRING across all encoding
// rules by implementing SchemaDefiner, Valuer, and ValueSetter.
type Color struct {
	R, G, B uint8
}

func (*Color) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinOctetString}
}

func (c *Color) ASN1Value() (any, error) {
	return []byte{c.R, c.G, c.B}, nil
}

func (c *Color) SetASN1Value(decode func(v any) error) error {
	var b [3]byte
	if err := decode(&b); err != nil {
		return err
	}
	c.R, c.G, c.B = b[0], b[1], b[2]
	return nil
}

func ExampleValuer() {
	b, err := ber.Marshal(Color{R: 0xFF, G: 0x80, B: 0x00})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)

	var c Color
	if err := ber.Unmarshal(b, &c); err != nil {
		panic(err)
	}
	fmt.Printf("#%02X%02X%02X\n", c.R, c.G, c.B)
	// Output:
	// 04 03 FF 80 00
	// #FF8000
}
