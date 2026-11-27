// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

func ExampleEnumerated() {
	type Option int
	type MyType struct {
		I int    // ASN.1 INTEGER
		J Option // ASN.1 ENUMERATED
	}
	b, err := ber.Marshal(MyType{I: 1, J: 2})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)
	// Output:
	// 30 06 02 01 01 0A 01 02
}

func ExampleExtensible() {
	type MyType struct {
		Str  string
		_    asn1.Extensible
		Num  int // extension addition
		_    asn1.Extensible
		Flag bool
	}
	// A SEQUENCE with a UTF8String, an INTEGER, an OCTET STRING that MyType
	// does not know, and a BOOLEAN.
	b := []byte{0x30, 0x0E, 0x0C, 0x03, 'a', 'b', 'c', 0x02, 0x01, 0x05, 0x04, 0x01, 0xAA, 0x01, 0x01, 0xFF}
	var v MyType
	if err := ber.Unmarshal(b, &v); err != nil {
		panic(err)
	}
	fmt.Println(v.Str, v.Num, v.Flag)
	// Output:
	// abc 5 true
}
