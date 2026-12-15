// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

func ExampleTag_String() {
	t1 := asn1.ClassApplication | 17
	t2 := asn1.ClassContextSpecific | 8
	t3 := asn1.ClassUniversal | 2
	fmt.Println(t1.String())
	fmt.Println(t2.String())
	fmt.Println(t3.String())
	// Output:
	// [APPLICATION 17]
	// [8]
	// [UNIVERSAL 2]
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

func ExampleWithSchema() {
	// Struct tags cannot express DEFAULT values, so build a Schema instead:
	//
	//	Config ::= SEQUENCE {
	//	    host UTF8String,
	//	    port INTEGER DEFAULT 8080
	//	}
	type Config struct {
		Host string
		Port int
	}
	schema := &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "host", Schema: &asn1.Schema{Builtin: asn1.BuiltinUTF8String}},
			{Name: "port", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 8080},
		},
	}

	// Port equals its DEFAULT value, so it is omitted from the encoding.
	b, err := ber.Marshal(Config{Host: "example.com", Port: 8080}, asn1.WithSchema(schema))
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)

	// When Port is absent in the input, decoding populates it with the DEFAULT value.
	var decoded Config
	if err := ber.Unmarshal(b, &decoded, asn1.WithSchema(schema)); err != nil {
		panic(err)
	}
	fmt.Println(decoded.Host, decoded.Port)
	// Output:
	// 30 0D 0C 0B 65 78 61 6D 70 6C 65 2E 63 6F 6D
	// example.com 8080
}
