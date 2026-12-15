// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

// RetryPolicy models an ASN.1 SEQUENCE with a DEFAULT component:
//
//	RetryPolicy ::= SEQUENCE {
//	    maxAttempts INTEGER DEFAULT 3,
//	    label       UTF8String
//	}
type RetryPolicy struct {
	MaxAttempts int
	Label       string
}

func (RetryPolicy) ASN1Schema() *asn1.Schema {
	// Start from the reflected schema and add the DEFAULT value.
	s := asn1.ReflectSchema[RetryPolicy]()
	s.Components[0].Default = 3
	return s
}

func ExampleSchemaDefiner() {
	b, err := ber.Marshal(RetryPolicy{MaxAttempts: 3, Label: "rpc"})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)

	var p RetryPolicy
	if err := ber.Unmarshal(b, &p); err != nil {
		panic(err)
	}
	fmt.Printf("%+v\n", p)
	// Output:
	// 30 05 0C 03 72 70 63
	// {MaxAttempts:3 Label:rpc}
}
