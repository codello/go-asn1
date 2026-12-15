// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// Record encodes a constructed APPLICATION-tagged value using [ber.Sequence]:
//
//	Record ::= [APPLICATION 15] IMPLICIT SEQUENCE {
//	    name UTF8String,
//	    id   [0] IMPLICIT INTEGER OPTIONAL
//	}
type Record struct {
	Name string
	ID   int // omitted when zero
}

func (*Record) ASN1Schema() *asn1.Schema {
	return (&asn1.Schema{Builtin: asn1.BuiltinSequence}).With(asn1.Implicit(asn1.ClassApplication | 15))
}

func (r *Record) MarshalBER(opts asn1.Options) (tlv.Header, ber.DataValue, error) {
	s := ber.Sequence{Tag: asn1.ClassApplication | 15}
	s.Append(r.Name)
	if r.ID != 0 {
		s.Append(r.ID, asn1.Implicit(asn1.ClassContextSpecific|0))
	}
	return s.MarshalBER(opts)
}

func ExampleSequence() {
	b, err := ber.Marshal(Record{Name: "alice", ID: 7})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)
	// Output:
	// 6F 0A 0C 05 61 6C 69 63 65 80 01 07
}
