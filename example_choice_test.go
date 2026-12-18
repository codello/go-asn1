// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
)

func ExampleChoice() {
	// GeneralName ::= CHOICE {
	//     dNSName   [2] IMPLICIT IA5String,
	//     iPAddress [7] IMPLICIT OCTET STRING
	// }
	type GeneralName struct {
		asn1.Choice
		DNSName   *asn1.IA5String `asn1:"tag:2"`
		IPAddress []byte          `asn1:"tag:7"`
	}

	b, err := ber.Marshal(GeneralName{DNSName: new(asn1.IA5String("example.com"))})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)

	var decoded GeneralName
	if err := ber.Unmarshal(b, &decoded); err != nil {
		panic(err)
	}
	fmt.Println(*decoded.DNSName, decoded.IPAddress == nil)
	// Output:
	// 82 0B 65 78 61 6D 70 6C 65 2E 63 6F 6D
	// example.com true
}

type (
	exampleBindRequest struct {
		Version int
		Name    string
	}
	exampleSearchRequest struct {
		BaseObject string
	}
	exampleProtocolOpAlts struct {
		asn1.Choice
		BindRequest   *exampleBindRequest   `asn1:"application,tag:0"`
		SearchRequest *exampleSearchRequest `asn1:"application,tag:3"`
	}
	exampleProtocolOp interface {
		isExampleProtocolOp(_ asn1.ChoiceOf[exampleProtocolOpAlts])
	}
)

func (*exampleBindRequest) isExampleProtocolOp(asn1.ChoiceOf[exampleProtocolOpAlts])   {}
func (*exampleSearchRequest) isExampleProtocolOp(asn1.ChoiceOf[exampleProtocolOpAlts]) {}

func ExampleChoiceOf() {
	type LDAPMessage struct {
		MessageID  int
		ProtocolOp exampleProtocolOp
	}

	b, err := ber.Marshal(LDAPMessage{
		MessageID:  1,
		ProtocolOp: &exampleBindRequest{Version: 3, Name: "cn=admin"},
	})
	if err != nil {
		panic(err)
	}

	var msg LDAPMessage
	if err := ber.Unmarshal(b, &msg); err != nil {
		panic(err)
	}
	switch op := msg.ProtocolOp.(type) {
	case *exampleBindRequest:
		fmt.Printf("id=%d bind v%d %s\n", msg.MessageID, op.Version, op.Name)
	case *exampleSearchRequest:
		fmt.Printf("id=%d search %s\n", msg.MessageID, op.BaseObject)
	}
	// Output:
	// id=1 bind v3 cn=admin
}
