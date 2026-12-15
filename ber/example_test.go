// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber_test

import (
	"fmt"

	"codello.dev/asn1/ber"
)

func ExampleMarshal() {
	type Message struct {
		ID   int     `asn1:"explicit,tag:0"`
		Text *string `asn1:"optional"`
		Body []byte  `asn1:"application,tag:5"`
	}
	b, err := ber.Marshal(Message{
		ID:   42,
		Body: []byte("hi"),
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)
	// Output:
	// 30 09 A0 03 02 01 2A 45 02 68 69
}

func ExampleUnmarshal() {
	type Message struct {
		ID   int     `asn1:"explicit,tag:0"`
		Text *string `asn1:"optional"`
		Body []byte  `asn1:"application,tag:5"`
	}
	data := []byte{0x30, 0x09, 0xA0, 0x03, 0x02, 0x01, 0x2A, 0x45, 0x02, 'h', 'i'}
	var msg Message
	if err := ber.Unmarshal(data, &msg); err != nil {
		panic(err)
	}
	fmt.Printf("ID=%d Text=%v Body=%q\n", msg.ID, msg.Text, msg.Body)
	// Output:
	// ID=42 Text=<nil> Body="hi"
}

func ExampleRawValue() {
	type Envelope struct {
		Version int
		Payload ber.RawValue
	}
	// A SEQUENCE with an INTEGER and an arbitrary context-specific OCTET STRING.
	data := []byte{0x30, 0x08, 0x02, 0x01, 0x01, 0x80, 0x03, 'a', 'b', 'c'}
	var env Envelope
	if err := ber.Unmarshal(data, &env); err != nil {
		panic(err)
	}
	h, _, err := env.Payload.Header()
	if err != nil {
		panic(err)
	}
	fmt.Printf("version=%d payloadTag=%s payload=% X\n", env.Version, h.Tag, env.Payload)
	// Output:
	// version=1 payloadTag=[0] payload=80 03 61 62 63
}
