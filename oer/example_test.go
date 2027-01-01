package oer_test

import (
	"bytes"
	"fmt"
	"io"

	"codello.dev/asn1/oer"
)

func ExampleMarshal() {
	type Message struct {
		ID   int
		Text *string `asn1:"optional"`
		Body []byte
	}
	b, err := oer.Marshal(Message{
		ID:   42,
		Body: []byte("hi"),
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)
	// Output:
	// 00 01 2A 02 68 69
}

func ExampleMarshal_constraints() {
	// An INTEGER (0..65535) always uses two octets.
	type Endpoint struct {
		Port int `asn1:"value:0..65535"`
	}
	b, err := oer.Marshal(Endpoint{Port: 443})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)
	// Output:
	// 01 BB
}

func ExampleUnmarshal() {
	type Message struct {
		ID   int
		Text *string `asn1:"optional"`
		Body []byte
	}
	data := []byte{0x00, 0x01, 0x2A, 0x02, 'h', 'i'}
	var msg Message
	if err := oer.Unmarshal(data, &msg); err != nil {
		panic(err)
	}
	fmt.Printf("ID=%d Text=%v Body=%q\n", msg.ID, msg.Text, msg.Body)
	// Output:
	// ID=42 Text=<nil> Body="hi"
}

func ExampleUnmarshalDecode() {
	// Two consecutive data values.
	r := bytes.NewReader([]byte{0x02, 'h', 'i', 0x03, 'b', 'y', 'e'})
	for {
		var s string
		err := oer.UnmarshalDecode(r, &s)
		if err == io.EOF {
			break
		}
		if err != nil {
			panic(err)
		}
		fmt.Println(s)
	}
	// Output:
	// hi
	// bye
}

func ExampleRawValue() {
	type Envelope struct {
		Type    int
		Payload oer.RawValue
	}
	data := []byte{0x01, 0x01, 0x03, 0x02, 'h', 'i'}
	var env Envelope
	if err := oer.Unmarshal(data, &env); err != nil {
		panic(err)
	}
	// The type of the payload depends on the Type component.
	var text string
	if err := oer.Unmarshal(env.Payload, &text); err != nil {
		panic(err)
	}
	fmt.Printf("type=%d payload=%q\n", env.Type, text)
	// Output:
	// type=1 payload="hi"
}
