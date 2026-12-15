// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func ExampleEncoder() {
	var buf bytes.Buffer
	e := tlv.NewEncoder(&buf)

	// Write a SEQUENCE with a definite length of 7 bytes (3 + 4).
	if _, err := e.WriteHeader(tlv.Header{Tag: asn1.TagSequence, Constructed: true, Length: 7}); err != nil {
		panic(err)
	}
	w, err := e.WriteHeader(tlv.Header{Tag: asn1.TagInteger, Length: 1})
	if err != nil {
		panic(err)
	}
	if err := w.WriteByte(0x2A); err != nil {
		panic(err)
	}
	w, err = e.WriteHeader(tlv.Header{Tag: asn1.TagUTF8String, Length: 2})
	if err != nil {
		panic(err)
	}
	if _, err := w.Write([]byte("hi")); err != nil {
		panic(err)
	}
	// Every constructed value must be closed with EndOfContents.
	if _, err := e.WriteHeader(tlv.EndOfContents); err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", buf.Bytes())
	// Output:
	// 30 07 02 01 2A 0C 02 68 69
}

func ExampleDecoder() {
	data := []byte{0x30, 0x07, 0x02, 0x01, 0x2A, 0x0C, 0x02, 'h', 'i'}
	d := tlv.NewDecoder(bytes.NewReader(data))

	for {
		h, r, err := d.ReadHeader()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			panic(err)
		}
		if r == nil {
			fmt.Println(h)
			continue
		}
		val, err := r.AppendTo(nil)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s = % X\n", h, val)
	}
	// Output:
	// [UNIVERSAL 16]/c:7
	// [UNIVERSAL 2]/p:1 = 2A
	// [UNIVERSAL 12]/p:2 = 68 69
	// EndOfContents
}

func ExampleCopy() {
	// Convert a definite-length SEQUENCE to indefinite-length in a single pass.
	src := tlv.NewDecoder(bytes.NewReader([]byte{0x30, 0x05, 0x02, 0x01, 0x05, 0x05, 0x00}))
	var buf bytes.Buffer
	dst := tlv.NewEncoder(&buf, tlv.RequireIndefiniteLength(true))

	if err := tlv.Copy(dst, src); err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", buf.Bytes())
	// Output:
	// 30 80 02 01 05 05 00 00 00
}
