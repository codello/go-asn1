// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cer_test

import (
	"fmt"

	"codello.dev/asn1/cer"
)

func Example() {
	// CER encodes constructed values using the indefinite-length form.
	type Pair struct {
		A int
		B bool
	}
	b, err := cer.Marshal(Pair{A: 5, B: true})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)
	// Output:
	// 30 80 02 01 05 01 01 FF 00 00
}
