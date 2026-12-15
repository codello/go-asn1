// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package der_test

import (
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/der"
)

func Example() {
	// DER sorts SET OF elements by their encoded bytes.
	b, err := der.Marshal(asn1.SetOf[int]{3, 1, 2})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)
	// Output:
	// 31 09 02 01 01 02 01 02 02 01 03
}
