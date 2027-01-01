package coer_test

import (
	"fmt"

	"codello.dev/asn1"
	"codello.dev/asn1/coer"
)

func Example() {
	// COER sorts SET OF elements by their encoded bytes.
	b, err := coer.Marshal(asn1.SetOf[int]{3, 1, 2})
	if err != nil {
		panic(err)
	}
	fmt.Printf("% X\n", b)
	// Output:
	// 01 03 01 01 01 02 01 03
}
