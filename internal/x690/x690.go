// Package x690 implements encoding of some contents octets of ASN.1 types as
// defined in Rec. ITU-T X.690, in particular those shared by multiple encoding
// rules.
package x690

// A RangeError indicates contents octets that are valid but do not fit the Go
// type. All other errors of the decoding functions indicate contents octets that
// are not valid.
type RangeError string

func (e RangeError) Error() string { return string(e) }
