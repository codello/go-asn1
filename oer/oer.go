// Package oer implements the ASN.1 Basic Octet Encoding Rules (BASIC-OER) and
// Canonical Octet Encoding Rules (CANONICAL-OER / COER) as specified in
// [Rec. ITU-T X.696].
//
// See [codello.dev/asn1] for how ASN.1 schemas and Go values map to each other.
// Values with a valid [asn1.Schema] can be encoded with [Marshal] or
// [MarshalWrite], and decoded with [Unmarshal], [UnmarshalRead], or
// [UnmarshalDecode]. Use the [Canonical] option (or the [codello.dev/asn1/coer]
// package) to restrict encoding and decoding to CANONICAL-OER.
//
// When decoding an open type ([asn1.BuiltinOpen]) into any, OER decodes the
// contained octets as [RawValue].
//
// [Rec. ITU-T X.696]: https://www.itu.int/rec/T-REC-X.696
package oer

import "codello.dev/asn1"

// RawValue holds the unframed OER encoding of an open type value (Rec. ITU-T
// X.696, section 30), without its outer length determinant. During encoding,
// the length determinant is added automatically. During decoding, the length
// determinant is removed and the contained octets are stored unchanged.
type RawValue []byte

// ASN1Schema implements [asn1.SchemaDefiner]. A RawValue is natively an open
// type.
func (RawValue) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

// Internal limits to guard against malicious inputs.
const (
	// maxDepth is the maximum nesting depth of data values. It prevents a stack
	// overflow from recursive Go types and deeply nested inputs.
	maxDepth = 10000

	// maxZeroWidthElements is the maximum cumulative number of zero-octet
	// elements permitted in SEQUENCE OF and SET OF values during one decode
	// call.
	maxZeroWidthElements = 65536
)

// Internal performance parameters.
const (
	// maxPooledBufSize limits memory retained by pooled encode/decode buffers.
	maxPooledBufSize = 64 << 10

	// minReadChunk is the initial buffer size for streaming readers. The buffer
	// only grows as data arrives so untrusted lengths cannot trigger OOM before
	// hitting EOF.
	minReadChunk = 4096
)

// bitmap is a presence bitmap. Bit 0 is the most significant bit of the first
// octet.
type bitmap []byte

// get reports whether bit i is set. Bits past the end of b are not set.
func (b bitmap) get(i int) bool { return i/8 < len(b) && b[i/8]&(0x80>>(i%8)) != 0 }

// set sets bit i, which must be within b.
func (b bitmap) set(i int) { b[i/8] |= 0x80 >> (i % 8) }
