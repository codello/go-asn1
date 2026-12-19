// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

//region [UNIVERSAL 1] BOOLEAN
// Implemented as Go bool type.
//endregion

//region [UNIVERSAL 2] INTEGER
// Implemented as Go integer types and *big.Int.
//endregion

//region [UNIVERSAL 3] BIT STRING

// BitString implements the ASN.1 BIT STRING type. Bits are stored in Bytes
// starting at the most significant bit of Bytes[0]. Unused padding bits are in
// the least significant bits of the last used byte, any extra trailing bytes
// are ignored.
//
// See also Rec. ITU-T X.680, section 22.
type BitString struct {
	Bytes     []byte // bits packed into bytes.
	BitLength int    // length in bits.
}

// ASN1Schema implements [SchemaDefiner].
func (BitString) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinBitString} }

// IsValid reports whether BitLength is not negative and there are enough bytes
// in s for the indicated BitLength.
func (s BitString) IsValid() bool {
	return s.BitLength >= 0 && len(s.Bytes) >= (s.BitLength+8-1)/8
}

// Len returns the number of bits in s.
func (s BitString) Len() int {
	return s.BitLength
}

// At returns the bit at the given index. If the index is out of range At panics.
func (s BitString) At(i int) int {
	if i < 0 || i >= s.BitLength {
		panic("index out of range")
	}
	x := i / 8
	y := 7 - uint(i%8)
	return int(s.Bytes[x]>>y) & 1
}

// BitStringFromUint returns a [BitString] of bitLength bits representing the
// value v. Bit i of the result corresponds to bit i of v (1 << i). Note that
// this means the bit pattern of the result is the reverse of v's bit pattern.
//
// If bitLength is -1, the minimal bit length is used, meaning the resulting
// [BitString] has no trailing zeros. If bitLength is less than -1,
// BitStringFromUint panics.
func BitStringFromUint[T ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](v T, bitLength int) BitString {
	if bitLength < -1 {
		panic("asn1: negative bit length")
	}
	u := uint64(v)
	if bitLength == -1 {
		bitLength = bits.Len64(u)
	}
	if bitLength == 0 {
		return BitString{}
	}
	if bitLength < 64 {
		u &= 1<<uint(bitLength) - 1
	}
	n := (bitLength + 7) / 8
	if n <= 8 {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], bits.Reverse64(u))
		return BitString{Bytes: buf[:n:n], BitLength: bitLength}
	}
	b := make([]byte, n)
	binary.BigEndian.PutUint64(b, bits.Reverse64(u))
	return BitString{Bytes: b, BitLength: bitLength}
}

// Uint64 returns the bits of s as a uint64, with bit i of s in bit i of the
// result (1 << i). Trailing zero bits of s are ignored. If s is not valid or
// has a 1 bit at index 64 or higher, Uint64 returns (0, false).
func (s BitString) Uint64() (uint64, bool) {
	if !s.IsValid() {
		return 0, false
	}
	if s.BitLength == 0 {
		return 0, true
	}
	n := (s.BitLength + 7) / 8
	lastMask := byte(0xFF) << uint((8-s.BitLength%8)%8)
	for i := 8; i < n-1; i++ {
		if s.Bytes[i] != 0 {
			return 0, false
		}
	}
	if n > 8 && s.Bytes[n-1]&lastMask != 0 {
		return 0, false
	}
	var buf [8]byte
	m := min(n, 8)
	copy(buf[:m], s.Bytes[:m])
	if n <= 8 {
		buf[n-1] &= lastMask
	}
	return bits.Reverse64(binary.BigEndian.Uint64(buf[:])), true
}

// Trim returns s with trailing zero bits removed. The result can share memory
// with s.
func (s BitString) Trim() BitString {
	n := min(max(s.BitLength, 0), len(s.Bytes)*8)
	if n == 0 {
		return BitString{}
	}
	last := (n - 1) / 8
	if b := s.Bytes[last] & (0xFF << uint((8-n%8)%8)); b != 0 {
		return BitString{Bytes: s.Bytes[:last+1], BitLength: last*8 + 8 - bits.TrailingZeros8(b)}
	}
	for i := last - 1; i >= 0; i-- {
		if s.Bytes[i] != 0 {
			return BitString{Bytes: s.Bytes[:i+1], BitLength: i*8 + 8 - bits.TrailingZeros8(s.Bytes[i])}
		}
	}
	return BitString{}
}

// Equal reports whether s and other represent the same bit string, ignoring
// padding bits and extra trailing bytes. Equal returns false if s or other is
// not valid.
func (s BitString) Equal(other BitString) bool {
	if s.BitLength != other.BitLength || !s.IsValid() || !other.IsValid() {
		return false
	}
	if s.BitLength == 0 {
		return true
	}
	fullBytes := s.BitLength / 8
	if !bytes.Equal(s.Bytes[:fullBytes], other.Bytes[:fullBytes]) {
		return false
	}
	if rem := uint(s.BitLength % 8); rem > 0 {
		mask := byte(0xFF) << (8 - rem)
		return s.Bytes[fullBytes]&mask == other.Bytes[fullBytes]&mask
	}
	return true
}

// String returns the ASN.1 value notation of s as a bstring, for example
// '0101'B.
func (s BitString) String() string {
	n := min(max(s.BitLength, 0), len(s.Bytes)*8)
	var sb strings.Builder
	sb.Grow(n + 3)
	sb.WriteByte('\'')
	for i := range n {
		sb.WriteByte('0' + s.Bytes[i/8]>>(7-i%8)&1)
	}
	sb.WriteString("'B")
	return sb.String()
}

//endregion

//region [UNIVERSAL 4] OCTET STRING
// Implemented as Go byte slice, byte array, string, and
// encoding.BinaryAppender/encoding.BinaryMarshaler/encoding.BinaryUnmarshaler.
//endregion

//region [UNIVERSAL 5] NULL

// Null represents the ASN.1 NULL type. If your data structure contains fixed
// NULL fields this type offers a convenient way to indicate their presence.
// If your data structure contains fields that may or may not be null, it is
// probably better to use a nullable type such as a pointer.
//
// See also Rec. ITU-T X.680, section 24.
type Null struct{}

// ASN1Schema implements [SchemaDefiner].
func (Null) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinNull} }

// String returns the ASN.1 value notation of NULL.
func (Null) String() string { return "NULL" }

//endregion

//region [UNIVERSAL 6] OBJECT IDENTIFIER

// An ObjectIdentifier represents an ASN.1 OBJECT IDENTIFIER. The semantics of
// an object identifier are specified in [Rec. ITU-T X.660].
//
// See also Rec. ITU-T X.680, section 32.
//
// [Rec. ITU-T X.660]: https://www.itu.int/rec/T-REC-X.660
type ObjectIdentifier []uint

// ASN1Schema implements [SchemaDefiner].
func (ObjectIdentifier) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinOID} }

// IsValid reports whether oid is a valid OBJECT IDENTIFIER. A valid value has
// at least two arcs, the first arc is 0, 1 or 2, and the second arc is at most
// 39 if the first arc is 0 or 1. See [Rec. ITU-T X.660].
func (oid ObjectIdentifier) IsValid() bool {
	return len(oid) >= 2 && oid[0] <= 2 && (oid[0] == 2 || oid[1] < 40)
}

// Equal reports whether oid and other represent the same identifier.
func (oid ObjectIdentifier) Equal(other ObjectIdentifier) bool {
	return slices.Equal(oid, other)
}

// String returns the dot-separated notation of oid.
func (oid ObjectIdentifier) String() string {
	b := make([]byte, 0, 32)
	for i, v := range oid {
		if i > 0 {
			b = append(b, '.')
		}
		b = strconv.AppendUint(b, uint64(v), 10)
	}
	return string(b)
}

//endregion

//region [UNIVERSAL 7] ObjectDescriptor
// Currently not implemented. The underlying type of ObjectDescriptor is
// GraphicString which can escape into non-ASCII character sets.
//endregion

//region [UNIVERSAL 8] EXTERNAL
// The EXTERNAL type is currently not implemented.
//endregion

//region [UNIVERSAL 09] REAL
// Implemented as Go float32 and float64 types and *big.Float.
//endregion

//region [UNIVERSAL 10] ENUMERATED

// Enumerated exists as a type mainly for documentation purposes. Any type with
// an underlying integer type is recognized as the ENUMERATED type. Types may
// implement an IsValid() bool method to indicate whether a value is valid for
// the enum.
//
// See also Rec. ITU-T X.680, section 20.
type Enumerated int

// ASN1Schema implements [SchemaDefiner].
func (Enumerated) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinEnumerated} }

//endregion

//region [UNIVERSAL 11] EMBEDDED PDV
// This type is currently not implemented.
//endregion

//region [UNIVERSAL 12] UTF8String

// UTF8String represents the ASN.1 UTF8String type. It can only hold valid UTF-8
// values. UTF8String is also the default type for standard Go strings.
//
// See also Rec. ITU-T X.680, section 41.
type UTF8String string

// ASN1Schema implements [SchemaDefiner].
func (UTF8String) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinUTF8String} }

// IsValid reports whether s is a valid UTF-8 string.
func (s UTF8String) IsValid() bool {
	return utf8.ValidString(string(s))
}

//endregion

//region [UNIVERSAL 13] RELATIVE-OID

// RelativeOID represents the ASN.1 RELATIVE OID type. This is similar to the
// [ObjectIdentifier] type, but a RelativeOID is only a suffix of an OID.
//
// See also Rec. ITU-T X.680, section 33.
type RelativeOID []uint

// ASN1Schema implements [SchemaDefiner].
func (RelativeOID) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinRelativeOID} }

// IsValid reports whether oid has at least one arc.
func (oid RelativeOID) IsValid() bool {
	return len(oid) > 0
}

// Equal reports whether oid and other represent the same identifier.
func (oid RelativeOID) Equal(other RelativeOID) bool {
	return slices.Equal(oid, other)
}

// String returns the dot-separated notation of oid.
func (oid RelativeOID) String() string {
	b := make([]byte, 0, 32)
	for i, v := range oid {
		if i > 0 {
			b = append(b, '.')
		}
		b = strconv.AppendUint(b, uint64(v), 10)
	}
	return string(b)
}

//endregion

//region [UNIVERSAL 14] TIME

// LocalTime is the location of time values that are local time, that is values
// without a time zone. Encoding rules decode local time as LocalTime. During
// encoding both LocalTime and [time.Local] are understood as local time.
//
// This value exists because not all local times are valid in [time.Local]
// because of daylight saving time. To prevent different decoding behavior
// depending on the machine time zone, LocalTime is a fixed zone with a UTC
// offset of zero.
//
// Use [InLocal] to convert a value to [time.Local]. Note that the conversion is
// lossy.
var LocalTime = time.FixedZone("local", 0)

// Time represents the ASN.1 TIME type. This type can only hold a subset of
// valid ASN.1 TIME values, namely those that can be represented by a time
// instant. In particular recurrences or intervals are not supported.
//
// See also Rec. ITU-T X.680, section 38.
type Time time.Time

// ASN1Schema implements [SchemaDefiner].
func (Time) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinTime} }

// InLocal returns the time in [time.Local] that has the same date and time of
// day as t. If this time of day does not exist in time.Local, for example
// because of a change to daylight saving time, the time of day of the result
// is different. See [time.Date] for details.
func InLocal(t time.Time) time.Time {
	year, month, day := t.Date()
	hour, minute, second := t.Clock()
	return time.Date(year, month, day, hour, minute, second, t.Nanosecond(), time.Local)
}

// IsValid reports whether t is in [time.Local] or the offset of the time zone
// of t is a whole number of minutes.
func (t Time) IsValid() bool {
	tt := time.Time(t)
	_, offset := tt.Zone()
	return tt.Location() == time.Local || offset%60 == 0
}

// String returns an ISO 8601 compatible representation of t.
func (t Time) String() string {
	tt := time.Time(t)
	layout := time.RFC3339Nano
	if loc := tt.Location(); loc == time.Local || loc == LocalTime {
		layout = "2006-01-02T15:04:05.999999999"
	}
	s := tt.Format(layout)
	if _, offset := tt.Zone(); offset%3600 == 0 && offset != 0 && layout == time.RFC3339Nano {
		// Rec. ITU-T X.690, section 11.9.1 b) removes the minutes of whole hours.
		s = strings.TrimSuffix(s, ":00")
	}
	if tt.Year() > 9999 {
		// A year with more than four digits has a sign.
		s = "+" + s
	}
	return s
}

//endregion

//region [UNIVERSAL 16] SEQUENCE
// The SEQUENCE type is implemented by custom struct types and slices/arrays.
//endregion

//region [UNIVERSAL 17] SET OF

// SetOf represents the ASN.1 SET OF type. In ASN.1, the order of the elements
// of a SET OF has no meaning. Duplicate elements are allowed.
//
// See also Rec. ITU-T X.680, sections 27 and 28.
type SetOf[T any] []T

// ASN1Schema implements [SchemaDefiner].
func (SetOf[T]) ASN1Schema() *Schema {
	return &Schema{Builtin: BuiltinSetOf, Elem: &Component{Schema: ComponentSchema[T]()}}
}

//endregion

//region [UNIVERSAL 18] NumericString

// NumericString corresponds to the ASN.1 NumericString type. A NumericString
// can only consist of the digits 0-9 and space.
//
// See also Rec. ITU-T X.680, section 41.
type NumericString string

// ASN1Schema implements [SchemaDefiner].
func (NumericString) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinNumericString} }

// IsValid reports whether s consists only of allowed numeric characters.
func (s NumericString) IsValid() bool {
	for i := range len(s) {
		if !isNumeric(s[i]) {
			return false
		}
	}
	return true
}

// isNumeric reports whether b can appear in an ASN.1 NumericString.
func isNumeric(b byte) bool {
	return '0' <= b && b <= '9' || b == ' '
}

//endregion

//region [UNIVERSAL 19] PrintableString

// PrintableString represents the ASN.1 type PrintableString. A printable string
// can only contain the following ASCII characters:
//
//	A-Z	// upper case letters
//	a-z	// lower case letters
//	0-9	// digits
//	 	// space
//	'	// apostrophe
//	()	// parenthesis
//	+-/	// plus, hyphen, solidus
//	.,:	// full stop, comma, colon
//	=	// equals sign
//	?	// question mark
//
// See also Rec. ITU-T X.680, section 41.
type PrintableString string

// ASN1Schema implements [SchemaDefiner].
func (PrintableString) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinPrintableString} }

// IsValid reports whether s consists only of printable characters.
func (s PrintableString) IsValid() bool {
	for i := range len(s) {
		if !isPrintable(s[i], false, false) {
			return false
		}
	}
	return true
}

// isPrintable reports whether the given b is in the ASN.1 PrintableString set.
// If asterisk is true then '*' is also allowed, reflecting existing
// practice. If ampersand is true then '&' is allowed as well.
func isPrintable(b byte, asterisk, ampersand bool) bool {
	return 'a' <= b && b <= 'z' ||
		'A' <= b && b <= 'Z' ||
		'0' <= b && b <= '9' ||
		'\'' <= b && b <= ')' ||
		'+' <= b && b <= '/' ||
		b == ' ' ||
		b == ':' ||
		b == '=' ||
		b == '?' ||
		// This is technically not allowed in a PrintableString.
		// However, x509 certificates with wildcard strings don't
		// always use the correct string type so we permit it.
		(asterisk && b == '*') ||
		// This is not technically allowed either. However, not
		// only is it relatively common, but there are also a
		// handful of CA certificates that contain it. At least
		// one of which will not expire until 2027.
		(ampersand && b == '&')
}

//endregion

//region [UNIVERSAL 20] TeletexString (T61String)
// This type is currently not implemented. Correctly decoding a TeletexString is
// probably outside the scope of this package.
//endregion

//region [UNIVERSAL 21] VideotexString
// This type is currently not implemented. Correctly decoding a VideotexString is
// probably outside the scope of this package.
//endregion

//region [UNIVERSAL 22] IA5String

// IA5String represents the ASN.1 type IA5String. An IA5String must consist of
// ASCII characters only.
//
// See also Rec. ITU-T X.680, section 41.
type IA5String string

// ASN1Schema implements [SchemaDefiner].
func (IA5String) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinIA5String} }

// IsValid reports whether the contents of s consist only of ASCII characters.
func (s IA5String) IsValid() bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

//endregion

//region [UNIVERSAL 23] UTCTime

// UTCTime represents the corresponding ASN.1 type. Only dates between
// 1950 and 2049 can be represented by this type.
//
// See also Rec. ITU-T X.680, section 47.
type UTCTime time.Time

// ASN1Schema implements [SchemaDefiner].
func (UTCTime) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinUTCTime} }

// IsValid reports whether t is a valid ASN.1 UTC TIME according to Rec. ITU-T
// X.680, section 47.3.
func (t UTCTime) IsValid() bool {
	tt := time.Time(t)
	_, offset := tt.Zone()
	loc := tt.Location()
	return tt.Year() >= 1950 && tt.Year() < 2050 && tt.Nanosecond() == 0 && offset%60 == 0 &&
		loc != LocalTime && loc != time.Local
}

// String returns the time of t in the format YYMMDDhhmmssZ or YYMMDDhhmmss+hhmm.
func (t UTCTime) String() string {
	return time.Time(t).Format("060102150405Z0700")
}

//endregion

//region [UNIVERSAL 24] GeneralizedTime

// GeneralizedTime represents the corresponding ASN.1 type. This type can
// represent dates between years 1 and 9999.
//
// See also Rec. ITU-T X.680, section 46.
type GeneralizedTime time.Time

// ASN1Schema implements [SchemaDefiner].
func (GeneralizedTime) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinGeneralizedTime} }

// IsValid reports if the year of t is between 1 and 9999 and t is in
// [time.Local] or the offset of the time zone of t is a whole number of
// minutes.
func (t GeneralizedTime) IsValid() bool {
	tt := time.Time(t)
	_, offset := tt.Zone()
	return tt.Year() >= 1 && tt.Year() <= 9999 && (tt.Location() == time.Local || offset%60 == 0)
}

// String returns a string representation of t that matches its representation
// in ASN.1 notation.
func (t GeneralizedTime) String() string {
	tt := time.Time(t)
	if loc := tt.Location(); loc == time.Local || loc == LocalTime {
		return tt.Format("20060102150405.999999999")
	}
	return tt.Format("20060102150405.999999999Z0700")
}

//endregion

//region [UNIVERSAL 25] GraphicString
// This type is currently not implemented. Correctly decoding a GraphicString is
// probably outside the scope of this package.
//endregion

//region [UNIVERSAL 26] VisibleString

// VisibleString represents the corresponding ASN.1 type. It is limited to
// visible ASCII characters. In particular this does not include ASCII control
// characters.
//
// See also Rec. ITU-T X.680, section 41.
type VisibleString string

// ASN1Schema implements [SchemaDefiner].
func (VisibleString) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinVisibleString} }

// IsValid reports whether s only consists of visible ASCII characters.
func (s VisibleString) IsValid() bool {
	for i := range len(s) {
		if s[i] < ' ' || s[i] >= 0x7F {
			return false
		}
	}
	return true
}

//endregion

//region [UNIVERSAL 27] GeneralString
// This type is currently not implemented. Correctly decoding a GeneralString is
// probably outside the scope of this package.
//endregion

//region [UNIVERSAL 28] UniversalString

// UniversalString represents the corresponding ASN.1 type. A UniversalString
// can contain any Unicode character. Note that the Go type uses standard Go
// strings which are UTF-8 encoded. The encoding of a UniversalString in BER for
// example uses big endian UTF-32.
//
// In most cases [UTF8String] is a more appropriate type.
//
// See also Rec. ITU-T X.680, section 41.
type UniversalString string

// ASN1Schema implements [SchemaDefiner].
func (UniversalString) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinUniversalString} }

// IsValid reports whether s consists of a valid UTF-8 encoding. Note that this
// does not validate the encoding of a UniversalString but its Go
// representation.
func (s UniversalString) IsValid() bool {
	return utf8.ValidString(string(s))
}

//endregion

//region [UNIVERSAL 29] CHARACTER STRING
// The CHARACTER STRING type is not currently supported.
//endregion

//region [UNIVERSAL 30] BMPString

// BMPString represents the corresponding ASN.1 type. A BMPString can hold any
// character of the Unicode Basic Multilingual Plane. Note that this type uses
// standard Go strings which are UTF-8 encoded. The encoding of a BMPString in
// BER for example uses big endian UTF-16.
//
// In most cases [UTF8String] is a more appropriate type.
//
// See also Rec. ITU-T X.680, section 41.
type BMPString string

// ASN1Schema implements [SchemaDefiner].
func (BMPString) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinBMPString} }

// IsValid reports whether s contains valid UTF-8 and only characters of the
// Basic Multilingual Plane.
func (s BMPString) IsValid() bool {
	if !utf8.ValidString(string(s)) {
		return false
	}
	for _, r := range s {
		if r >= 0xFFFE {
			return false
		}
	}
	return true
}

//endregion

//region [UNIVERSAL 31] DATE

// Date represents the ASN.1 DATE type. The value must not contain a time of
// day. The location of the value is ignored.
//
// See also Rec. ITU-T X.680, section 38.
type Date time.Time

// ASN1Schema implements [SchemaDefiner].
func (Date) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinDate} }

// IsValid reports whether d only contains date information and the year of d
// is between 1582 and 9999.
func (d Date) IsValid() bool {
	tt := time.Time(d)
	return tt.Hour() == 0 && tt.Minute() == 0 && tt.Second() == 0 && tt.Nanosecond() == 0 &&
		tt.Year() >= 1582 && tt.Year() <= 9999
}

// String returns the ASN.1 notation of d.
func (d Date) String() string {
	return time.Time(d).Format(time.DateOnly)
}

//endregion

//region [UNIVERSAL 32] TIME-OF-DAY

// TimeOfDay represents the ASN.1 TIME-OF-DAY type. The value must not contain
// date information. The location of the value is ignored.
//
// See also Rec. ITU-T X.680, section 38.
type TimeOfDay time.Time

// ASN1Schema implements [SchemaDefiner].
func (TimeOfDay) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinTimeOfDay} }

// IsValid reports whether t only contains time data with a precision of
// seconds.
func (t TimeOfDay) IsValid() bool {
	tt := time.Time(t)
	return tt.Year() == 1 && tt.Month() == 1 && tt.Day() == 1 && tt.Nanosecond() == 0
}

// String returns the ASN.1 notation of t.
func (t TimeOfDay) String() string {
	return time.Time(t).Format(time.TimeOnly)
}

//endregion

//region [UNIVERSAL 33] DATE-TIME

// DateTime represents the ASN.1 DATE-TIME type. The location of the value is
// ignored.
//
// See also Rec. ITU-T X.680, section 38.
type DateTime time.Time

// ASN1Schema implements [SchemaDefiner].
func (DateTime) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinDateTime} }

// IsValid reports whether t contains only date and time information with a
// precision of seconds, and the year of t is between 1582 and 9999.
func (t DateTime) IsValid() bool {
	tt := time.Time(t)
	return tt.Nanosecond() == 0 && tt.Year() >= 1582 && tt.Year() <= 9999
}

// String returns a string representation of t that matches its representation
// in ASN.1 notation.
func (t DateTime) String() string {
	return time.Time(t).Format("2006-01-02T15:04:05")
}

//endregion

//region [UNIVERSAL 34] DURATION

// Duration represents the ASN.1 DURATION type. Only durations that can be
// represented as a [time.Duration] are valid, that is durations cannot use
// units above hours.
//
// See also Rec. ITU-T X.680, section 38.
type Duration time.Duration

// ASN1Schema implements [SchemaDefiner].
func (Duration) ASN1Schema() *Schema { return &Schema{Builtin: BuiltinDuration} }

// IsValid reports whether d is not negative.
func (d Duration) IsValid() bool {
	return d >= 0
}

// String returns the ASN.1 notation of d.
func (d Duration) String() string {
	if d == 0 {
		return "PT0S"
	}
	b := make([]byte, 0, 32)
	u := uint64(d)
	if d < 0 {
		b = append(b, '-')
		u = -u
	}
	b = append(b, "PT"...)
	if h := u / uint64(time.Hour); h > 0 {
		b = strconv.AppendUint(b, h, 10)
		b = append(b, 'H')
	}
	if m := u / uint64(time.Minute) % 60; m > 0 {
		b = strconv.AppendUint(b, m, 10)
		b = append(b, 'M')
	}
	if ns := u % uint64(time.Minute); ns > 0 {
		b = strconv.AppendUint(b, ns/uint64(time.Second), 10)
		if frac := ns % uint64(time.Second); frac > 0 {
			// Add 1e9 to get leading zeros, then remove the leading 1.
			digits := strconv.FormatUint(frac+uint64(time.Second), 10)[1:]
			b = append(b, '.')
			b = append(b, strings.TrimRight(digits, "0")...)
		}
		b = append(b, 'S')
	}
	return string(b)
}

//endregion
