package x690

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"math/bits"
	"slices"
	"strconv"
	"strings"
)

var (
	// errNotNormalized indicates a REAL value that is not in the form of Rec.
	// ITU-T X.690, section 11.3.
	errNotNormalized = errors.New("REAL value is not normalized")

	// errRealTooShort indicates a REAL value that ends before the mantissa.
	errRealTooShort = errors.New("REAL value too short")
)

// AppendReal appends the contents octets of f to dst. If base is 10, it uses the
// decimal encoding with the fewest digits that identify f as a float of bitSize
// bits (32 or 64). Otherwise, it uses the binary encoding with base 2. The
// result is normalized (see Rec. ITU-T X.690, section 11.3).
func AppendReal(dst []byte, f float64, base, bitSize int) []byte {
	switch {
	case f == 0 && !math.Signbit(f):
		// positive zero, no content bytes
		return dst
	case f == 0:
		return append(dst, 0b01000011) // negative zero
	case math.IsInf(f, 1):
		return append(dst, 0b01000000)
	case math.IsInf(f, -1):
		return append(dst, 0b01000001)
	case math.IsNaN(f):
		return append(dst, 0b01000010)
	}
	if base == 10 {
		var buf [32]byte
		return appendNR3(dst, strconv.AppendFloat(buf[:0], f, 'e', -1, bitSize))
	}

	// compute mantissa and exponent such that the mantissa is odd
	frac, e := math.Frexp(math.Abs(f))
	m := uint64(math.Ldexp(frac, 53))
	shift := bits.TrailingZeros64(m)
	m >>= shift
	e += shift - 53

	// An IEEE765 double has an exponent of 11 bits so this is either 1 or 2 bytes.
	// We are in case a) or b) of Rec. ITU-T X.690, section 8.5.7.4.
	// In particular, we do not need an extra byte for the number of exponent bytes.
	el := ((bits.Len(uint(max(e, -e-1))) + 1) + 8 - 1) / 8
	ml := (bits.Len64(m) + 8 - 1) / 8 // mantissa is never 0

	var s byte
	if f < 0 {
		s = 1
	}
	// First byte is 1s0000bb where s is the sign and bb is an indicator for the
	// number of octets needed for the exponent.
	dst = append(dst, 0b10000000|(s<<6)|byte(el-1))
	for ; el > 0; el-- {
		dst = append(dst, byte(e>>(8*(el-1))))
	}
	for ; ml > 0; ml-- {
		dst = append(dst, byte(m>>(8*(ml-1))))
	}
	return dst
}

// AppendBigReal works like [AppendReal] for a [big.Float]. If base is 10, it
// uses the fewest digits that identify x for its precision.
func AppendBigReal(dst []byte, x *big.Float, base int) []byte {
	switch {
	case x.Sign() == 0 && !x.Signbit():
		// positive zero, no content bytes
		return dst
	case x.Sign() == 0:
		return append(dst, 0b01000011) // negative zero
	case x.IsInf() && !x.Signbit():
		return append(dst, 0b01000000)
	case x.IsInf():
		return append(dst, 0b01000001)
	}
	// big.Float cannot be NaN

	if base == 10 {
		var buf [64]byte
		return appendNR3(dst, x.Append(buf[:0], 'e', -1))
	}

	// compute integer mantissa and corresponding exponent
	var sign byte
	if x.Signbit() {
		sign = 1
	}
	// using MinPrec ensures that the integer mantissa is odd
	prec := int(x.MinPrec())
	mant := new(big.Float)
	exp := x.MantExp(mant)
	iMant, _ := mant.SetMantExp(mant, prec).Int(nil)
	exp -= prec

	// calculate the number of bytes for the exponent
	el := ((bits.Len(uint(max(exp, -exp-1))) + 1) + 8 - 1) / 8

	// First byte is 1s0000bb where s is the sign and bb is an indicator for the
	// number of octets needed for the exponent.
	b := 0b10000000 | (sign << 6)
	if el <= 3 {
		b |= byte(el - 1)
	} else {
		b |= 0b11
	}
	dst = append(dst, b)
	if el > 3 {
		dst = append(dst, byte(el))
	}
	for ; el > 0; el-- {
		dst = append(dst, byte(exp>>(8*(el-1))))
	}
	l := (iMant.BitLen() + 7) / 8
	dst = slices.Grow(dst, l)
	iMant.FillBytes(dst[len(dst) : len(dst)+l])
	return dst[:len(dst)+l]
}

// appendNR3 converts a finite non-zero decimal number in Go 'e' format to the
// canonical ISO 6093 NR3 encoding of Rec. ITU-T X.690, section 11.3.2.
func appendNR3(dst, raw []byte) []byte {
	// The mantissa in raw has no trailing zeros.
	mant, e, _ := bytes.Cut(raw, []byte("e"))
	exp, _ := strconv.Atoi(string(e))
	integral, frac, _ := bytes.Cut(mant, []byte("."))
	dst = append(dst, 0x03)
	dst = append(dst, integral...)
	dst = append(dst, frac...)
	dst = append(dst, '.', 'E')
	if exp -= len(frac); exp == 0 {
		return append(dst, '+', '0')
	}
	return strconv.AppendInt(dst, int64(exp), 10)
}

// DecodeReal decodes the contents octets of a REAL value. The result is rounded
// to the nearest value of a float with bitSize bits (32 or 64). base is the
// encoded base (2, 10, or 0 for zero and special values).
//
// If normalized is true, the value must be normalized (see Rec. ITU-T X.690,
// section 11.3).
func DecodeReal(b []byte, bitSize int, normalized bool) (f float64, base int, err error) {
	switch {
	case len(b) == 0:
		return 0, 0, nil
	case b[0]&0x80 != 0:
		f, err = decodeBinaryReal(b, bitSize, normalized)
		return f, 2, err
	case b[0]&0x40 == 0:
		s, err := parseDecimalReal(b, normalized)
		if err != nil {
			return 0, 10, err
		}
		if f, err = strconv.ParseFloat(s, bitSize); err != nil {
			// s is valid, so the value is out of range.
			return 0, 10, RangeError("value out of range")
		}
		return f, 10, nil
	}
	f, err = decodeSpecialReal(b)
	return f, 0, err
}

// DecodeBigReal works like [DecodeReal] for a [big.Float]. The result has
// enough precision for the encoded value.
func DecodeBigReal(b []byte, normalized bool) (x *big.Float, base int, err error) {
	switch {
	case len(b) == 0:
		return new(big.Float), 0, nil
	case b[0]&0x80 != 0:
		x, err = decodeBinaryBigReal(b, normalized)
		return x, 2, err
	case b[0]&0x40 == 0:
		s, err := parseDecimalReal(b, normalized)
		if err != nil {
			return nil, 10, err
		}
		var digits uint
		for i := range len(s) {
			if s[i] == 'e' || s[i] == 'E' {
				break
			}
			if isDigit(s[i]) {
				digits++
			}
		}
		prec := max(uint(128), digits*4)
		if x, _, err = new(big.Float).SetPrec(prec).Parse(s, 10); err != nil {
			// s is valid, so the value is out of range.
			return nil, 10, RangeError("value out of range")
		}
		return x, 10, nil
	}
	f, err := decodeSpecialReal(b)
	if err != nil {
		return nil, 0, err
	}
	if math.IsNaN(f) {
		return nil, 0, RangeError("big.Float cannot represent NaN")
	}
	return big.NewFloat(f), 0, nil
}

// decodeSpecialReal decodes a special value (Rec. ITU-T X.690, section 8.5.9).
func decodeSpecialReal(b []byte) (float64, error) {
	if len(b) == 1 {
		switch b[0] {
		case 0b01000000:
			return math.Inf(1), nil
		case 0b01000001:
			return math.Inf(-1), nil
		case 0b01000010:
			return math.NaN(), nil
		case 0b01000011:
			return math.Copysign(0, -1), nil
		}
	}
	return 0, errors.New("invalid special value")
}

// decodeBinaryReal decodes the binary encoding of a REAL value.
func decodeBinaryReal(b []byte, bitSize int, normalized bool) (float64, error) {
	neg, e, mant, err := decodeRealExp(b, normalized)
	if err != nil {
		return 0, err
	}

	var m uint64
	for _, c := range mant {
		if m>>56 == 0 {
			m = m<<8 | uint64(c)
			continue
		}
		// m is full. Further bytes only affect the rounding.
		if e >= math.MaxInt64-8 {
			return 0, RangeError("exponent too large")
		}
		if c != 0 {
			// Some mantissa bits that do not fit into m are not zero, so we need to round up
			m |= 1
		}
		e += 8
	}
	if m == 0 {
		return 0, errors.New("zero mantissa")
	}
	if normalized && (mant[0] == 0 || mant[len(mant)-1]&1 == 0) {
		// mant[0] == 0: The mantissa is not minimally encoded (it has leading zeros).
		// mant[len(mant)-1]&1 == 0: The mantissa is even.
		return 0, errNotNormalized
	}

	// The value is m × 2^e. Subnormal numbers have less precision.
	prec, minExp, maxExp := int64(53), int64(-1074), int64(1024)
	if bitSize == 32 {
		prec, minExp, maxExp = 24, -149, 128
	}
	if e > maxExp {
		return 0, RangeError("value out of range")
	}
	n := int64(bits.Len64(m))
	var f float64
	if e+n < minExp {
		// The value is less than half of the smallest subnormal number. Rounds to 0.
		goto done
	}
	prec = min(prec, e+n-minExp)
	if drop := n - prec; drop > 0 {
		// Round half to even.
		half := uint64(1) << (drop - 1)
		rest := m & (half<<1 - 1)
		m >>= drop
		e += drop
		if rest > half || rest == half && m&1 != 0 {
			m++
		}
	}
	if e+int64(bits.Len64(m)) > maxExp {
		return 0, RangeError("value out of range")
	}
	f = math.Ldexp(float64(m), int(e))
done:
	if neg {
		f = -f
	}
	return f, nil
}

// decodeBinaryBigReal decodes the binary encoding of a REAL value into a
// [big.Float].
func decodeBinaryBigReal(b []byte, normalized bool) (*big.Float, error) {
	neg, e, mant, err := decodeRealExp(b, normalized)
	if err != nil {
		return nil, err
	}
	m := new(big.Int).SetBytes(mant)
	if m.Sign() == 0 {
		return nil, errors.New("zero mantissa")
	}
	if normalized && (mant[0] == 0 || mant[len(mant)-1]&1 == 0) {
		// mant[0] == 0: The mantissa is not minimally encoded (it has leading zeros).
		// mant[len(mant)-1]&1 == 0: The mantissa is even.
		return nil, errNotNormalized
	}
	if n := int64(m.BitLen()); e < big.MinExp-n || e > big.MaxExp-n {
		return nil, RangeError("exponent too large")
	}
	x := new(big.Float).SetMantExp(new(big.Float).SetInt(m), int(e))
	if neg {
		x.Neg(x)
	}
	return x, nil
}

// decodeRealExp decodes the sign and exponent of the binary encoding of a REAL
// value. The raw exponent is adjusted to the base (B) and correction factor (F)
// in the encoding. mant contains the octets of the mantissa.
//
// See Rec. ITU-T X.690, section 8.5, in particular section 8.5.7.
func decodeRealExp(b []byte, normalized bool) (neg bool, e int64, mant []byte, err error) {
	neg = b[0]&0x40 != 0       // bit 7
	base := (b[0] & 0x30) >> 4 // bit 6 and 5
	// we keep the binary code of the base for simpler computations later on
	if base > 2 {
		return false, 0, nil, errors.New("invalid base")
	}
	f := (b[0] & 0x0C) >> 2  // bit 4 and 3
	es := 1 + int(b[0]&0x03) // bit 2 and 1
	b = b[1:]
	if normalized && (base != 0 || f != 0) {
		// base != 0: The base is not 2.
		// f != 0: The correction factor is not 0.
		return false, 0, nil, errNotNormalized
	}
	long := es == 4
	if long {
		if len(b) == 0 {
			return false, 0, nil, errRealTooShort
		}
		es = int(b[0])
		b = b[1:]
		if es == 0 {
			return false, 0, nil, errors.New("invalid exponent size")
		}
		if normalized && es <= 3 { //nolint:revive,staticcheck // The condition documents the case that is accepted.
			// A short form could encode the exponent. Rec. ITU-T X.690, section 11.3.1
			// requires the fewest octets for the exponent, but it is not clear if
			// this includes the octet with the number of exponent octets. Thus the
			// long form is accepted.
			// return false, 0, nil, errNotNormalized
		}
	}
	for i := range es {
		if i == 8 {
			return false, 0, nil, RangeError("exponent too large")
		}
		if i == len(b) {
			return false, 0, nil, errRealTooShort
		}
		e = e<<8 | int64(b[i])
		// BER requires the fewest octets only for the long form (Rec. ITU-T X.690,
		// section 8.5.7.4 d), DER and CER for all forms (section 11.3.1).
		if i == 1 && (long || normalized) && (e&0xFF80 == 0xFF80 || e&0xFF80 == 0x0000) {
			return false, 0, nil, errors.New("non-minimal exponent")
		}
	}
	// Shift up and down in order to sign extend the exponent.
	e <<= 64 - es*8
	e >>= 64 - es*8

	// float64 uses base 2.
	// Scale the exponent for other bases and apply the correction factor.
	if e > math.MaxInt64>>2 || e < math.MinInt64>>2 {
		return false, 0, nil, RangeError("exponent too large")
	}
	e = e<<base + e*int64(base&0b01)
	e += int64(f)
	return neg, e, b[es:], nil
}

// parseDecimalReal validates the decimal encoding of a REAL value. It returns
// the number in a syntax that [strconv.ParseFloat] accepts.
func parseDecimalReal(b []byte, normalized bool) (string, error) {
	nr := b[0] & 0x3F
	if nr == 0 || nr > 3 {
		return "", errors.New("invalid decimal number representation")
	}
	s := string(b[1:])
	if normalized && !isNormalizedDecimalReal(s, nr) {
		return "", errNotNormalized
	}
	s = strings.TrimLeft(s, " ")
	s = strings.Replace(s, ",", ".", 1)
	// strconv.ParseFloat accepts number that we don't so we do syntax validation
	if !validateDecimalReal(s, nr) {
		return "", errors.New("invalid decimal number")
	}
	return s, nil
}

// validateDecimalReal validates the syntax of s according to the number
// representation specified. The number representation can be NR1, NR2, or NR3,
// according to [ISO 6093].
//
// [ISO 6093]: https://www.iso.org/standard/12285.html
func validateDecimalReal(s string, nr byte) bool {
	if s == "" {
		return false
	}
	// Zero has its own encodings (Rec. ITU-T X.690, sections 8.5.2 and 8.5.3),
	// so the sum of the digits must not be zero.
	var check uint
	if s[0] == '+' || s[0] == '-' {
		s = s[1:]
	}
	i := 0
	for ; i < len(s); i++ {
		if s[i] < '0' || '9' < s[i] {
			break
		}
		check += uint(s[i] & 0x0F)
	}
	if i == 0 {
		return false
	}
	s = s[i:]
	// NR1 parses only (signed) integers
	if nr == 1 || s == "" {
		return s == "" && check != 0
	}
	if s[0] != '.' && s[0] != ',' {
		goto nr3
	}
	for i = 1; i < len(s); i++ {
		if s[i] < '0' || '9' < s[i] {
			break
		}
		check += uint(s[i] & 0x0F)
	}
	s = s[i:]
nr3:
	// NR2 does not have an exponent
	if nr == 2 || len(s) < 2 {
		return s == "" && check != 0
	}
	if s[0] != 'e' && s[0] != 'E' {
		return false
	}
	s = s[1:]
	expCheck := uint(s[0]&0x02) >> 1 // 1 if s[0] == '+', 0 if s[0] == '-' or '0'
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || '9' < s[i] {
			return false
		}
		expCheck += uint(s[i] & 0x0F)
	}
	// zero exponent must have plus sign
	return check != 0 && expCheck != 0
}

// isNormalizedDecimalReal reports whether s has the form of Rec. ITU-T X.690,
// section 11.3.2: no SPACE, a MINUS SIGN only for negative values, no 0 as the
// first or the last digit of the mantissa, FULL STOP and "E" after the
// mantissa, and an exponent "+0" or without a first 0 and PLUS SIGN.
func isNormalizedDecimalReal(s string, nr byte) bool {
	if nr != 3 {
		return false
	}
	mant, exp, ok := strings.Cut(strings.TrimPrefix(s, "-"), ".E")
	if !ok || mant == "" || mant[0] == '0' || mant[len(mant)-1] == '0' || exp == "" {
		return false
	}
	for i := range len(mant) {
		if !isDigit(mant[i]) {
			return false
		}
	}
	if exp == "+0" {
		return true
	}
	exp = strings.TrimPrefix(exp, "-")
	if exp == "" || exp[0] == '0' {
		return false
	}
	for i := range len(exp) {
		if !isDigit(exp[i]) {
			return false
		}
	}
	return true
}
