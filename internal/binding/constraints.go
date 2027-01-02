package binding

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"slices"
	"strconv"
	"unicode/utf8"

	"codello.dev/asn1"
)

// compiledConstraints stores pre-parsed data constraints and closed ENUMERATED
// values so runtime checks avoid repeated parsing and heap allocations.
type compiledConstraints struct {
	raw *asn1.Constraints // effective merged constraints, or nil when only enumValues applies

	countRunes bool    // UTF8String, UniversalString, BMPString: count UTF-8 runes for SIZE
	namedBits  bool    // BIT STRING with NamedNumbers: enforce only trimmedLen <= maxSize
	enumValues []int64 // sorted allowed values for closed ENUMERATED

	value intRange // INTEGER non-extensible value bounds

	minSize int // 0 when unconstrained
	maxSize int // math.MaxInt when unconstrained

	asciiAlphabet [2]uint64
	nonASCII      map[rune]struct{}

	mantissa intRange
	exponent intRange
}

// Constraints returns the effective merged constraints for b, or nil if b has
// no data constraints.
func (b Binding[C]) Constraints() *asn1.Constraints {
	if b.constraints == nil {
		return nil
	}
	return b.constraints.raw
}

// ValidateValue checks val against b's compiled constraints.
func (b Binding[C]) ValidateValue(val Value) error {
	if b.constraints == nil {
		return nil
	}
	return b.constraints.validateValue(val, b.Type)
}

// ValidateRealValue checks a REAL value against b's base, mantissa, and
// exponent constraints. wireBase is the encoded base (2, 10, or 0 for zero,
// special, or unspecified values).
func (b Binding[C]) ValidateRealValue(val Value, wireBase int) error {
	if b.constraints == nil {
		return nil
	}
	return b.constraints.validateReal(val, wireBase, realBitSize(b.Type))
}

// realBitSize returns the decimal decomposition bit width (32 or 64) for the Go
// type t.
func realBitSize(t reflect.Type) int {
	if t != nil && t.Kind() == reflect.Float32 {
		return 32
	}
	return 64
}

// ValidateSize checks size n against b's non-extensible size bounds. It
// applies to OCTET STRING byte lengths, SEQUENCE OF, and SET OF element counts.
func (b Binding[C]) ValidateSize(n int) error {
	if b.constraints == nil {
		return nil
	}
	return b.constraints.validateSize(n)
}

// ValidateMaxSize checks that size n does not exceed b's non-extensible upper
// size bound.
func (b Binding[C]) ValidateMaxSize(n int) error {
	if b.constraints == nil {
		return nil
	}
	return b.constraints.validateMaxSize(n)
}

// RealBase returns b's constrained REAL base (2 or 10), or 0 if unconstrained.
func (b Binding[C]) RealBase() int {
	if b.constraints == nil || b.constraints.raw == nil {
		return 0
	}
	return b.constraints.raw.Base
}

// ValueBounds returns the compiled non-extensible effective value bounds of b.
// Either bound is nil when unconstrained. Callers must not modify the returned
// values.
func (b Binding[C]) ValueBounds() (lower, upper *big.Int) {
	if b.constraints == nil {
		return nil, nil
	}
	return b.constraints.value.lower, b.constraints.value.upper
}

// SizeBounds returns the non-extensible effective size bounds of b. lower is 0
// when unconstrained. bounded reports whether upper is a finite upper bound.
func (b Binding[C]) SizeBounds() (lower, upper int, bounded bool) {
	if b.constraints == nil {
		return 0, math.MaxInt, false
	}
	bounded = b.constraints.raw != nil && b.constraints.raw.EffectiveSize().Upper != nil
	return b.constraints.minSize, b.constraints.maxSize, bounded
}

// FixedSize returns the fixed size bound of b's constraints. If the size is not
// fixed to a single number, it returns 0 and false.
func (b Binding[C]) FixedSize() (n int, ok bool) {
	lower, upper, bounded := b.SizeBounds()
	if !bounded || lower != upper {
		return 0, false
	}
	return lower, true
}

// MantissaBounds returns the compiled REAL mantissa bounds of b. Either bound
// is nil when unconstrained. Callers must not modify the returned values.
func (b Binding[C]) MantissaBounds() (lower, upper *big.Int) {
	if b.constraints == nil {
		return nil, nil
	}
	return b.constraints.mantissa.lower, b.constraints.mantissa.upper
}

// ExponentBounds returns the compiled REAL exponent bounds of b. Either bound
// is nil when unconstrained. Callers must not modify the returned values.
func (b Binding[C]) ExponentBounds() (lower, upper *big.Int) {
	if b.constraints == nil {
		return nil, nil
	}
	return b.constraints.exponent.lower, b.constraints.exponent.upper
}

// compileConstraints builds a compiledConstraints for s and raw. raw must be
// valid for s.Builtin. It returns nil when raw is nil and s is not a closed
// ENUMERATED with NamedNumbers.
func compileConstraints(s *asn1.Schema, raw *asn1.Constraints) *compiledConstraints {
	closedEnum := s.Builtin == asn1.BuiltinEnumerated && len(s.NamedNumbers) > 0 && !s.Extensible
	if raw == nil && !closedEnum {
		return nil
	}

	cc := &compiledConstraints{
		raw: raw,
		countRunes: s.Builtin == asn1.BuiltinUTF8String ||
			s.Builtin == asn1.BuiltinUniversalString ||
			s.Builtin == asn1.BuiltinBMPString,
		namedBits: s.Builtin == asn1.BuiltinBitString && len(s.NamedNumbers) > 0,
		maxSize:   math.MaxInt,
	}
	if closedEnum {
		vals := make([]int64, len(s.NamedNumbers))
		for i, nn := range s.NamedNumbers {
			vals[i] = nn.Value
		}
		slices.Sort(vals)
		cc.enumValues = slices.Compact(vals)
	}
	if raw == nil {
		return cc
	}

	cc.value = compileIntRange(raw.EffectiveValue())
	effSize := raw.EffectiveSize()
	if effSize.Lower != nil {
		cc.minSize = int(toBigInt(effSize.Lower).Int64())
	}
	if effSize.Upper != nil {
		cc.maxSize = int(toBigInt(effSize.Upper).Int64())
	}
	if raw.Alphabet != "" {
		for _, r := range raw.Alphabet {
			if r < 128 {
				cc.asciiAlphabet[r>>6] |= 1 << (r & 63)
			} else {
				if cc.nonASCII == nil {
					cc.nonASCII = make(map[rune]struct{})
				}
				cc.nonASCII[r] = struct{}{}
			}
		}
	}
	cc.mantissa = compileIntRange(raw.Mantissa)
	cc.exponent = compileIntRange(raw.Exponent)
	return cc
}

// validateValue checks val of the Go type t against cc's compiled constraints.
func (cc *compiledConstraints) validateValue(val Value, t reflect.Type) error {
	switch val.Kind() {
	case KindInt64, KindUint64, KindBigInt:
		if !cc.value.isZero() {
			return cc.validateInt(val)
		}
		if len(cc.enumValues) > 0 {
			return cc.validateEnum(val)
		}
	case KindBytes:
		return cc.validateSize(len(val.Bytes()))
	case KindString:
		if cc.minSize > 0 || cc.maxSize < math.MaxInt {
			n := len(val.Str())
			if cc.countRunes {
				n = utf8.RuneCountInString(val.Str())
			}
			if err := cc.validateSize(n); err != nil {
				return err
			}
		}
		if cc.asciiAlphabet != [2]uint64{} || len(cc.nonASCII) > 0 {
			return cc.validateAlphabet(val.Str())
		}
	case KindBitString:
		if cc.minSize > 0 || cc.maxSize < math.MaxInt {
			return cc.validateBitStringSize(val)
		}
	case KindFloat64, KindBigFloat:
		return cc.validateReal(val, 0, realBitSize(t))
	}
	return nil
}

// validateInt checks an INTEGER scalar value against cc.value.
func (cc *compiledConstraints) validateInt(val Value) error {
	switch val.Kind() {
	case KindInt64:
		n := val.Int64()
		if !cc.value.contains(n) {
			return fmt.Errorf("INTEGER value %d out of bounds", n)
		}
	case KindUint64:
		u := val.Uint64()
		if !cc.value.contains(u) {
			return fmt.Errorf("INTEGER value %d out of bounds", u)
		}
	case KindBigInt:
		bi := val.BigInt()
		if !cc.value.containsBigInt(bi) {
			return fmt.Errorf("INTEGER value %s out of bounds", bi)
		}
	}
	return nil
}

// validateEnum checks an ENUMERATED scalar value against cc.enumValues.
func (cc *compiledConstraints) validateEnum(val Value) error {
	var i64 int64
	switch val.Kind() {
	case KindInt64:
		i64 = val.Int64()
	case KindUint64:
		u := val.Uint64()
		if u > math.MaxInt64 {
			return fmt.Errorf("ENUMERATED value %d is not defined", u)
		}
		i64 = int64(u)
	case KindBigInt:
		bi := val.BigInt()
		if !bi.IsInt64() {
			return fmt.Errorf("ENUMERATED value %s is not defined", bi)
		}
		i64 = bi.Int64()
	default:
		return nil
	}
	if _, ok := slices.BinarySearch(cc.enumValues, i64); !ok {
		return fmt.Errorf("ENUMERATED value %d is not defined", i64)
	}
	return nil
}

// validateSize checks that n is within cc's size bounds.
func (cc *compiledConstraints) validateSize(n int) error {
	if n < cc.minSize {
		return fmt.Errorf("size %d is below minimum %d", n, cc.minSize)
	}
	return cc.validateMaxSize(n)
}

// validateMaxSize checks that n does not exceed cc's upper size bound.
func (cc *compiledConstraints) validateMaxSize(n int) error {
	if n > cc.maxSize {
		return fmt.Errorf("size %d exceeds maximum %d", n, cc.maxSize)
	}
	return nil
}

// validateBitStringSize checks the length of a BIT STRING scalar value against
// cc's size bounds.
func (cc *compiledConstraints) validateBitStringSize(val Value) error {
	if cc.namedBits {
		// Trailing zero bits are insignificant for named bits (Rec. ITU-T
		// X.680, section 22.7).
		if u, _, ok := val.BitStringUint(); ok {
			return cc.validateMaxSize(bits.Len64(u))
		}
		return cc.validateMaxSize(val.BitString().Trim().BitLength)
	}
	return cc.validateSize(val.BitStringLen())
}

// validateAlphabet checks that every rune in s belongs to cc's permitted
// alphabet.
func (cc *compiledConstraints) validateAlphabet(s string) error {
	for _, r := range s {
		if r < 128 {
			if cc.asciiAlphabet[r>>6]&(1<<(r&63)) == 0 {
				return fmt.Errorf("character %q is not in permitted alphabet", r)
			}
			continue
		}
		if _, ok := cc.nonASCII[r]; !ok {
			return fmt.Errorf("character %q is not in permitted alphabet", r)
		}
	}
	return nil
}

// validateReal checks a REAL scalar value against cc's base, mantissa, and
// exponent bounds in the effective base.
func (cc *compiledConstraints) validateReal(val Value, wireBase, bitSize int) error {
	var base int
	if cc.raw != nil {
		base = cc.raw.Base
	}
	if base != 0 && wireBase != 0 && wireBase != base {
		return fmt.Errorf("REAL base %d does not match constrained base %d", wireBase, base)
	}
	if cc.mantissa.isZero() && cc.exponent.isZero() {
		return nil
	}
	if wireBase != 0 {
		base = wireBase
	} else if base == 0 {
		base = 2
	}
	switch val.Kind() {
	case KindFloat64:
		f := val.Float64()
		if f == 0 || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil
		}
		var neg bool
		var mant uint64
		var exp int64
		if base == 10 {
			neg, mant, exp = decomposeFloat64Dec(f, bitSize)
		} else {
			neg, mant, exp = decomposeFloat64Bin(f)
		}
		if cc.realBoundsFit64() {
			// fast path validation without allocations
			return cc.validateRealUint(neg, mant, exp, base)
		}
		m := new(big.Int).SetUint64(mant)
		if neg {
			m.Neg(m)
		}
		return cc.validateRealBig(m, big.NewInt(exp), base)
	case KindBigFloat:
		bf := val.BigFloat()
		if bf.Sign() == 0 || bf.IsInf() {
			return nil
		}
		var mant *big.Int
		var exp int64
		if base == 10 {
			mant, exp = decomposeBigFloatDec(bf)
		} else {
			mant, exp = decomposeBigFloatBin(bf)
		}
		return cc.validateRealBig(mant, big.NewInt(exp), base)
	}
	return nil
}

// realBoundsFit64 reports whether cc's exponent bounds fit in int32 and its
// mantissa bounds fit in int64.
func (cc *compiledConstraints) realBoundsFit64() bool {
	return (cc.exponent.lower == nil || (cc.exponent.lower.IsInt64() && cc.exponent.i64Lower >= math.MinInt32 && cc.exponent.i64Lower <= math.MaxInt32)) &&
		(cc.exponent.upper == nil || (cc.exponent.upper.IsInt64() && cc.exponent.i64Upper >= math.MinInt32 && cc.exponent.i64Upper <= math.MaxInt32)) &&
		(cc.mantissa.lower == nil || cc.mantissa.lower.IsInt64()) &&
		(cc.mantissa.upper == nil || cc.mantissa.upper.IsInt64())
}

// decomposeFloat64Bin returns the exact canonical (neg, mantissa, exponent) of
// a finite non-zero float64 in base 2, with mantissa odd.
func decomposeFloat64Bin(f float64) (neg bool, mant uint64, exp int64) {
	frac, e := math.Frexp(math.Abs(f))
	mant = uint64(math.Ldexp(frac, 53))
	tz := bits.TrailingZeros64(mant)
	return f < 0, mant >> tz, int64(e - 53 + tz)
}

// parseDecimalScientific parses a finite non-zero decimal number in Go 'e'
// format (as produced by [strconv.AppendFloat] or [big.Float.Append]) into its
// sign, normalized integer mantissa digits (with no leading or trailing zeros),
// and base-10 exponent. It compacts digits in place within raw.
func parseDecimalScientific(raw []byte) (neg bool, digits []byte, exp int64) {
	i := 0
	switch raw[i] {
	case '-':
		neg = true
		i++
	case '+':
		i++
	}
	w := 0
	var fracDigits int64
	seenDot := false
	for ; i < len(raw) && raw[i] != 'e' && raw[i] != 'E'; i++ {
		if raw[i] == '.' {
			seenDot = true
			continue
		}
		if w == 0 && raw[i] == '0' {
			if seenDot {
				fracDigits++
			}
			continue
		}
		raw[w] = raw[i]
		w++
		if seenDot {
			fracDigits++
		}
	}
	if i < len(raw) {
		i++
		expNeg := false
		if i < len(raw) && (raw[i] == '-' || raw[i] == '+') {
			expNeg = raw[i] == '-'
			i++
		}
		for ; i < len(raw); i++ {
			exp = exp*10 + int64(raw[i]-'0')
		}
		if expNeg {
			exp = -exp
		}
	}
	exp -= fracDigits
	for w > 1 && raw[w-1] == '0' {
		w--
		exp++
	}
	return neg, raw[:w], exp
}

// decomposeFloat64Dec returns the canonical shortest decimal representation
// (neg, mantissa, exponent) of a finite non-zero float64, with mantissa not
// divisible by 10.
func decomposeFloat64Dec(f float64, bitSize int) (neg bool, mant uint64, exp int64) {
	if bitSize != 32 {
		bitSize = 64
	}
	var buf [32]byte
	neg, digits, exp := parseDecimalScientific(strconv.AppendFloat(buf[:0], f, 'e', -1, bitSize))
	for _, d := range digits {
		mant = mant*10 + uint64(d-'0')
	}
	return neg, mant, exp
}

// decomposeBigFloatBin returns the exact canonical (mantissa, exponent) of a
// finite non-zero *big.Float in base 2, with mantissa odd.
func decomposeBigFloatBin(bf *big.Float) (m *big.Int, exp int64) {
	var mant big.Float
	e := bf.MantExp(&mant)
	prec := int(bf.MinPrec())
	mant.SetMantExp(&mant, prec)
	m, _ = mant.Int(nil)
	return m, int64(e - prec)
}

// decomposeBigFloatDec returns the canonical decimal (mantissa, exponent) of a
// finite non-zero *big.Float, with mantissa not divisible by 10.
func decomposeBigFloatDec(bf *big.Float) (m *big.Int, exp int64) {
	var buf [64]byte
	neg, digits, exp := parseDecimalScientific(bf.Append(buf[:0], 'e', -1))
	m, _ = new(big.Int).SetString(string(digits), 10)
	if neg {
		m.Neg(m)
	}
	return m, exp
}

var (
	bigOne = big.NewInt(1)
	bigTen = big.NewInt(10)

	pow10Uint64 = [...]uint64{
		1,
		10,
		100,
		1_000,
		10_000,
		100_000,
		1_000_000,
		10_000_000,
		100_000_000,
		1_000_000_000,
		10_000_000_000,
		100_000_000_000,
		1_000_000_000_000,
		10_000_000_000_000,
		100_000_000_000_000,
		1_000_000_000_000_000,
		10_000_000_000_000_000,
		100_000_000_000_000_000,
		1_000_000_000_000_000_000,
		10_000_000_000_000_000_000,
	}
)

// validateRealUint validates a canonical non-zero REAL (neg, u, exp) in base (2
// or 10) without allocating. cc.realBoundsFit64() must hold.
func (cc *compiledConstraints) validateRealUint(neg bool, u uint64, exp int64, base int) error {
	if exp < cc.exponent.i64Lower {
		return fmt.Errorf("REAL exponent %d is below minimum", exp)
	}
	if cc.mantissa.isZero() {
		return nil
	}
	var minShift int64
	if exp > cc.exponent.i64Upper {
		minShift = exp - cc.exponent.i64Upper
	}
	maxShift := int64(math.MaxInt64)
	if cc.exponent.lower != nil {
		maxShift = exp - cc.exponent.i64Lower
	}

	near, far, hasFar := cc.mantissaBoundsUint(neg)
	if hasFar && far == 0 {
		return errors.New("REAL mantissa out of bounds")
	}

	// Smallest shift >= 0 with u * base^shift >= near.
	var nearShift int64
	if near > u {
		if base == 2 {
			s := bits.Len64(near) - bits.Len64(u)
			if u<<s < near {
				s++
			}
			nearShift = int64(s)
		} else {
			q := (near-1)/u + 1
			idx, _ := slices.BinarySearch(pow10Uint64[:], q)
			nearShift = int64(idx)
		}
	}

	shift := max(minShift, nearShift)
	if shift > maxShift {
		return errors.New("REAL value cannot satisfy mantissa and exponent constraints")
	}
	if !hasFar {
		return nil
	}
	if base == 2 {
		s := int64(bits.Len64(far) - bits.Len64(u))
		if shift > s || (shift == s && u<<shift > far) {
			return errors.New("REAL mantissa out of bounds")
		}
		return nil
	}
	if shift >= int64(len(pow10Uint64)) || u > far/pow10Uint64[shift] {
		return errors.New("REAL mantissa out of bounds")
	}
	return nil
}

// mantissaBoundsUint returns the sign-normalized positive bounds [near, far] on
// |m| * base^k. cc.realBoundsFit64() must hold. near is 0 when the near bound
// is absent or non-positive. hasFar is true when a far bound exists; far == 0
// with hasFar means no positive magnitude can satisfy the far bound.
func (cc *compiledConstraints) mantissaBoundsUint(neg bool) (near, far uint64, hasFar bool) {
	nearBig, farBig := cc.mantissa.lower, cc.mantissa.upper
	sign := 1
	if neg {
		nearBig, farBig = farBig, nearBig
		sign = -1
	}
	if nearBig != nil && nearBig.Sign() == sign {
		near = uint64(nearBig.Int64() * int64(sign))
	}
	switch {
	case farBig == nil:
	case farBig.Sign() != sign:
		return near, 0, true
	default:
		far, hasFar = uint64(farBig.Int64()*int64(sign)), true
	}
	return near, far, hasFar
}

// validateRealBig validates a canonical non-zero REAL (m, exp) in base (2 or 10).
func (cc *compiledConstraints) validateRealBig(m, exp *big.Int, base int) error {
	if cc.exponent.lower != nil && exp.Cmp(cc.exponent.lower) < 0 {
		return fmt.Errorf("REAL exponent %s is below minimum", exp)
	}
	if cc.mantissa.isZero() {
		return nil
	}

	var minShift int64
	maxShift := int64(math.MaxInt64)
	if cc.exponent.lower != nil {
		if diff := new(big.Int).Sub(exp, cc.exponent.lower); diff.IsInt64() {
			maxShift = diff.Int64()
		}
	}
	if cc.exponent.upper != nil && exp.Cmp(cc.exponent.upper) > 0 {
		diff := new(big.Int).Sub(exp, cc.exponent.upper)
		if !diff.IsInt64() {
			return errors.New("REAL exponent exceeds maximum")
		}
		minShift = diff.Int64()
	}

	a := new(big.Int).Abs(m)
	near, far := cc.mantissa.lower, cc.mantissa.upper
	if m.Sign() < 0 {
		near, far = nil, nil
		if cc.mantissa.upper != nil {
			near = new(big.Int).Neg(cc.mantissa.upper)
		}
		if cc.mantissa.lower != nil {
			far = new(big.Int).Neg(cc.mantissa.lower)
		}
	}
	if far != nil && far.Sign() <= 0 {
		return errors.New("REAL mantissa out of bounds")
	}

	// Smallest shift >= 0 with a * base^shift >= near.
	var nearShift int64
	if near != nil && near.Cmp(a) > 0 {
		if base == 2 {
			s := near.BitLen() - a.BitLen()
			if new(big.Int).Lsh(a, uint(s)).Cmp(near) < 0 {
				s++
			}
			nearShift = int64(s)
		} else {
			q := new(big.Int).Sub(near, bigOne)
			q.Quo(q, a)
			q.Add(q, bigOne)
			nearShift = ceilLog10Big(q)
		}
	}

	shift := max(minShift, nearShift)
	if shift > maxShift {
		return errors.New("REAL value cannot satisfy mantissa and exponent constraints")
	}
	if far == nil {
		return nil
	}
	if base == 2 {
		s := int64(far.BitLen() - a.BitLen())
		if shift > s || (shift == s && new(big.Int).Lsh(a, uint(shift)).Cmp(far) > 0) {
			return errors.New("REAL mantissa out of bounds")
		}
		return nil
	}
	if exceedsDecAfterShift(a.BitLen(), shift, far.BitLen()) {
		return errors.New("REAL mantissa out of bounds")
	}
	if shift == 0 {
		if a.Cmp(far) > 0 {
			return errors.New("REAL mantissa out of bounds")
		}
		return nil
	}
	pow := new(big.Int).Exp(bigTen, big.NewInt(shift), nil)
	if new(big.Int).Mul(a, pow).Cmp(far) > 0 {
		return errors.New("REAL mantissa out of bounds")
	}
	return nil
}

// ceilLog10Big returns the smallest integer k >= 0 with 10^k >= q for q >= 1.
func ceilLog10Big(q *big.Int) int64 {
	ds := q.String()
	if ds[0] == '1' {
		allZero := true
		for i := 1; i < len(ds); i++ {
			if ds[i] != '0' {
				allZero = false
				break
			}
		}
		if allZero {
			return int64(len(ds) - 1)
		}
	}
	return int64(len(ds))
}

// exceedsDecAfterShift reports whether |a| * 10^k is strictly greater than any
// integer with limitBits bits.
func exceedsDecAfterShift(aBits int, k int64, limitBits int) bool {
	// 10^k >= 8^k = 2^(3k).
	avail := int64(limitBits) - int64(aBits-1)
	if avail <= 0 {
		return true
	}
	return k >= (avail+2)/3
}

// intRange stores parsed integer bounds with precomputed int64 and uint64
// intersections for zero-allocation runtime checks. An empty intersection is
// represented with lower > upper (lower = 1, upper = 0).
type intRange struct {
	lower, upper *big.Int

	i64Lower, i64Upper int64  // same as lower and upper if representable as int64
	u64Lower, u64Upper uint64 // same as lower and upper if representable as uint64
}

// isZero reports whether both bounds of r are absent.
func (r intRange) isZero() bool {
	return r.lower == nil && r.upper == nil
}

// contains reports whether n lies within r.
func (r intRange) contains[T ~int | ~int8 | ~int16 | ~int32 | ~int64 |
	~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr](n T) bool {
	if ^T(0) < 0 {
		v := int64(n)
		return v >= r.i64Lower && v <= r.i64Upper
	}
	v := uint64(n)
	return v >= r.u64Lower && v <= r.u64Upper
}

// containsBigInt reports whether bi lies within r.
func (r intRange) containsBigInt(bi *big.Int) bool {
	return (r.lower == nil || bi.Cmp(r.lower) >= 0) && (r.upper == nil || bi.Cmp(r.upper) <= 0)
}

// compileIntRange converts validated bounds b into an intRange.
func compileIntRange(b asn1.Bounds) intRange {
	lo := toBigInt(b.Lower)
	hi := toBigInt(b.Upper)
	r := intRange{lower: lo, upper: hi}
	r.i64Lower, r.i64Upper = clampInt64(lo, hi)
	r.u64Lower, r.u64Upper = clampUint64(lo, hi)
	return r
}

// clampInt64 intersects [lo, hi] with [math.MinInt64, math.MaxInt64], returning
// (1, 0) when empty.
func clampInt64(lo, hi *big.Int) (int64, int64) {
	lower, upper := int64(math.MinInt64), int64(math.MaxInt64)
	switch {
	case lo == nil:
	case lo.IsInt64():
		lower = lo.Int64()
	case lo.Sign() > 0:
		return 1, 0
	}
	switch {
	case hi == nil:
	case hi.IsInt64():
		upper = hi.Int64()
	case hi.Sign() < 0:
		return 1, 0
	}
	return lower, upper
}

// clampUint64 intersects [lo, hi] with [0, math.MaxUint64], returning (1, 0)
// when empty.
func clampUint64(lo, hi *big.Int) (uint64, uint64) {
	lower, upper := uint64(0), uint64(math.MaxUint64)
	switch {
	case lo == nil || lo.Sign() <= 0:
	case lo.IsUint64():
		lower = lo.Uint64()
	default:
		return 1, 0
	}
	switch {
	case hi == nil:
	case hi.IsUint64():
		upper = hi.Uint64()
	case hi.Sign() < 0:
		return 1, 0
	}
	return lower, upper
}

// toBigInt converts a validated bound value into a fresh *big.Int, or nil for
// nil.
func toBigInt(v any) *big.Int {
	if v == nil {
		return nil
	}
	if x, ok := v.(*big.Int); ok {
		return new(big.Int).Set(x)
	}
	rv := reflect.ValueOf(v)
	switch {
	case rv.CanInt():
		return big.NewInt(rv.Int())
	case rv.CanUint():
		return new(big.Int).SetUint64(rv.Uint())
	default:
		panic(fmt.Sprintf("binding: unsupported integer type %T", v))
	}
}
