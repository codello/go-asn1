// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"strings"
)

var maxIntBig = big.NewInt(math.MaxInt)

// Bounds specifies lower and upper integer bounds. A nil bound means unbounded
// (MIN or MAX). Each non-nil bound must be an integer type (except uintptr) or
// a non-nil *big.Int.
type Bounds struct {
	Lower any
	Upper any
}

// IsZero reports whether both bounds are absent.
func (b Bounds) IsZero() bool {
	return b.Lower == nil && b.Upper == nil
}

// clone returns a copy of b with any *big.Int bounds cloned.
func (b Bounds) clone() Bounds {
	if x, ok := b.Lower.(*big.Int); ok && x != nil {
		b.Lower = new(big.Int).Set(x)
	}
	if x, ok := b.Upper.(*big.Int); ok && x != nil {
		b.Upper = new(big.Int).Set(x)
	}
	return b
}

// Constraints holds the effective ASN.1 constraints visible to encoding rules
// and validation.
//
// Value and Size hold the bounds of the constraint. When Extensible is true,
// Value and Size hold the extension root bounds, and
// [Constraints.EffectiveValue] and [Constraints.EffectiveSize] return any
// non-extensible bounds inherited from an enclosing constraint in serial
// application.
//
// Constraints does not model the entirety of ASN.1 constraints. For extended
// validation needs, see [Validator].
type Constraints struct {
	Value      Bounds // value bounds (INTEGER) or extension root when Extensible is true
	Size       Bounds // size bounds (strings, SEQUENCE OF, SET OF) or extension root when Extensible is true
	Extensible bool   // Value or Size constraint is extensible

	Alphabet string // permitted characters (restricted character strings)

	Mantissa Bounds // REAL mantissa bounds
	Base     int    // REAL base: 0 (any), 2, or 10
	Exponent Bounds // REAL exponent bounds

	valueLimit Bounds // non-extensible value bounds from an enclosing constraint
	sizeLimit  Bounds // non-extensible size bounds from an enclosing constraint

	_ struct{} // prevent unkeyed literals
}

// EffectiveValue returns the non-extensible value bounds that apply to all
// values, including extension additions.
func (c Constraints) EffectiveValue() Bounds {
	if c.Extensible {
		return c.valueLimit
	}
	return c.Value
}

// EffectiveSize returns the non-extensible size bounds that apply to all
// values, including extension additions.
func (c Constraints) EffectiveSize() Bounds {
	if c.Extensible {
		return c.sizeLimit
	}
	return c.Size
}

// Merge returns the result of applying other after c in serial order (Rec.
// ITU-T X.680, sections 50.10 to 50.11 and 52.5; X.691, B.2.3.2; X.696, 8.2.3).
// Serial application removes any extensibility from c.
//
// Merge does not modify c or other. It returns an error if either value is
// invalid or if any intersection is empty.
func (c Constraints) Merge(other Constraints) (Constraints, error) {
	if err := c.validateSelf(); err != nil {
		return Constraints{}, err
	}
	if err := other.validateSelf(); err != nil {
		return Constraints{}, err
	}

	var out Constraints
	var err error
	out.Extensible = other.Extensible
	if out.Value, err = mergeBounds(c.Value, other.Value); err != nil {
		return Constraints{}, fmt.Errorf("value constraint: %w", err)
	}
	if out.Size, err = mergeBounds(c.Size, other.Size); err != nil {
		return Constraints{}, fmt.Errorf("size constraint: %w", err)
	}
	if other.Extensible {
		out.valueLimit, _ = mergeBounds(c.Value, other.EffectiveValue())
		out.sizeLimit, _ = mergeBounds(c.Size, other.EffectiveSize())
	}

	if out.Alphabet, err = mergeAlphabet(c.Alphabet, other.Alphabet); err != nil {
		return Constraints{}, err
	}
	if out.Mantissa, err = mergeBounds(c.Mantissa, other.Mantissa); err != nil {
		return Constraints{}, fmt.Errorf("mantissa constraint: %w", err)
	}
	if out.Exponent, err = mergeBounds(c.Exponent, other.Exponent); err != nil {
		return Constraints{}, fmt.Errorf("exponent constraint: %w", err)
	}
	if c.Base != 0 && other.Base != 0 && c.Base != other.Base {
		return Constraints{}, fmt.Errorf("incompatible REAL bases %d and %d", c.Base, other.Base)
	}
	if other.Base != 0 {
		out.Base = other.Base
	} else {
		out.Base = c.Base
	}
	return out, nil
}

// clone returns a copy of c with any *big.Int bounds cloned.
func (c Constraints) clone() Constraints {
	c.Value = c.Value.clone()
	c.Size = c.Size.clone()
	c.valueLimit = c.valueLimit.clone()
	c.sizeLimit = c.sizeLimit.clone()
	c.Mantissa = c.Mantissa.clone()
	c.Exponent = c.Exponent.clone()
	return c
}

// contains reports whether every value in other is also within b. Both b and
// other must be valid bounds.
func (b Bounds) contains(other Bounds) bool {
	bLo, _ := toBigInt(b.Lower)
	bHi, _ := toBigInt(b.Upper)
	oLo, _ := toBigInt(other.Lower)
	oHi, _ := toBigInt(other.Upper)
	if bLo != nil && (oLo == nil || oLo.Cmp(bLo) < 0) {
		return false
	}
	if bHi != nil && (oHi == nil || oHi.Cmp(bHi) > 0) {
		return false
	}
	return true
}

// Validate checks that c is valid and applies to builtin.
func (c Constraints) Validate(builtin Builtin) error {
	if !builtin.IsValid() {
		return fmt.Errorf("invalid builtin %s", builtin)
	}
	if err := c.validateSelf(); err != nil {
		return err
	}
	isCharString := builtin.IsRestrictedCharString()
	canSize := isCharString || builtin == BuiltinBitString || builtin == BuiltinOctetString ||
		builtin == BuiltinSequenceOf || builtin == BuiltinSetOf
	canValue := builtin == BuiltinInteger

	switch {
	case (!c.Value.IsZero() || (c.Extensible && !c.valueLimit.IsZero())) && !canValue:
		return fmt.Errorf("value constraint is only valid for INTEGER, not %s", builtin)
	case (!c.Size.IsZero() || (c.Extensible && !c.sizeLimit.IsZero())) && !canSize:
		return fmt.Errorf("size constraint is not valid for %s", builtin)
	case c.Extensible && !canValue && !canSize:
		return fmt.Errorf("extensible constraint is not valid for %s", builtin)
	case c.Alphabet != "" && !isCharString:
		return fmt.Errorf("permitted alphabet is only valid for restricted character strings, not %s", builtin)
	case (!c.Mantissa.IsZero() || !c.Exponent.IsZero() || c.Base != 0) && builtin != BuiltinReal:
		return fmt.Errorf("REAL constraint is only valid for REAL, not %s", builtin)
	}
	if c.Alphabet != "" && !validAlphabetFor(builtin, c.Alphabet) {
		return fmt.Errorf("permitted alphabet contains invalid characters for %s", builtin)
	}
	return nil
}

// validateSelf checks that all fields of c are internally valid without
// checking compatibility with a specific Builtin.
func (c Constraints) validateSelf() error {
	if err := c.Value.validate(); err != nil {
		return fmt.Errorf("value constraint: %w", err)
	}
	if err := c.Size.validateSize(); err != nil {
		return fmt.Errorf("size constraint: %w", err)
	}
	if c.Extensible {
		if err := c.valueLimit.validate(); err != nil {
			return fmt.Errorf("value constraint: %w", err)
		}
		if err := c.sizeLimit.validateSize(); err != nil {
			return fmt.Errorf("size constraint: %w", err)
		}
		if !c.valueLimit.contains(c.Value) {
			return errors.New("value constraint: root bounds are not within effective bounds")
		}
		if !c.sizeLimit.contains(c.Size) {
			return errors.New("size constraint: root bounds are not within effective bounds")
		}
	}
	if err := c.Mantissa.validate(); err != nil {
		return fmt.Errorf("mantissa constraint: %w", err)
	}
	if err := c.Exponent.validate(); err != nil {
		return fmt.Errorf("exponent constraint: %w", err)
	}
	if c.Base != 0 && c.Base != 2 && c.Base != 10 {
		return fmt.Errorf("invalid REAL base %d: must be 0, 2, or 10", c.Base)
	}
	return nil
}

// validAlphabetFor reports if s is a valid alphabet constraint for b.
func validAlphabetFor(b Builtin, s string) bool {
	switch b {
	case BuiltinUTF8String:
		return UTF8String(s).IsValid()
	case BuiltinNumericString:
		return NumericString(s).IsValid()
	case BuiltinPrintableString:
		return PrintableString(s).IsValid()
	case BuiltinIA5String:
		return IA5String(s).IsValid()
	case BuiltinVisibleString:
		return VisibleString(s).IsValid()
	case BuiltinUniversalString:
		return UniversalString(s).IsValid()
	case BuiltinBMPString:
		return BMPString(s).IsValid()
	default:
		return true
	}
}

// validate checks that b holds valid integer bounds with Lower <= Upper.
func (b Bounds) validate() error {
	lo, err := toBigInt(b.Lower)
	if err != nil {
		return fmt.Errorf("lower bound: %w", err)
	}
	hi, err := toBigInt(b.Upper)
	if err != nil {
		return fmt.Errorf("upper bound: %w", err)
	}
	if lo != nil && hi != nil && lo.Cmp(hi) > 0 {
		return fmt.Errorf("lower bound %v exceeds upper bound %v", b.Lower, b.Upper)
	}
	return nil
}

// validateSize checks that b holds valid size bounds in [0, math.MaxInt] with
// Lower <= Upper.
func (b Bounds) validateSize() error {
	if err := b.validate(); err != nil {
		return err
	}
	lo, _ := toBigInt(b.Lower)
	hi, _ := toBigInt(b.Upper)
	if lo != nil && (lo.Sign() < 0 || lo.Cmp(maxIntBig) > 0) {
		return fmt.Errorf("size lower bound %v out of range [0, %d]", b.Lower, math.MaxInt)
	}
	if hi != nil && (hi.Sign() < 0 || hi.Cmp(maxIntBig) > 0) {
		return fmt.Errorf("size upper bound %v out of range [0, %d]", b.Upper, math.MaxInt)
	}
	return nil
}

// mergeBounds returns the intersection of validated bounds a and b, or an error
// if their intersection is empty.
func mergeBounds(a, b Bounds) (Bounds, error) {
	aLo, _ := toBigInt(a.Lower)
	aHi, _ := toBigInt(a.Upper)
	bLo, _ := toBigInt(b.Lower)
	bHi, _ := toBigInt(b.Upper)

	var lo *big.Int
	var loVal any
	switch {
	case aLo == nil:
		lo, loVal = bLo, b.Lower
	case bLo == nil || aLo.Cmp(bLo) >= 0:
		lo, loVal = aLo, a.Lower
	default:
		lo, loVal = bLo, b.Lower
	}

	var hi *big.Int
	var hiVal any
	switch {
	case aHi == nil:
		hi, hiVal = bHi, b.Upper
	case bHi == nil || aHi.Cmp(bHi) <= 0:
		hi, hiVal = aHi, a.Upper
	default:
		hi, hiVal = bHi, b.Upper
	}

	if lo != nil && hi != nil && lo.Cmp(hi) > 0 {
		return Bounds{}, fmt.Errorf("empty bounds intersection [%v..%v]", loVal, hiVal)
	}
	return Bounds{Lower: loVal, Upper: hiVal}.clone(), nil
}

// mergeAlphabet returns the deduplicated intersection of permitted alphabets a
// and b, preserving the rune order of a. An empty string means unconstrained.
func mergeAlphabet(a, b string) (string, error) {
	if a == "" {
		return b, nil
	}
	if b == "" {
		return a, nil
	}
	var sb strings.Builder
	seen := make(map[rune]bool, len(a))
	for _, r := range a {
		if seen[r] {
			continue
		}
		seen[r] = true
		if strings.ContainsRune(b, r) {
			sb.WriteRune(r)
		}
	}
	if sb.Len() == 0 {
		return "", errors.New("empty permitted alphabet intersection")
	}
	return sb.String(), nil
}

// toBigInt converts nil, a Go integer, or a non-nil *big.Int into a *big.Int.
// It returns (nil, nil) for nil.
func toBigInt(v any) (*big.Int, error) {
	if v == nil {
		return nil, nil //nolint:nilnil // nil represents an absent value
	}
	if x, ok := v.(*big.Int); ok {
		if x == nil {
			return nil, errors.New("nil *big.Int")
		}
		return x, nil
	}
	rv := reflect.ValueOf(v)
	switch {
	case rv.Kind() == reflect.Uintptr:
		return nil, fmt.Errorf("unsupported integer type %T", v)
	case rv.CanInt():
		return big.NewInt(rv.Int()), nil
	case rv.CanUint():
		return new(big.Int).SetUint64(rv.Uint()), nil
	default:
		return nil, fmt.Errorf("unsupported integer type %T", v)
	}
}
