package binding_test

import (
	"errors"
	"math"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
)

type validatorValue int

func (v validatorValue) ASN1Validate() error {
	if v < 0 {
		return errors.New("negative")
	}
	return nil
}

type validatorPtr struct{ N int }

func (v *validatorPtr) ASN1Validate() error {
	if v.N == 0 {
		return errors.New("zero")
	}
	return nil
}

type valuerValidator int

func (v *valuerValidator) ASN1Validate() error {
	if *v == 13 {
		return errors.New("unlucky")
	}
	return nil
}
func (v *valuerValidator) ASN1Value() (any, error) { return int(*v), nil }
func (v *valuerValidator) SetASN1Value(decode func(any) error) error {
	var n int
	if err := decode(&n); err != nil {
		return err
	}
	*v = valuerValidator(n)
	return nil
}

type valueCase struct {
	val     binding.Value
	wantErr bool
}

func runValidateValueCases(t *testing.T, b binding.Binding[struct{}], cases map[string]valueCase) {
	t.Helper()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := b.ValidateValue(tc.val)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidateValue() error = %v, wantErr %t", err, tc.wantErr)
			}
		})
	}
}

func TestBinding_ConstraintsAccessors(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	tests := map[string]struct {
		b        binding.Binding[struct{}]
		wantNil  bool
		wantBase int
	}{
		"UnconstrainedInt": {
			b:       mustBind[int](t, &cache, nil),
			wantNil: true,
		},
		"ConstrainedInt": {
			b: mustBind[int](t, &cache, &asn1.Schema{
				Builtin:     asn1.BuiltinInteger,
				Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}},
			}),
		},
		"ClosedEnumWithoutDataConstraints": {
			b: mustBind[int](t, &cache, &asn1.Schema{
				Builtin:      asn1.BuiltinEnumerated,
				NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}},
			}),
			wantNil: true,
		},
		"RealBaseUnconstrained": {
			b:        mustBind[float64](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinReal}),
			wantNil:  true,
			wantBase: 0,
		},
		"RealBase2": {
			b: mustBind[float64](t, &cache, &asn1.Schema{
				Builtin:     asn1.BuiltinReal,
				Constraints: &asn1.Constraints{Base: 2},
			}),
			wantBase: 2,
		},
		"RealBase10": {
			b: mustBind[float64](t, &cache, &asn1.Schema{
				Builtin:     asn1.BuiltinReal,
				Constraints: &asn1.Constraints{Base: 10},
			}),
			wantBase: 10,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if gotNil := tt.b.Constraints() == nil; gotNil != tt.wantNil {
				t.Errorf("Constraints() == nil is %t, want %t", gotNil, tt.wantNil)
			}
			if got := tt.b.RealBase(); got != tt.wantBase {
				t.Errorf("RealBase() = %d, want %d", got, tt.wantBase)
			}
		})
	}
}

func TestValidateValue_Integer(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	overMaxUint := new(big.Int).Add(new(big.Int).SetUint64(math.MaxUint64), big.NewInt(1))
	underMinInt := new(big.Int).Sub(big.NewInt(math.MinInt64), big.NewInt(1))
	type namedInt int
	extWithParent, err := (asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}}).Merge(
		asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
	)
	if err != nil {
		t.Fatalf("Merge() error = %v", err)
	}

	tests := map[string]struct {
		c     *asn1.Constraints
		cases map[string]valueCase
	}{
		"NegativeAndPositive": {
			c: &asn1.Constraints{Value: asn1.Bounds{Lower: -10, Upper: 10}},
			cases: map[string]valueCase{
				"Int64Lower":    {val: binding.Int64Value(-10)},
				"Int64Zero":     {val: binding.Int64Value(0)},
				"Int64Upper":    {val: binding.Int64Value(10)},
				"Uint64Zero":    {val: binding.Uint64Value(0)},
				"Uint64Upper":   {val: binding.Uint64Value(10)},
				"BigIntLower":   {val: binding.BigIntValue(big.NewInt(-10))},
				"BigIntUpper":   {val: binding.BigIntValue(big.NewInt(10))},
				"Int64Below":    {val: binding.Int64Value(-11), wantErr: true},
				"Int64Above":    {val: binding.Int64Value(11), wantErr: true},
				"Uint64Above":   {val: binding.Uint64Value(11), wantErr: true},
				"BigIntTooLow":  {val: binding.BigIntValue(underMinInt), wantErr: true},
				"BigIntTooHigh": {val: binding.BigIntValue(overMaxUint), wantErr: true},
			},
		},
		"AllNegative": {
			c: &asn1.Constraints{Value: asn1.Bounds{Lower: -70, Upper: -22}},
			cases: map[string]valueCase{
				"Lower":      {val: binding.Int64Value(-70)},
				"Upper":      {val: binding.Int64Value(-22)},
				"Below":      {val: binding.Int64Value(-71), wantErr: true},
				"Above":      {val: binding.Int64Value(-21), wantErr: true},
				"Uint64Zero": {val: binding.Uint64Value(0), wantErr: true},
			},
		},
		"Uint64Upper": {
			c: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: uint64(math.MaxUint64)}},
			cases: map[string]valueCase{
				"Zero":        {val: binding.Int64Value(0)},
				"MaxUint64":   {val: binding.Uint64Value(math.MaxUint64)},
				"BigMaxUint":  {val: binding.BigIntValue(new(big.Int).SetUint64(math.MaxUint64))},
				"Negative":    {val: binding.Int64Value(-1), wantErr: true},
				"OverMaxUint": {val: binding.BigIntValue(overMaxUint), wantErr: true},
			},
		},
		"HalfBoundedLower": {
			c: &asn1.Constraints{Value: asn1.Bounds{Lower: 5}},
			cases: map[string]valueCase{
				"AtLower":     {val: binding.Int64Value(5)},
				"MaxUint64":   {val: binding.Uint64Value(math.MaxUint64)},
				"OverMaxUint": {val: binding.BigIntValue(overMaxUint)},
				"Below":       {val: binding.Int64Value(4), wantErr: true},
				"UnderMinInt": {val: binding.BigIntValue(underMinInt), wantErr: true},
			},
		},
		"NamedIntBounds": {
			c: &asn1.Constraints{Value: asn1.Bounds{Lower: namedInt(1), Upper: namedInt(5)}},
			cases: map[string]valueCase{
				"InRange": {val: binding.Int64Value(3)},
				"Below":   {val: binding.Int64Value(0), wantErr: true},
				"Above":   {val: binding.Int64Value(6), wantErr: true},
			},
		},
		"ExtensibleUsesEffectiveBounds": {
			c: &extWithParent,
			cases: map[string]valueCase{
				"RootLower": {val: binding.Int64Value(0)},
				"RootUpper": {val: binding.Int64Value(10)},
				"HardUpper": {val: binding.Int64Value(255)},
				"BelowHard": {val: binding.Int64Value(-1), wantErr: true},
				"AboveHard": {val: binding.Int64Value(256), wantErr: true},
			},
		},
		"ExtensibleUnbounded": {
			c: &asn1.Constraints{
				Value:      asn1.Bounds{Lower: 0, Upper: 10},
				Extensible: true,
			},
			cases: map[string]valueCase{
				"InRoot":    {val: binding.Int64Value(5)},
				"Extension": {val: binding.Int64Value(1000)},
				"Negative":  {val: binding.Int64Value(-5)},
			},
		},
		"Unconstrained": {
			c: nil,
			cases: map[string]valueCase{
				"MinInt64":    {val: binding.Int64Value(math.MinInt64)},
				"OverMaxUint": {val: binding.BigIntValue(overMaxUint)},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: tt.c}
			runValidateValueCases(t, mustBind[big.Int](t, &cache, s), tt.cases)
		})
	}
}

func TestValidateValue_Enumerated(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	named := []asn1.NamedNumber{
		{Name: "a", Value: 0},
		{Name: "b", Value: 2},
		{Name: "c", Value: -1},
	}

	tests := map[string]struct {
		schema *asn1.Schema
		cases  map[string]valueCase
	}{
		"Closed": {
			schema: &asn1.Schema{Builtin: asn1.BuiltinEnumerated, NamedNumbers: named},
			cases: map[string]valueCase{
				"Negative":    {val: binding.Int64Value(-1)},
				"Zero":        {val: binding.Int64Value(0)},
				"Positive":    {val: binding.Int64Value(2)},
				"Uint64":      {val: binding.Uint64Value(2)},
				"BigInt":      {val: binding.BigIntValue(big.NewInt(0))},
				"Unlisted":    {val: binding.Int64Value(1), wantErr: true},
				"UnlistedU64": {val: binding.Uint64Value(1), wantErr: true},
				"MaxUint64":   {val: binding.Uint64Value(math.MaxUint64), wantErr: true},
				"HugeBigInt":  {val: binding.BigIntValue(new(big.Int).Lsh(big.NewInt(1), 80)), wantErr: true},
			},
		},
		"Extensible": {
			schema: &asn1.Schema{Builtin: asn1.BuiltinEnumerated, NamedNumbers: named, Extensible: true},
			cases: map[string]valueCase{
				"Listed":   {val: binding.Int64Value(2)},
				"Unlisted": {val: binding.Int64Value(99)},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runValidateValueCases(t, mustBind[int](t, &cache, tt.schema), tt.cases)
		})
	}
}

func TestValidateValue_OctetAndBitString(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	tests := map[string]struct {
		b     binding.Binding[struct{}]
		cases map[string]valueCase
	}{
		"OctetString": {
			b: mustBind[[]byte](t, &cache, &asn1.Schema{
				Builtin:     asn1.BuiltinOctetString,
				Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 4}},
			}),
			cases: map[string]valueCase{
				"BytesMin":   {val: binding.BytesValue([]byte{1, 2})},
				"BytesMax":   {val: binding.BytesValue([]byte{1, 2, 3, 4})},
				"StringMid":  {val: binding.StringValue("abc")},
				"BytesShort": {val: binding.BytesValue([]byte{1}), wantErr: true},
				"BytesLong":  {val: binding.BytesValue([]byte{1, 2, 3, 4, 5}), wantErr: true},
				"StrShort":   {val: binding.StringValue("a"), wantErr: true},
				"StrLong":    {val: binding.StringValue("abcde"), wantErr: true},
			},
		},
		"BitStringPlain": {
			b: mustBind[asn1.BitString](t, &cache, &asn1.Schema{
				Builtin:     asn1.BuiltinBitString,
				Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 3, Upper: 5}},
			}),
			cases: map[string]valueCase{
				"UintMin":   {val: binding.BitStringUintValue(0, 3)},
				"UintMax":   {val: binding.BitStringUintValue(0b101, 5)},
				"BytesMin":  {val: binding.BitStringValue(asn1.BitString{Bytes: []byte{0x00}, BitLength: 3})},
				"BytesMax":  {val: binding.BitStringValue(asn1.BitString{Bytes: []byte{0xF8}, BitLength: 5})},
				"UintShort": {val: binding.BitStringUintValue(0, 2), wantErr: true},
				"UintLong":  {val: binding.BitStringUintValue(0, 6), wantErr: true},
				"ByteShort": {val: binding.BitStringValue(asn1.BitString{Bytes: []byte{0x00}, BitLength: 2}), wantErr: true},
				"ByteLong":  {val: binding.BitStringValue(asn1.BitString{Bytes: []byte{0x00}, BitLength: 6}), wantErr: true},
			},
		},
		"BitStringNamedBits": {
			b: mustBind[asn1.BitString](t, &cache, &asn1.Schema{
				Builtin:      asn1.BuiltinBitString,
				NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 4}},
				Constraints:  &asn1.Constraints{Size: asn1.Bounds{Lower: 4, Upper: 5}},
			}),
			cases: map[string]valueCase{
				// Trailing zero bits are insignificant for named-bit BIT STRINGs.
				"AllZero":       {val: binding.BitStringUintValue(0, 0)},
				"SingleBit":     {val: binding.BitStringUintValue(0b1, 16)},
				"AtMaxBit":      {val: binding.BitStringUintValue(0b10000, 16)},
				"BytesAtMaxBit": {val: binding.BitStringValue(asn1.BitString{Bytes: []byte{0x08, 0x00}, BitLength: 16})},
				"UintPastMax":   {val: binding.BitStringUintValue(0b100000, 16), wantErr: true},
				"BytesPastMax":  {val: binding.BitStringValue(asn1.BitString{Bytes: []byte{0x04}, BitLength: 8}), wantErr: true},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runValidateValueCases(t, tt.b, tt.cases)
		})
	}
}

func TestValidateValue_CharStrings(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	tests := map[string]struct {
		schema *asn1.Schema
		cases  map[string]valueCase
	}{
		"UTF8RuneCount": {
			schema: &asn1.Schema{
				Builtin:     asn1.BuiltinUTF8String,
				Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 3}},
			},
			cases: map[string]valueCase{
				"TwoRunesFourBytes":  {val: binding.StringValue("éé")},
				"ThreeRunesSixBytes": {val: binding.StringValue("ééé")},
				"OneRuneTooShort":    {val: binding.StringValue("é"), wantErr: true},
				"FourRunesTooLong":   {val: binding.StringValue("éééé"), wantErr: true},
			},
		},
		"ASCIIAlphabet": {
			schema: &asn1.Schema{
				Builtin:     asn1.BuiltinIA5String,
				Constraints: &asn1.Constraints{Alphabet: "abc01"},
			},
			cases: map[string]valueCase{
				"Allowed":           {val: binding.StringValue("ab01c")},
				"Empty":             {val: binding.StringValue("")},
				"DisallowedASCII":   {val: binding.StringValue("abd"), wantErr: true},
				"DisallowedUnicode": {val: binding.StringValue("aé"), wantErr: true},
			},
		},
		"UnicodeAlphabet": {
			schema: &asn1.Schema{
				Builtin:     asn1.BuiltinUTF8String,
				Constraints: &asn1.Constraints{Alphabet: "aéβ"},
			},
			cases: map[string]valueCase{
				"Allowed":           {val: binding.StringValue("éaβ")},
				"DisallowedUnicode": {val: binding.StringValue("aγ"), wantErr: true},
			},
		},
		"GraphicStringByteCount": {
			schema: &asn1.Schema{
				Builtin:     asn1.BuiltinGraphicString,
				Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 2}},
			},
			cases: map[string]valueCase{
				// Raw octets "\xc3\xa9" have length 2, not UTF-8 rune count 1.
				"TwoRawOctets": {val: binding.StringValue("\xc3\xa9")},
				"OneOctet":     {val: binding.StringValue("\xc3"), wantErr: true},
				"ThreeOctets":  {val: binding.StringValue("abc"), wantErr: true},
			},
		},
		"TeletexStringByteCount": {
			schema: &asn1.Schema{
				Builtin:     asn1.BuiltinTeletexString,
				Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 2}},
			},
			cases: map[string]valueCase{
				"TwoRawOctets": {val: binding.StringValue("\xc3\xa9")},
				"ThreeOctets":  {val: binding.StringValue("abc"), wantErr: true},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runValidateValueCases(t, mustBind[string](t, &cache, tt.schema), tt.cases)
		})
	}
}

func TestValidateValue_Real(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	bigExact := new(big.Float).SetPrec(64).SetFloat64(math.MaxFloat32)
	bigTooLarge := new(big.Float).SetPrec(64).SetFloat64(math.MaxFloat64)
	pow10_25 := new(big.Int).Exp(big.NewInt(10), big.NewInt(25), nil)
	pow10_25Plus1 := new(big.Int).Add(pow10_25, big.NewInt(1))
	fivePow10_25 := new(big.Int).Mul(pow10_25, big.NewInt(5))
	pow10_26 := new(big.Int).Exp(big.NewInt(10), big.NewInt(26), nil)

	specials := map[string]valueCase{
		"PosZero":   {val: binding.Float64Value(0)},
		"NegZero":   {val: binding.Float64Value(math.Copysign(0, -1))},
		"PosInf":    {val: binding.Float64Value(math.Inf(1))},
		"NegInf":    {val: binding.Float64Value(math.Inf(-1))},
		"NaN":       {val: binding.Float64Value(math.NaN())},
		"BigZero":   {val: binding.BigFloatValue(new(big.Float))},
		"BigPosInf": {val: binding.BigFloatValue(new(big.Float).SetInf(false))},
		"BigNegInf": {val: binding.BigFloatValue(new(big.Float).SetInf(true))},
	}

	tests := map[string]struct {
		c          *asn1.Constraints
		useFloat32 bool
		cases      map[string]valueCase
	}{
		"Binary32": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -16777215, Upper: 16777215},
				Base:     2,
				Exponent: asn1.Bounds{Lower: -149, Upper: 104},
			},
			cases: map[string]valueCase{
				"One":              {val: binding.Float64Value(1.0)},
				"NegOnePointFive":  {val: binding.Float64Value(-1.5)},
				"SmallestFloat32":  {val: binding.Float64Value(math.SmallestNonzeroFloat32)},
				"MaxFloat32":       {val: binding.Float64Value(math.MaxFloat32)},
				"NegMaxFloat32":    {val: binding.Float64Value(-math.MaxFloat32)},
				"ScaledPowerOfTwo": {val: binding.Float64Value(math.Ldexp(1, 120))},
				"BigFloatMax32":    {val: binding.BigFloatValue(bigExact)},
				"ExpOverMax":       {val: binding.Float64Value(math.Ldexp(1, 128)), wantErr: true},
				"ExpUnderMin":      {val: binding.Float64Value(math.Ldexp(1, -150)), wantErr: true},
				"MaxFloat64":       {val: binding.Float64Value(math.MaxFloat64), wantErr: true},
				"SmallestFloat64":  {val: binding.Float64Value(math.SmallestNonzeroFloat64), wantErr: true},
				"BigFloatMax64":    {val: binding.BigFloatValue(bigTooLarge), wantErr: true},
			},
		},
		"Binary64": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -9007199254740991, Upper: 9007199254740991},
				Base:     2,
				Exponent: asn1.Bounds{Lower: -1074, Upper: 971},
			},
			cases: map[string]valueCase{
				"SmallestFloat64":    {val: binding.Float64Value(math.SmallestNonzeroFloat64)},
				"NegSmallestFloat64": {val: binding.Float64Value(-math.SmallestNonzeroFloat64)},
				"MaxFloat64":         {val: binding.Float64Value(math.MaxFloat64)},
				"NegMaxFloat64":      {val: binding.Float64Value(-math.MaxFloat64)},
			},
		},
		"Decimal10": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -999, Upper: 999},
				Base:     10,
				Exponent: asn1.Bounds{Lower: -2, Upper: 2},
			},
			cases: map[string]valueCase{
				"OnePointTwoFive": {val: binding.Float64Value(1.25)},
				"NegMaxScaled":    {val: binding.Float64Value(-99900)},
				"NinePointNine9":  {val: binding.Float64Value(9.99)},
				"MinPos":          {val: binding.Float64Value(0.01)},
				"BigFloat2_5":     {val: binding.BigFloatValue(new(big.Float).SetPrec(64).SetFloat64(2.5))},
				"ExpTooSmall":     {val: binding.Float64Value(0.001), wantErr: true},
				"TooLarge":        {val: binding.Float64Value(100000), wantErr: true},
				"TooManyDigits":   {val: binding.Float64Value(1.234), wantErr: true},
				"MantissaOver":    {val: binding.Float64Value(1234), wantErr: true},
			},
		},
		"DecimalFloat32Precision": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: 1, Upper: 10},
				Base:     10,
				Exponent: asn1.Bounds{Lower: -2, Upper: 2},
			},
			useFloat32: true,
			cases: map[string]valueCase{
				"Float32PointOne": {val: binding.Float64Value(float64(float32(0.1)))},
			},
		},
		"ScaleUpPositive": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: 4, Upper: 16},
				Base:     2,
				Exponent: asn1.Bounds{Lower: 0, Upper: 2},
			},
			cases: map[string]valueCase{
				"Eight":     {val: binding.Float64Value(8)},
				"SixtyFour": {val: binding.Float64Value(64)},
				"OneTooLow": {val: binding.Float64Value(1), wantErr: true},
				"TooHigh":   {val: binding.Float64Value(128), wantErr: true},
			},
		},
		"ScaleUpNegative": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -10, Upper: -5},
				Base:     2,
				Exponent: asn1.Bounds{Lower: -5, Upper: 0},
			},
			cases: map[string]valueCase{
				"NegOne":      {val: binding.Float64Value(-1)},
				"NegThree":    {val: binding.Float64Value(-3)},
				"ExpTooSmall": {val: binding.Float64Value(-0.125), wantErr: true},
				"TooNegative": {val: binding.Float64Value(-11), wantErr: true},
				"Positive":    {val: binding.Float64Value(1), wantErr: true},
			},
		},
		"DecimalScaleGap": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: 11, Upper: 99},
				Base:     10,
				Exponent: asn1.Bounds{Lower: -5, Upper: 5},
			},
			cases: map[string]valueCase{
				"Three":       {val: binding.Float64Value(3)},
				"PointThree":  {val: binding.Float64Value(0.3)},
				"OnePointOne": {val: binding.Float64Value(1.1)},
				"OneInGap":    {val: binding.Float64Value(1), wantErr: true},
				"NegThree":    {val: binding.Float64Value(-3), wantErr: true},
			},
		},
		"DecimalScaleNeg": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -30, Upper: -11},
				Base:     10,
				Exponent: asn1.Bounds{Lower: -5, Upper: 5},
			},
			cases: map[string]valueCase{
				"NegThree":       {val: binding.Float64Value(-3)},
				"NegOnePoint5":   {val: binding.Float64Value(-1.5)},
				"NegOneInGap":    {val: binding.Float64Value(-1), wantErr: true},
				"NegThreePoint1": {val: binding.Float64Value(-3.1), wantErr: true},
			},
		},
		"DecimalUnboundedUpper": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: 100},
				Base:     10,
				Exponent: asn1.Bounds{Lower: -1},
			},
			cases: map[string]valueCase{
				"Ten": {val: binding.Float64Value(10)},
				"One": {val: binding.Float64Value(1), wantErr: true},
			},
		},
		"BigDecimalExactPow10": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: pow10_25, Upper: pow10_26},
				Base:     10,
				Exponent: asn1.Bounds{Lower: -100, Upper: 100},
			},
			cases: map[string]valueCase{
				"Float64One":  {val: binding.Float64Value(1)},
				"BigFloatOne": {val: binding.BigFloatValue(big.NewFloat(1))},
				"NegOne":      {val: binding.Float64Value(-1), wantErr: true},
			},
		},
		"BigDecimalPow10Plus1Gap": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: pow10_25Plus1, Upper: fivePow10_25},
				Base:     10,
				Exponent: asn1.Bounds{Lower: -100, Upper: 100},
			},
			cases: map[string]valueCase{
				"Float64Three":  {val: binding.Float64Value(3)},
				"BigFloatThree": {val: binding.BigFloatValue(big.NewFloat(3))},
				"Float64One":    {val: binding.Float64Value(1), wantErr: true},
				"BigFloatOne":   {val: binding.BigFloatValue(big.NewFloat(1)), wantErr: true},
			},
		},
		"BigBinaryHugeShift": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: 1, Upper: 100},
				Base:     2,
				Exponent: asn1.Bounds{Lower: -1_000_000, Upper: -999_990},
			},
			cases: map[string]valueCase{
				"Float64One":  {val: binding.Float64Value(1), wantErr: true},
				"BigFloatOne": {val: binding.BigFloatValue(big.NewFloat(1)), wantErr: true},
			},
		},
		"UnconstrainedMantissaLowExponent": {
			c: &asn1.Constraints{
				Base:     2,
				Exponent: asn1.Bounds{Lower: -10, Upper: -5},
			},
			cases: map[string]valueCase{
				"One":         {val: binding.Float64Value(1)},
				"ExpTooSmall": {val: binding.Float64Value(math.Ldexp(1, -11)), wantErr: true},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &asn1.Schema{Builtin: asn1.BuiltinReal, Constraints: tt.c}
			var b binding.Binding[struct{}]
			if tt.useFloat32 {
				b = mustBind[float32](t, &cache, s)
			} else {
				b = mustBind[float64](t, &cache, s)
			}
			t.Run("Specials", func(t *testing.T) {
				t.Parallel()
				runValidateValueCases(t, b, specials)
			})
			runValidateValueCases(t, b, tt.cases)
		})
	}
}

func TestValidateRealValue_WireBase(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	tests := map[string]struct {
		c        *asn1.Constraints
		val      binding.Value
		wireBase int
		wantErr  bool
	}{
		"Unconstrained": {
			c:        nil,
			val:      binding.Float64Value(1.5),
			wireBase: 10,
		},
		"Base2MatchesWire2": {
			c:        &asn1.Constraints{Base: 2},
			val:      binding.Float64Value(1.5),
			wireBase: 2,
		},
		"Base2RejectsWire10": {
			c:        &asn1.Constraints{Base: 2},
			val:      binding.Float64Value(1.5),
			wireBase: 10,
			wantErr:  true,
		},
		"Base10MatchesWire10": {
			c:        &asn1.Constraints{Base: 10},
			val:      binding.Float64Value(1.5),
			wireBase: 10,
		},
		"Base10RejectsWire2": {
			c:        &asn1.Constraints{Base: 10},
			val:      binding.Float64Value(1.5),
			wireBase: 2,
			wantErr:  true,
		},
		"Base2AllowsZeroWireBase": {
			c:        &asn1.Constraints{Base: 2},
			val:      binding.Float64Value(0),
			wireBase: 0,
		},
		// 1.5 is 3*2^-1 (mantissa 3) in binary, 15*10^-1 (mantissa 15) in decimal.
		"AnyBaseUsesWire2": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: 1, Upper: 10},
				Exponent: asn1.Bounds{Lower: -2, Upper: 2},
			},
			val:      binding.Float64Value(1.5),
			wireBase: 2,
		},
		"AnyBaseUsesWire10": {
			c: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: 1, Upper: 10},
				Exponent: asn1.Bounds{Lower: -2, Upper: 2},
			},
			val:      binding.Float64Value(1.5),
			wireBase: 10,
			wantErr:  true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := mustBind[float64](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinReal, Constraints: tt.c})
			err := b.ValidateRealValue(tt.val, tt.wireBase)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRealValue(wireBase=%d) error = %v, wantErr %t", tt.wireBase, err, tt.wantErr)
			}
		})
	}
}

func TestValidateSizeAndMaxSize(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	bounded := &asn1.Schema{
		Builtin:     asn1.BuiltinSequenceOf,
		Elem:        &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
		Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 3}},
	}
	zeroOnly := &asn1.Schema{
		Builtin:     asn1.BuiltinSequenceOf,
		Elem:        &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
		Constraints: &asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 0}},
	}

	tests := map[string]struct {
		schema      *asn1.Schema
		size        int
		wantSizeErr bool
		wantMaxErr  bool
	}{
		"BoundedBelowMin": {schema: bounded, size: 0, wantSizeErr: true, wantMaxErr: false},
		"BoundedAtMin":    {schema: bounded, size: 1},
		"BoundedAtMax":    {schema: bounded, size: 3},
		"BoundedAboveMax": {schema: bounded, size: 4, wantSizeErr: true, wantMaxErr: true},
		"ZeroOnlyZero":    {schema: zeroOnly, size: 0},
		"ZeroOnlyOne":     {schema: zeroOnly, size: 1, wantSizeErr: true, wantMaxErr: true},
		"Unconstrained":   {schema: nil, size: 1000},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := mustBind[[]int](t, &cache, tt.schema)
			if err := b.ValidateSize(tt.size); (err != nil) != tt.wantSizeErr {
				t.Errorf("ValidateSize(%d) error = %v, wantErr %t", tt.size, err, tt.wantSizeErr)
			}
			if err := b.ValidateMaxSize(tt.size); (err != nil) != tt.wantMaxErr {
				t.Errorf("ValidateMaxSize(%d) error = %v, wantErr %t", tt.size, err, tt.wantMaxErr)
			}
		})
	}
}

func TestBinding_WithOptions(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	constrained := &asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}},
	}
	unconstrained := &asn1.Schema{Builtin: asn1.BuiltinInteger}

	tests := map[string]struct {
		schema  *asn1.Schema
		opts    options.TypeOptions
		wantErr bool
		cases   map[string]valueCase
	}{
		"NarrowValid": {
			schema: constrained,
			opts:   options.NewTypeOptions(asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 50}})),
			cases: map[string]valueCase{
				"InRange": {val: binding.Int64Value(25)},
				"Below":   {val: binding.Int64Value(5), wantErr: true},
				"Above":   {val: binding.Int64Value(75), wantErr: true},
			},
		},
		"NoConstraintsUnchanged": {
			schema: constrained,
			opts:   options.TypeOptions{},
			cases: map[string]valueCase{
				"InRange": {val: binding.Int64Value(50)},
				"Above":   {val: binding.Int64Value(101), wantErr: true},
			},
		},
		"MergeMultipleOptions": {
			schema: unconstrained,
			opts: options.NewTypeOptions(
				asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 20}}),
				asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 30}}),
			),
			cases: map[string]valueCase{
				"InRange": {val: binding.Int64Value(15)},
				"Below":   {val: binding.Int64Value(5), wantErr: true},
				"Above":   {val: binding.Int64Value(25), wantErr: true},
			},
		},
		"DisjointMultipleOptions": {
			schema: unconstrained,
			opts: options.NewTypeOptions(
				asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}}),
				asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 20, Upper: 30}}),
			),
			wantErr: true,
		},
		"DisjointError": {
			schema:  constrained,
			opts:    options.NewTypeOptions(asn1.WithConstraints(asn1.Constraints{Value: asn1.Bounds{Lower: 200, Upper: 300}})),
			wantErr: true,
		},
		"WrongBuiltin": {
			schema:  unconstrained,
			opts:    options.NewTypeOptions(asn1.WithConstraints(asn1.Constraints{Size: asn1.Bounds{Lower: 1, Upper: 5}})),
			wantErr: true,
		},
		"InvalidOnUnconstrained": {
			schema:  unconstrained,
			opts:    options.TypeOptions{Constraints: asn1.Constraints{Base: 8}},
			wantErr: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := mustBind[int](t, &cache, tt.schema)
			narrow, err := b.WithOptions(tt.opts)
			if (err != nil) != tt.wantErr {
				t.Fatalf("WithOptions() error = %v, wantErr %t", err, tt.wantErr)
			}
			if tt.wantErr {
				if !strings.HasPrefix(err.Error(), "asn1: invalid options:") {
					t.Errorf("WithOptions() error = %q, want prefix %q", err.Error(), "asn1: invalid options:")
				}
				return
			}
			runValidateValueCases(t, narrow, tt.cases)
		})
	}
}

func TestBinding_ConstraintPropagation(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	type S struct {
		A any
		V valuerValidator
	}
	baseSchema := &asn1.Schema{
		Builtin:     asn1.BuiltinInteger,
		Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}},
	}
	s := &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{
				Name:        "a",
				Schema:      baseSchema,
				Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}},
			},
			{
				Name:        "v",
				Schema:      baseSchema,
				Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 5, Upper: 15}},
			},
		},
	}
	b := mustBind[S](t, &cache, s)

	tests := map[string]struct {
		obtain func(t *testing.T) binding.Binding[struct{}]
		cases  map[string]valueCase
	}{
		"BindDeferred": {
			obtain: func(t *testing.T) binding.Binding[struct{}] {
				t.Helper()
				inner, err := b.Components[0].BindDeferred(reflect.ValueOf(0))
				if err != nil {
					t.Fatalf("BindDeferred() error = %v", err)
				}
				return inner
			},
			cases: map[string]valueCase{
				"InRange": {val: binding.Int64Value(15)},
				"Below":   {val: binding.Int64Value(5), wantErr: true},
				"Above":   {val: binding.Int64Value(25), wantErr: true},
			},
		},
		"AllocDeferred": {
			obtain: func(t *testing.T) binding.Binding[struct{}] {
				t.Helper()
				var target any
				inner, _, err := b.Components[0].AllocDeferred(reflect.ValueOf(&target).Elem())
				if err != nil {
					t.Fatalf("AllocDeferred() error = %v", err)
				}
				return inner
			},
			cases: map[string]valueCase{
				"InRange": {val: binding.Int64Value(15)},
				"Below":   {val: binding.Int64Value(5), wantErr: true},
				"Above":   {val: binding.Int64Value(25), wantErr: true},
			},
		},
		"InvokeValuer": {
			obtain: func(t *testing.T) binding.Binding[struct{}] {
				t.Helper()
				inner, _, err := b.Components[1].InvokeValuer(reflect.ValueOf(valuerValidator(7)))
				if err != nil {
					t.Fatalf("InvokeValuer() error = %v", err)
				}
				return inner
			},
			cases: map[string]valueCase{
				"InRange": {val: binding.Int64Value(10)},
				"Below":   {val: binding.Int64Value(2), wantErr: true},
				"Above":   {val: binding.Int64Value(20), wantErr: true},
			},
		},
		"InvokeValueSetter": {
			obtain: func(t *testing.T) binding.Binding[struct{}] {
				t.Helper()
				var dst valuerValidator
				var got binding.Binding[struct{}]
				if err := b.Components[1].InvokeValueSetter(reflect.ValueOf(&dst).Elem(), func(inner binding.Binding[struct{}], _ reflect.Value) error {
					got = inner
					return nil
				}); err != nil {
					t.Fatalf("InvokeValueSetter() error = %v", err)
				}
				return got
			},
			cases: map[string]valueCase{
				"InRange": {val: binding.Int64Value(10)},
				"Below":   {val: binding.Int64Value(2), wantErr: true},
				"Above":   {val: binding.Int64Value(20), wantErr: true},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runValidateValueCases(t, tt.obtain(t), tt.cases)
		})
	}
}

func TestBinding_ValidateHook(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	var noOpts asn1.Options
	skipOpts := options.New(asn1.SkipValidation(true))

	bVal := mustBind[validatorValue](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinInteger})
	bPtr := mustBind[validatorPtr](t, &cache, &asn1.Schema{
		Builtin:    asn1.BuiltinSequence,
		Components: []asn1.Component{{Name: "n", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}}},
	})
	bBoth := mustBind[valuerValidator](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinInteger})
	var nilPtr *validatorValue

	tests := map[string]struct {
		b       binding.Binding[struct{}]
		val     reflect.Value
		opts    asn1.Options
		wantErr bool
	}{
		"ValueReceiverValid":        {b: bVal, val: reflect.ValueOf(validatorValue(1)), opts: noOpts},
		"ValueReceiverInvalid":      {b: bVal, val: reflect.ValueOf(validatorValue(-1)), opts: noOpts, wantErr: true},
		"SkipValidation":            {b: bVal, val: reflect.ValueOf(validatorValue(-1)), opts: skipOpts},
		"NilPointerSkipped":         {b: bVal, val: reflect.ValueOf(nilPtr), opts: noOpts},
		"NonAddrPtrReceiverValid":   {b: bPtr, val: reflect.ValueOf(validatorPtr{N: 5}), opts: noOpts},
		"NonAddrPtrReceiverInvalid": {b: bPtr, val: reflect.ValueOf(validatorPtr{N: 0}), opts: noOpts, wantErr: true},
		"ValuerAndValidator":        {b: bBoth, val: reflect.ValueOf(valuerValidator(13)), opts: noOpts, wantErr: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tt.b.Validate(tt.val, tt.opts)
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}

func TestComponentDefaultConstraints(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	type S struct{ X int }

	tests := map[string]struct {
		def     any
		wantErr bool
	}{
		"WithinMergedBounds": {def: 15},
		"BelowComponentMin":  {def: 5, wantErr: true},
		"AboveComponentMax":  {def: 25, wantErr: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &asn1.Schema{
				Builtin: asn1.BuiltinSequence,
				Components: []asn1.Component{{
					Name:        "x",
					Schema:      &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}}},
					Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}},
					Default:     tt.def,
				}},
			}
			_, err := cache.Bind[S](s)
			if (err != nil) != tt.wantErr {
				t.Errorf("Bind(Default=%v) error = %v, wantErr %t", tt.def, err, tt.wantErr)
			}
		})
	}
}

func TestBinding_Bounds(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	equalBig := func(a, b *big.Int) bool {
		if a == nil || b == nil {
			return a == b
		}
		return a.Cmp(b) == 0
	}

	overMaxUint64 := new(big.Int).Add(new(big.Int).SetUint64(math.MaxUint64), big.NewInt(1))
	serialExt, err := (asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}}).Merge(
		asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true},
	)
	if err != nil {
		t.Fatalf("Merge() error = %v", err)
	}

	t.Run("ValueBounds", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			c              *asn1.Constraints
			wantLo, wantHi *big.Int
		}{
			"Unconstrained":      {nil, nil, nil},
			"Bounded":            {&asn1.Constraints{Value: asn1.Bounds{Lower: -10, Upper: 255}}, big.NewInt(-10), big.NewInt(255)},
			"LowerOnly":          {&asn1.Constraints{Value: asn1.Bounds{Lower: 0}}, big.NewInt(0), nil},
			"BigUpper":           {&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: overMaxUint64}}, big.NewInt(0), overMaxUint64},
			"ExtensibleIgnored":  {&asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}, Extensible: true}, nil, nil},
			"SerialExtEffective": {&serialExt, big.NewInt(0), big.NewInt(255)},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := mustBind[big.Int](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: tt.c})
				lo, hi := b.ValueBounds()
				if !equalBig(lo, tt.wantLo) || !equalBig(hi, tt.wantHi) {
					t.Errorf("ValueBounds() = (%v, %v), want (%v, %v)", lo, hi, tt.wantLo, tt.wantHi)
				}
			})
		}
	})

	t.Run("SizeBounds", func(t *testing.T) {
		t.Parallel()
		tests := map[string]struct {
			c           *asn1.Constraints
			wantLo      int
			wantHi      int
			wantBounded bool
			wantFixed   int // -1 if the size is not fixed
		}{
			"Unconstrained":  {nil, 0, math.MaxInt, false, -1},
			"FixedZero":      {&asn1.Constraints{Size: asn1.Bounds{Lower: 0, Upper: 0}}, 0, 0, true, 0},
			"FixedZeroNoLo":  {&asn1.Constraints{Size: asn1.Bounds{Upper: 0}}, 0, 0, true, 0},
			"FixedFour":      {&asn1.Constraints{Size: asn1.Bounds{Lower: 4, Upper: 4}}, 4, 4, true, 4},
			"Range":          {&asn1.Constraints{Size: asn1.Bounds{Lower: 2, Upper: 8}}, 2, 8, true, -1},
			"MaxIntToMax":    {&asn1.Constraints{Size: asn1.Bounds{Lower: math.MaxInt}}, math.MaxInt, math.MaxInt, false, -1},
			"ExtensibleSize": {&asn1.Constraints{Size: asn1.Bounds{Lower: 4, Upper: 4}, Extensible: true}, 0, math.MaxInt, false, -1},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := mustBind[[]byte](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinOctetString, Constraints: tt.c})
				if lo, hi, bounded := b.SizeBounds(); lo != tt.wantLo || hi != tt.wantHi || bounded != tt.wantBounded {
					t.Errorf("SizeBounds() = (%d, %d, %t), want (%d, %d, %t)", lo, hi, bounded, tt.wantLo, tt.wantHi, tt.wantBounded)
				}
				wantN, wantOK := max(tt.wantFixed, 0), tt.wantFixed >= 0
				if n, ok := b.FixedSize(); n != wantN || ok != wantOK {
					t.Errorf("FixedSize() = (%d, %t), want (%d, %t)", n, ok, wantN, wantOK)
				}
			})
		}
	})

	t.Run("RealBounds", func(t *testing.T) {
		t.Parallel()
		bUnconstrained := mustBind[float64](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinReal})
		if mLo, mHi := bUnconstrained.MantissaBounds(); mLo != nil || mHi != nil {
			t.Errorf("unconstrained MantissaBounds() = (%v, %v), want (nil, nil)", mLo, mHi)
		}
		if eLo, eHi := bUnconstrained.ExponentBounds(); eLo != nil || eHi != nil {
			t.Errorf("unconstrained ExponentBounds() = (%v, %v), want (nil, nil)", eLo, eHi)
		}

		bConstrained := mustBind[float64](t, &cache, &asn1.Schema{
			Builtin: asn1.BuiltinReal,
			Constraints: &asn1.Constraints{
				Mantissa: asn1.Bounds{Lower: -16777215, Upper: 16777215},
				Base:     2,
				Exponent: asn1.Bounds{Lower: -149, Upper: 104},
			},
		})
		if mLo, mHi := bConstrained.MantissaBounds(); !equalBig(mLo, big.NewInt(-16777215)) || !equalBig(mHi, big.NewInt(16777215)) {
			t.Errorf("MantissaBounds() = (%v, %v), want (-16777215, 16777215)", mLo, mHi)
		}
		if eLo, eHi := bConstrained.ExponentBounds(); !equalBig(eLo, big.NewInt(-149)) || !equalBig(eHi, big.NewInt(104)) {
			t.Errorf("ExponentBounds() = (%v, %v), want (-149, 104)", eLo, eHi)
		}
	})
}
