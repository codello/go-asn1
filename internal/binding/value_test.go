package binding_test

import (
	"math"
	"math/big"
	"reflect"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
)

func TestValue(t *testing.T) {
	t.Parallel()
	bigInt, bigFloat := big.NewInt(123456), big.NewFloat(1.5)
	bitString := asn1.BitString{Bytes: []byte{0xA0}, BitLength: 5}
	oid, relativeOID := asn1.ObjectIdentifier{1, 2, 840}, asn1.RelativeOID{10, 20}

	tests := map[string]struct{ got, want any }{
		"True":          {binding.BoolValue(true).Bool(), true},
		"False":         {binding.BoolValue(false).Bool(), false},
		"Int64":         {binding.Int64Value(-42).Int64(), int64(-42)},
		"Uint64":        {binding.Uint64Value(math.MaxUint64).Uint64(), uint64(math.MaxUint64)},
		"BigInt":        {binding.BigIntValue(bigInt).BigInt(), bigInt},
		"Float64":       {binding.Float64Value(3.25).Float64(), 3.25},
		"BigFloat":      {binding.BigFloatValue(bigFloat).BigFloat(), bigFloat},
		"Bytes":         {binding.BytesValue([]byte{1, 2, 3}).Bytes(), []byte{1, 2, 3}},
		"EmptyString":   {binding.StringValue("").Str(), ""},
		"String":        {binding.StringValue("hello").Str(), "hello"},
		"Duration":      {binding.DurationValue(5 * time.Second).Duration(), 5 * time.Second},
		"BitString":     {binding.BitStringValue(bitString).BitString(), bitString},
		"BitStringUint": {binding.BitStringUintValue(0b1101, 3).BitString(), asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3}},
		"OID":           {binding.OIDValue(oid).OID(), oid},
		"RelativeOID":   {binding.RelativeOIDValue(relativeOID).RelativeOID(), relativeOID},
		"Null":          {binding.NullValue().Kind(), binding.KindNull},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !reflect.DeepEqual(tt.got, tt.want) {
				t.Errorf("value = %v, want %v", tt.got, tt.want)
			}
		})
	}
}

func TestTimeValue(t *testing.T) {
	t.Parallel()
	for _, want := range []time.Time{
		{},
		time.Date(1, 1, 1, 0, 0, 0, 0, asn1.LocalTime),
		time.Date(1, 2, 3, 4, 5, 6, 7, time.FixedZone("Z", 3600)),
		time.Date(2025, 11, 25, 13, 45, 12, 123456789, time.UTC),
		time.Date(2025, 11, 25, 13, 45, 12, 0, asn1.LocalTime),
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	} {
		if got := binding.TimeValue(want).Time(); !got.Equal(want) || got.Location() != want.Location() {
			t.Errorf("TimeValue(%v).Time() = %v", want, got)
		}
	}
}

func TestValue_WrongKindPanics(t *testing.T) {
	t.Parallel()
	v := binding.BoolValue(true)
	tests := map[string]func(){
		"Bool":        func() { binding.Int64Value(1).Bool() },
		"Int64":       func() { v.Int64() },
		"Uint64":      func() { v.Uint64() },
		"BigInt":      func() { v.BigInt() },
		"Float64":     func() { v.Float64() },
		"BigFloat":    func() { v.BigFloat() },
		"Bytes":       func() { v.Bytes() },
		"Str":         func() { v.Str() },
		"Time":        func() { v.Time() },
		"Duration":    func() { v.Duration() },
		"BitString":   func() { v.BitString() },
		"OID":         func() { v.OID() },
		"RelativeOID": func() { v.RelativeOID() },
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("expected panic")
				}
			}()
			fn()
		})
	}
}

func TestBitStringValue_InvalidPanics(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("expected panic")
		}
	}()
	binding.BitStringValue(asn1.BitString{Bytes: []byte{1}, BitLength: 9})
}

func TestValueClone(t *testing.T) {
	t.Parallel()

	b := []byte{1, 2, 3}
	vc := binding.BytesValue(b).Clone()
	b[0] = 9
	if vc.Bytes()[0] != 1 {
		t.Error("BytesValue.Clone shared backing array")
	}

	bs := asn1.BitString{Bytes: []byte{0xF0}, BitLength: 4}
	vbc := binding.BitStringValue(bs).Clone()
	bs.Bytes[0] = 0x00
	if vbc.BitString().Bytes[0] != 0xF0 {
		t.Error("BitStringValue.Clone shared backing array")
	}

	oid := asn1.ObjectIdentifier{1, 2, 3}
	voc := binding.OIDValue(oid).Clone()
	oid[0] = 2
	if voc.OID()[0] != 1 {
		t.Error("OIDValue.Clone shared backing array")
	}

	roid := asn1.RelativeOID{4, 5}
	vrc := binding.RelativeOIDValue(roid).Clone()
	roid[0] = 9
	if vrc.RelativeOID()[0] != 4 {
		t.Error("RelativeOIDValue.Clone shared backing array")
	}

	bi := big.NewInt(100)
	vbi := binding.BigIntValue(bi).Clone()
	bi.SetInt64(200)
	if vbi.BigInt().Int64() != 100 {
		t.Error("BigIntValue.Clone shared *big.Int")
	}

	bf := big.NewFloat(1.5)
	vbf := binding.BigFloatValue(bf).Clone()
	bf.SetFloat64(2.5)
	if f, _ := vbf.BigFloat().Float64(); f != 1.5 {
		t.Error("BigFloatValue.Clone shared *big.Float")
	}

	if v := binding.Int64Value(7); !v.Clone().Equal(v) {
		t.Error("Int64Value.Clone mismatch")
	}
}

func TestValueEqual(t *testing.T) {
	t.Parallel()

	bigMaxUint := new(big.Int).SetUint64(math.MaxUint64)
	bigHuge := new(big.Int).Lsh(big.NewInt(1), 100)
	negZero := math.Copysign(0, -1)
	utc := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	plusTwo := utc.In(time.FixedZone("+02", 7200))
	localA := time.Date(2025, 6, 1, 12, 0, 0, 0, asn1.LocalTime)
	localB := time.Date(2025, 6, 1, 12, 0, 0, 0, time.Local)
	namedBits := &asn1.Schema{
		Builtin:      asn1.BuiltinBitString,
		NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 1}},
	}
	octetString := &asn1.Schema{Builtin: asn1.BuiltinOctetString}
	bits := func(bitLength int, data ...byte) binding.Value {
		return binding.BitStringValue(asn1.BitString{Bytes: data, BitLength: bitLength})
	}

	// Each case applies in both directions.
	tests := map[string]struct {
		a, b   binding.Value
		schema *asn1.Schema
		want   bool
	}{
		"None":           {a: binding.Value{}, b: binding.Value{}, want: true},
		"Null":           {a: binding.NullValue(), b: binding.NullValue(), want: true},
		"DifferentKinds": {a: binding.BoolValue(true), b: binding.Int64Value(1)},
		"Bool":           {a: binding.BoolValue(true), b: binding.BoolValue(true), want: true},
		"BoolDifferent":  {a: binding.BoolValue(true), b: binding.BoolValue(false)},

		"Int64":                {a: binding.Int64Value(-5), b: binding.Int64Value(-5), want: true},
		"Int64Uint64":          {a: binding.Int64Value(5), b: binding.Uint64Value(5), want: true},
		"Int64Uint64SameBits":  {a: binding.Int64Value(-1), b: binding.Uint64Value(math.MaxUint64)},
		"Int64BigInt":          {a: binding.Int64Value(-5), b: binding.BigIntValue(big.NewInt(-5)), want: true},
		"Int64BigIntOverflow":  {a: binding.Int64Value(0), b: binding.BigIntValue(bigHuge)},
		"Uint64":               {a: binding.Uint64Value(5), b: binding.Uint64Value(5), want: true},
		"Uint64BigInt":         {a: binding.Uint64Value(math.MaxUint64), b: binding.BigIntValue(bigMaxUint), want: true},
		"Uint64BigIntOverflow": {a: binding.Uint64Value(0), b: binding.BigIntValue(bigHuge)},
		"BigInt":               {a: binding.BigIntValue(bigHuge), b: binding.BigIntValue(new(big.Int).Set(bigHuge)), want: true},

		// Positive and negative zero are different (Rec. ITU-T X.680, section 21.1).
		"Float64":                 {a: binding.Float64Value(1.5), b: binding.Float64Value(1.5), want: true},
		"Float64Zeros":            {a: binding.Float64Value(0), b: binding.Float64Value(negZero)},
		"Float64NegativeZero":     {a: binding.Float64Value(negZero), b: binding.Float64Value(negZero), want: true},
		"NaN":                     {a: binding.Float64Value(math.NaN()), b: binding.Float64Value(math.NaN()), want: true},
		"NaNNumber":               {a: binding.Float64Value(math.NaN()), b: binding.Float64Value(1)},
		"NaNBigFloat":             {a: binding.Float64Value(math.NaN()), b: binding.BigFloatValue(big.NewFloat(0))},
		"Float64BigFloat":         {a: binding.Float64Value(1.5), b: binding.BigFloatValue(big.NewFloat(1.5)), want: true},
		"Float64BigFloatNegative": {a: binding.Float64Value(negZero), b: binding.BigFloatValue(big.NewFloat(negZero)), want: true},
		"Float64BigFloatZeros":    {a: binding.Float64Value(0), b: binding.BigFloatValue(big.NewFloat(negZero))},
		"BigFloat":                {a: binding.BigFloatValue(big.NewFloat(2.5)), b: binding.BigFloatValue(big.NewFloat(2.5)), want: true},
		"BigFloatZeros":           {a: binding.BigFloatValue(big.NewFloat(0)), b: binding.BigFloatValue(big.NewFloat(negZero))},

		"Bytes":                {a: binding.BytesValue([]byte{1, 2}), b: binding.BytesValue([]byte{1, 2}), want: true},
		"String":               {a: binding.StringValue("abc"), b: binding.StringValue("abc"), want: true},
		"StringDifferent":      {a: binding.StringValue("abc"), b: binding.StringValue("abd")},
		"BytesString":          {a: binding.BytesValue([]byte("abc")), b: binding.StringValue("abc")},
		"OctetString":          {a: binding.BytesValue([]byte("abc")), b: binding.StringValue("abc"), schema: octetString, want: true},
		"OctetStringDifferent": {a: binding.BytesValue([]byte("abc")), b: binding.StringValue("abd"), schema: octetString},

		"TimeSameInstant": {a: binding.TimeValue(utc), b: binding.TimeValue(plusTwo), want: true},
		"TimeLocal":       {a: binding.TimeValue(localA), b: binding.TimeValue(localB), want: true},
		"TimeLocalUTC":    {a: binding.TimeValue(localA), b: binding.TimeValue(utc)},
		"Duration":        {a: binding.DurationValue(time.Minute), b: binding.DurationValue(60 * time.Second), want: true},

		"BitStringPadding":    {a: bits(3, 0xA0), b: bits(3, 0xBF, 0xFF), want: true},
		"BitStringLength":     {a: bits(1, 0x80), b: bits(5, 0x80)},
		"BitStringUint":       {a: binding.BitStringUintValue(1, 8), b: bits(8, 0x80), want: true},
		"BitStringUintLength": {a: binding.BitStringUintValue(1, 8), b: bits(1, 0x80)},
		"BitStringLong":       {a: bits(65, 0, 0, 0, 0, 0, 0, 0, 0, 0x80), b: bits(66, 0, 0, 0, 0, 0, 0, 0, 0, 0x80)},

		// Trailing zero bits are not significant (Rec. ITU-T X.680, section 22.7).
		"NamedBits":          {a: bits(1, 0x80), b: bits(12, 0x80, 0x0F), schema: namedBits, want: true},
		"NamedBitsAllZero":   {a: bits(4, 0x0F), b: bits(0), schema: namedBits, want: true},
		"NamedBitsUint":      {a: binding.BitStringUintValue(1, 16), b: bits(1, 0x80), schema: namedBits, want: true},
		"NamedBitsDifferent": {a: binding.BitStringUintValue(0, 8), b: bits(65, 0, 0, 0, 0, 0, 0, 0, 0, 0x80), schema: namedBits},
		"NamedBitsLong":      {a: bits(65, 0, 0, 0, 0, 0, 0, 0, 0, 0x80), b: bits(66, 0, 0, 0, 0, 0, 0, 0, 0, 0x80), schema: namedBits, want: true},

		"OID":         {a: binding.OIDValue(asn1.ObjectIdentifier{1, 2}), b: binding.OIDValue(asn1.ObjectIdentifier{1, 2}), want: true},
		"RelativeOID": {a: binding.RelativeOIDValue(asn1.RelativeOID{3, 4}), b: binding.RelativeOIDValue(asn1.RelativeOID{3, 4}), want: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.a.EqualFor(tt.b, tt.schema); got != tt.want {
				t.Errorf("a.EqualFor(b) = %t, want %t", got, tt.want)
			}
			if got := tt.b.EqualFor(tt.a, tt.schema); got != tt.want {
				t.Errorf("b.EqualFor(a) = %t, want %t", got, tt.want)
			}
		})
	}
}
