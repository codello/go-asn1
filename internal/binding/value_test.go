// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package binding

import (
	"bytes"
	"math"
	"math/big"
	"slices"
	"testing"
	"time"

	"codello.dev/asn1"
)

func TestValueRoundTrip(t *testing.T) {
	t.Parallel()

	if v := (Value{}); v.Kind() != KindNone {
		t.Errorf("zero Value.Kind() = %v, want KindNone", v.Kind())
	}
	if v := BoolValue(true); v.Kind() != KindBool || !v.Bool() {
		t.Errorf("BoolValue(true) = %v, %v", v.Kind(), v.Bool())
	}
	if v := BoolValue(false); v.Kind() != KindBool || v.Bool() {
		t.Errorf("BoolValue(false) = %v, %v", v.Kind(), v.Bool())
	}
	if v := Int64Value(-42); v.Kind() != KindInt64 || v.Int64() != -42 {
		t.Errorf("Int64Value(-42) = %v, %v", v.Kind(), v.Int64())
	}
	if v := Uint64Value(math.MaxUint64); v.Kind() != KindUint64 || v.Uint64() != math.MaxUint64 {
		t.Errorf("Uint64Value = %v, %v", v.Kind(), v.Uint64())
	}
	bi := big.NewInt(123456)
	if v := BigIntValue(bi); v.Kind() != KindBigInt || v.BigInt() != bi {
		t.Errorf("BigIntValue = %v, %v", v.Kind(), v.BigInt())
	}
	if v := Float64Value(3.25); v.Kind() != KindFloat64 || v.Float64() != 3.25 {
		t.Errorf("Float64Value = %v, %v", v.Kind(), v.Float64())
	}
	bf := big.NewFloat(1.5)
	if v := BigFloatValue(bf); v.Kind() != KindBigFloat || v.BigFloat() != bf {
		t.Errorf("BigFloatValue = %v, %v", v.Kind(), v.BigFloat())
	}
	if v := BytesValue(nil); v.Kind() != KindBytes || v.Bytes() != nil {
		t.Errorf("BytesValue(nil) = %v, %#v", v.Kind(), v.Bytes())
	}
	if v := BytesValue([]byte{}); v.Kind() != KindBytes || v.Bytes() == nil || len(v.Bytes()) != 0 {
		t.Errorf("BytesValue(empty) = %v, %#v", v.Kind(), v.Bytes())
	}
	if v := BytesValue([]byte{1, 2, 3}); !bytes.Equal(v.Bytes(), []byte{1, 2, 3}) {
		t.Errorf("BytesValue = %x", v.Bytes())
	}
	if v := StringValue(""); v.Kind() != KindString || v.Str() != "" {
		t.Errorf("StringValue(\"\") = %v, %q", v.Kind(), v.Str())
	}
	if v := StringValue("hello"); v.Str() != "hello" {
		t.Errorf("StringValue = %q", v.Str())
	}
	for _, tm := range []time.Time{
		{},
		time.Date(1, 1, 1, 0, 0, 0, 0, asn1.LocalTime),
		time.Date(1, 2, 3, 4, 5, 6, 7, time.FixedZone("Z", 3600)),
		time.Date(2025, 11, 25, 13, 45, 12, 123456789, time.UTC),
		time.Date(2025, 11, 25, 13, 45, 12, 0, asn1.LocalTime),
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	} {
		v := TimeValue(tm)
		if got := v.Time(); v.Kind() != KindTime || !got.Equal(tm) || got.Location() != tm.Location() {
			t.Errorf("TimeValue(%v) = %v, %v (loc %v)", tm, v.Kind(), got, got.Location())
		}
	}
	if v := DurationValue(5 * time.Second); v.Kind() != KindDuration || v.Duration() != 5*time.Second {
		t.Errorf("DurationValue = %v, %v", v.Kind(), v.Duration())
	}
	bs := asn1.BitString{Bytes: []byte{0xA0}, BitLength: 5}
	if v := BitStringValue(bs); v.Kind() != KindBitString || v.BitString().BitLength != 5 || !bytes.Equal(v.BitString().Bytes, bs.Bytes) {
		t.Errorf("BitStringValue = %+v", v.BitString())
	}
	oid := asn1.ObjectIdentifier{1, 2, 840}
	if v := OIDValue(oid); v.Kind() != KindOID || !slices.Equal(v.OID(), oid) {
		t.Errorf("OIDValue = %v", v.OID())
	}
	roid := asn1.RelativeOID{10, 20}
	if v := RelativeOIDValue(roid); v.Kind() != KindRelativeOID || !slices.Equal(v.RelativeOID(), roid) {
		t.Errorf("RelativeOIDValue = %v", v.RelativeOID())
	}
	if v := NullValue(); v.Kind() != KindNull {
		t.Errorf("NullValue.Kind() = %v", v.Kind())
	}
	if s := Kind(99).String(); s != "Kind(99)" {
		t.Errorf("Kind(99).String() = %q", s)
	}
	if s := KindBool.String(); s != "bool" {
		t.Errorf("KindBool.String() = %q", s)
	}
}

func TestValuePanics(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		fn   func()
	}{
		{"nil big.Int", func() { BigIntValue(nil) }},
		{"nil big.Float", func() { BigFloatValue(nil) }},
		{"invalid BitString negative", func() { BitStringValue(asn1.BitString{BitLength: -1}) }},
		{"invalid BitString short", func() { BitStringValue(asn1.BitString{Bytes: []byte{1}, BitLength: 9}) }},
		{"wrong Bool", func() { Int64Value(1).Bool() }},
		{"wrong Int64", func() { BoolValue(true).Int64() }},
		{"wrong Uint64", func() { BoolValue(true).Uint64() }},
		{"wrong BigInt", func() { BoolValue(true).BigInt() }},
		{"wrong Float64", func() { BoolValue(true).Float64() }},
		{"wrong BigFloat", func() { BoolValue(true).BigFloat() }},
		{"wrong Bytes", func() { BoolValue(true).Bytes() }},
		{"wrong Str", func() { BoolValue(true).Str() }},
		{"wrong Time", func() { BoolValue(true).Time() }},
		{"wrong Duration", func() { BoolValue(true).Duration() }},
		{"wrong BitString", func() { BoolValue(true).BitString() }},
		{"wrong OID", func() { BoolValue(true).OID() }},
		{"wrong RelativeOID", func() { BoolValue(true).RelativeOID() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic", tc.name)
				}
			}()
			tc.fn()
		})
	}
}

func TestValueClone(t *testing.T) {
	t.Parallel()

	b := []byte{1, 2, 3}
	vc := BytesValue(b).Clone()
	b[0] = 9
	if vc.Bytes()[0] != 1 {
		t.Error("BytesValue.Clone shared backing array")
	}

	bs := asn1.BitString{Bytes: []byte{0xF0}, BitLength: 4}
	vbc := BitStringValue(bs).Clone()
	bs.Bytes[0] = 0x00
	if vbc.BitString().Bytes[0] != 0xF0 {
		t.Error("BitStringValue.Clone shared backing array")
	}

	oid := asn1.ObjectIdentifier{1, 2, 3}
	voc := OIDValue(oid).Clone()
	oid[0] = 2
	if voc.OID()[0] != 1 {
		t.Error("OIDValue.Clone shared backing array")
	}

	roid := asn1.RelativeOID{4, 5}
	vrc := RelativeOIDValue(roid).Clone()
	roid[0] = 9
	if vrc.RelativeOID()[0] != 4 {
		t.Error("RelativeOIDValue.Clone shared backing array")
	}

	bi := big.NewInt(100)
	vbi := BigIntValue(bi).Clone()
	bi.SetInt64(200)
	if vbi.BigInt().Int64() != 100 {
		t.Error("BigIntValue.Clone shared *big.Int")
	}

	bf := big.NewFloat(1.5)
	vbf := BigFloatValue(bf).Clone()
	bf.SetFloat64(2.5)
	if f, _ := vbf.BigFloat().Float64(); f != 1.5 {
		t.Error("BigFloatValue.Clone shared *big.Float")
	}

	if v := Int64Value(7); !v.Clone().Equal(v) {
		t.Error("Int64Value.Clone mismatch")
	}
}

func TestValueEqual(t *testing.T) {
	t.Parallel()

	bigMaxUint := new(big.Int).SetUint64(math.MaxUint64)
	bigHuge := new(big.Int).Lsh(big.NewInt(1), 100)
	negZero := math.Copysign(0, -1)
	bigNegZero := new(big.Float).SetFloat64(negZero)
	bigPosZero := big.NewFloat(0)
	utc := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	plusTwo := utc.In(time.FixedZone("+02", 7200))
	localA := time.Date(2025, 6, 1, 12, 0, 0, 0, asn1.LocalTime)
	localB := time.Date(2025, 6, 1, 12, 0, 0, 0, time.Local)

	tests := []struct {
		name string
		a, b Value
		want bool
	}{
		{"none", Value{}, Value{}, true},
		{"null", NullValue(), NullValue(), true},
		{"mismatch kinds", BoolValue(true), Int64Value(1), false},
		{"bool eq", BoolValue(true), BoolValue(true), true},
		{"bool ne", BoolValue(true), BoolValue(false), false},

		// Cross-kind integers
		{"i64==i64", Int64Value(-5), Int64Value(-5), true},
		{"i64==u64", Int64Value(5), Uint64Value(5), true},
		{"neg i64!=u64", Int64Value(-1), Uint64Value(math.MaxUint64), false},
		{"u64==i64", Uint64Value(5), Int64Value(5), true},
		{"u64!=neg i64", Uint64Value(1), Int64Value(-1), false},
		{"i64==big", Int64Value(-5), BigIntValue(big.NewInt(-5)), true},
		{"big==i64", BigIntValue(big.NewInt(-5)), Int64Value(-5), true},
		{"u64==big", Uint64Value(math.MaxUint64), BigIntValue(bigMaxUint), true},
		{"big==u64", BigIntValue(bigMaxUint), Uint64Value(math.MaxUint64), true},
		{"big==big", BigIntValue(bigHuge), BigIntValue(new(big.Int).Set(bigHuge)), true},
		{"big!=i64", BigIntValue(bigHuge), Int64Value(0), false},
		{"big!=u64", BigIntValue(bigHuge), Uint64Value(0), false},

		// Cross-kind reals
		{"f64==f64", Float64Value(1.5), Float64Value(1.5), true},
		{"+0!=-0", Float64Value(0), Float64Value(negZero), false},
		{"-0==-0", Float64Value(negZero), Float64Value(negZero), true},
		{"NaN==NaN", Float64Value(math.NaN()), Float64Value(math.NaN()), true},
		{"NaN!=1", Float64Value(math.NaN()), Float64Value(1), false},
		{"NaN!=bigFloat", Float64Value(math.NaN()), BigFloatValue(big.NewFloat(0)), false},
		{"f64==bigFloat", Float64Value(1.5), BigFloatValue(big.NewFloat(1.5)), true},
		{"bigFloat==f64", BigFloatValue(big.NewFloat(1.5)), Float64Value(1.5), true},
		{"f64 -0==big -0", Float64Value(negZero), BigFloatValue(bigNegZero), true},
		{"f64 +0!=big -0", Float64Value(0), BigFloatValue(bigNegZero), false},
		{"big +0!=big -0", BigFloatValue(bigPosZero), BigFloatValue(bigNegZero), false},
		{"big==big", BigFloatValue(big.NewFloat(2.5)), BigFloatValue(big.NewFloat(2.5)), true},

		// Bytes & strings
		{"bytes eq", BytesValue([]byte{1, 2}), BytesValue([]byte{1, 2}), true},
		{"bytes nil==empty", BytesValue(nil), BytesValue([]byte{}), true},
		{"str eq", StringValue("abc"), StringValue("abc"), true},
		{"str ne", StringValue("abc"), StringValue("abd"), false},

		// Time & duration
		{"time same instant", TimeValue(utc), TimeValue(plusTwo), true},
		{"local==local", TimeValue(localA), TimeValue(localB), true},
		{"local!=utc", TimeValue(localA), TimeValue(utc), false},
		{"duration eq", DurationValue(time.Minute), DurationValue(60 * time.Second), true},

		// BitString (padding bits ignored)
		{"bitstring eq ignore pad", BitStringValue(asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3}), BitStringValue(asn1.BitString{Bytes: []byte{0xBF, 0xFF}, BitLength: 3}), true},
		{"bitstring ne len", BitStringValue(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}), BitStringValue(asn1.BitString{Bytes: []byte{0x80}, BitLength: 2}), false},
		{"bitstring empty", BitStringValue(asn1.BitString{}), BitStringValue(asn1.BitString{Bytes: []byte{0xFF}, BitLength: 0}), true},

		// OID & RelativeOID
		{"oid eq", OIDValue(asn1.ObjectIdentifier{1, 2}), OIDValue(asn1.ObjectIdentifier{1, 2}), true},
		{"roid eq", RelativeOIDValue(asn1.RelativeOID{3, 4}), RelativeOIDValue(asn1.RelativeOID{3, 4}), true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.a.Equal(tc.b); got != tc.want {
				t.Errorf("Equal() = %v, want %v", got, tc.want)
			}
		})
	}

	// Named bit list ignores trailing zero bits.
	namedBitsSchema := &asn1.Schema{
		Builtin: asn1.BuiltinBitString,
		NamedNumbers: []asn1.NamedNumber{
			{Name: "a", Value: 0},
			{Name: "b", Value: 1},
		},
	}
	bs1 := BitStringValue(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	bs2 := BitStringValue(asn1.BitString{Bytes: []byte{0x80}, BitLength: 5})
	bs3 := BitStringValue(asn1.BitString{Bytes: []byte{0x80, 0x0F}, BitLength: 12}) // trailing zeros across byte boundary + dirty pad bits
	bsZero := BitStringValue(asn1.BitString{Bytes: []byte{0x0F}, BitLength: 4})
	if bs1.Equal(bs2) {
		t.Error("unnamed BitString should not ignore trailing zero bits")
	}
	if !bs1.EqualFor(bs2, namedBitsSchema) || !bs1.EqualFor(bs3, namedBitsSchema) {
		t.Error("named BitString should ignore trailing zero bits")
	}
	if !bsZero.EqualFor(BitStringValue(asn1.BitString{}), namedBitsSchema) {
		t.Error("all-zero named BitString should equal empty BitString")
	}
}

func TestValue_ZeroAllocs(t *testing.T) { //nolint:paralleltest // testing.AllocsPerRun panics in parallel tests.
	bi := big.NewInt(42)
	bf := big.NewFloat(1.5)
	bs := []byte{1, 2, 3, 4}
	str := "hello world"
	tm := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	bits := asn1.BitString{Bytes: bs, BitLength: 12}
	oid := asn1.ObjectIdentifier{1, 2, 840, 113549}
	roid := asn1.RelativeOID{1, 2, 3}

	checks := []struct {
		name string
		fn   func()
	}{
		{"Bool", func() { _ = BoolValue(true).Bool() }},
		{"Int64", func() { _ = Int64Value(42).Int64() }},
		{"Uint64", func() { _ = Uint64Value(42).Uint64() }},
		{"BigInt", func() { _ = BigIntValue(bi).BigInt() }},
		{"Float64", func() { _ = Float64Value(3.5).Float64() }},
		{"BigFloat", func() { _ = BigFloatValue(bf).BigFloat() }},
		{"Bytes", func() { _ = BytesValue(bs).Bytes() }},
		{"String", func() { _ = StringValue(str).Str() }},
		{"Time", func() { _ = TimeValue(tm).Time() }},
		{"Duration", func() { _ = DurationValue(time.Second).Duration() }},
		{"BitString", func() { _ = BitStringValue(bits).BitString() }},
		{"OID", func() { _ = OIDValue(oid).OID() }},
		{"RelativeOID", func() { _ = RelativeOIDValue(roid).RelativeOID() }},
		{"Null", func() { _ = NullValue().Kind() }},
		{"EqualInt", func() { _ = Int64Value(42).Equal(Uint64Value(42)) }},
		{"EqualBytes", func() { _ = BytesValue(bs).Equal(BytesValue(bs)) }},
	}
	for _, tc := range checks {
		allocs := testing.AllocsPerRun(50, tc.fn)
		if allocs != 0 {
			t.Errorf("%s allocated %v times, want 0", tc.name, allocs)
		}
	}
}
