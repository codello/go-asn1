// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package binding_test

import (
	"bytes"
	"math"
	"math/big"
	"slices"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
)

func TestValueRoundTrip(t *testing.T) {
	t.Parallel()

	if v := (binding.Value{}); v.Kind() != binding.KindNone {
		t.Errorf("zero Value.Kind() = %v, want KindNone", v.Kind())
	}
	if v := binding.BoolValue(true); v.Kind() != binding.KindBool || !v.Bool() {
		t.Errorf("BoolValue(true) = %v, %v", v.Kind(), v.Bool())
	}
	if v := binding.BoolValue(false); v.Kind() != binding.KindBool || v.Bool() {
		t.Errorf("BoolValue(false) = %v, %v", v.Kind(), v.Bool())
	}
	if v := binding.Int64Value(-42); v.Kind() != binding.KindInt64 || v.Int64() != -42 {
		t.Errorf("Int64Value(-42) = %v, %v", v.Kind(), v.Int64())
	}
	if v := binding.Uint64Value(math.MaxUint64); v.Kind() != binding.KindUint64 || v.Uint64() != math.MaxUint64 {
		t.Errorf("Uint64Value = %v, %v", v.Kind(), v.Uint64())
	}
	bi := big.NewInt(123456)
	if v := binding.BigIntValue(bi); v.Kind() != binding.KindBigInt || v.BigInt() != bi {
		t.Errorf("BigIntValue = %v, %v", v.Kind(), v.BigInt())
	}
	if v := binding.Float64Value(3.25); v.Kind() != binding.KindFloat64 || v.Float64() != 3.25 {
		t.Errorf("Float64Value = %v, %v", v.Kind(), v.Float64())
	}
	bf := big.NewFloat(1.5)
	if v := binding.BigFloatValue(bf); v.Kind() != binding.KindBigFloat || v.BigFloat() != bf {
		t.Errorf("BigFloatValue = %v, %v", v.Kind(), v.BigFloat())
	}
	if v := binding.BytesValue(nil); v.Kind() != binding.KindBytes || v.Bytes() != nil {
		t.Errorf("BytesValue(nil) = %v, %#v", v.Kind(), v.Bytes())
	}
	if v := binding.BytesValue([]byte{}); v.Kind() != binding.KindBytes || v.Bytes() == nil || len(v.Bytes()) != 0 {
		t.Errorf("BytesValue(empty) = %v, %#v", v.Kind(), v.Bytes())
	}
	if v := binding.BytesValue([]byte{1, 2, 3}); !bytes.Equal(v.Bytes(), []byte{1, 2, 3}) {
		t.Errorf("BytesValue = %x", v.Bytes())
	}
	if v := binding.StringValue(""); v.Kind() != binding.KindString || v.Str() != "" {
		t.Errorf("StringValue(\"\") = %v, %q", v.Kind(), v.Str())
	}
	if v := binding.StringValue("hello"); v.Str() != "hello" {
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
		v := binding.TimeValue(tm)
		if got := v.Time(); v.Kind() != binding.KindTime || !got.Equal(tm) || got.Location() != tm.Location() {
			t.Errorf("TimeValue(%v) = %v, %v (loc %v)", tm, v.Kind(), got, got.Location())
		}
	}
	if v := binding.DurationValue(5 * time.Second); v.Kind() != binding.KindDuration || v.Duration() != 5*time.Second {
		t.Errorf("DurationValue = %v, %v", v.Kind(), v.Duration())
	}
	bs := asn1.BitString{Bytes: []byte{0xA0}, BitLength: 5}
	if v := binding.BitStringValue(bs); v.Kind() != binding.KindBitString || v.BitString().BitLength != 5 || !bytes.Equal(v.BitString().Bytes, bs.Bytes) {
		t.Errorf("BitStringValue = %+v", v.BitString())
	}
	oid := asn1.ObjectIdentifier{1, 2, 840}
	if v := binding.OIDValue(oid); v.Kind() != binding.KindOID || !slices.Equal(v.OID(), oid) {
		t.Errorf("OIDValue = %v", v.OID())
	}
	roid := asn1.RelativeOID{10, 20}
	if v := binding.RelativeOIDValue(roid); v.Kind() != binding.KindRelativeOID || !slices.Equal(v.RelativeOID(), roid) {
		t.Errorf("RelativeOIDValue = %v", v.RelativeOID())
	}
	if v := binding.NullValue(); v.Kind() != binding.KindNull {
		t.Errorf("NullValue.Kind() = %v", v.Kind())
	}
	if s := binding.Kind(99).String(); s != "Kind(99)" {
		t.Errorf("Kind(99).String() = %q", s)
	}
	if s := binding.KindBool.String(); s != "bool" {
		t.Errorf("KindBool.String() = %q", s)
	}
}

func TestValuePanics(t *testing.T) {
	t.Parallel()
	cases := map[string]func(){
		"NilBigInt":         func() { binding.BigIntValue(nil) },
		"NilBigFloat":       func() { binding.BigFloatValue(nil) },
		"BitStringNegative": func() { binding.BitStringValue(asn1.BitString{BitLength: -1}) },
		"BitStringShort":    func() { binding.BitStringValue(asn1.BitString{Bytes: []byte{1}, BitLength: 9}) },
		"WrongBool":         func() { binding.Int64Value(1).Bool() },
		"WrongInt64":        func() { binding.BoolValue(true).Int64() },
		"WrongUint64":       func() { binding.BoolValue(true).Uint64() },
		"WrongBigInt":       func() { binding.BoolValue(true).BigInt() },
		"WrongFloat64":      func() { binding.BoolValue(true).Float64() },
		"WrongBigFloat":     func() { binding.BoolValue(true).BigFloat() },
		"WrongBytes":        func() { binding.BoolValue(true).Bytes() },
		"WrongStr":          func() { binding.BoolValue(true).Str() },
		"WrongTime":         func() { binding.BoolValue(true).Time() },
		"WrongDuration":     func() { binding.BoolValue(true).Duration() },
		"WrongBitString":    func() { binding.BoolValue(true).BitString() },
		"WrongOID":          func() { binding.BoolValue(true).OID() },
		"WrongRelativeOID":  func() { binding.BoolValue(true).RelativeOID() },
	}
	for name, fn := range cases {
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
	bigNegZero := new(big.Float).SetFloat64(negZero)
	bigPosZero := big.NewFloat(0)
	utc := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	plusTwo := utc.In(time.FixedZone("+02", 7200))
	localA := time.Date(2025, 6, 1, 12, 0, 0, 0, asn1.LocalTime)
	localB := time.Date(2025, 6, 1, 12, 0, 0, 0, time.Local)
	namedBitsSchema := &asn1.Schema{
		Builtin:      asn1.BuiltinBitString,
		NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 1}},
	}
	bs1 := binding.BitStringValue(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	bs2 := binding.BitStringValue(asn1.BitString{Bytes: []byte{0x80}, BitLength: 5})
	bs3 := binding.BitStringValue(asn1.BitString{Bytes: []byte{0x80, 0x0F}, BitLength: 12})
	bsZero := binding.BitStringValue(asn1.BitString{Bytes: []byte{0x0F}, BitLength: 4})

	tests := []struct {
		name   string
		a, b   binding.Value
		schema *asn1.Schema
		want   bool
	}{
		{"none", binding.Value{}, binding.Value{}, nil, true},
		{"null", binding.NullValue(), binding.NullValue(), nil, true},
		{"mismatch kinds", binding.BoolValue(true), binding.Int64Value(1), nil, false},
		{"bool eq", binding.BoolValue(true), binding.BoolValue(true), nil, true},
		{"bool ne", binding.BoolValue(true), binding.BoolValue(false), nil, false},

		{"i64==i64", binding.Int64Value(-5), binding.Int64Value(-5), nil, true},
		{"i64==u64", binding.Int64Value(5), binding.Uint64Value(5), nil, true},
		{"neg i64!=u64", binding.Int64Value(-1), binding.Uint64Value(math.MaxUint64), nil, false},
		{"u64==i64", binding.Uint64Value(5), binding.Int64Value(5), nil, true},
		{"u64!=neg i64", binding.Uint64Value(1), binding.Int64Value(-1), nil, false},
		{"i64==big", binding.Int64Value(-5), binding.BigIntValue(big.NewInt(-5)), nil, true},
		{"big==i64", binding.BigIntValue(big.NewInt(-5)), binding.Int64Value(-5), nil, true},
		{"u64==big", binding.Uint64Value(math.MaxUint64), binding.BigIntValue(bigMaxUint), nil, true},
		{"big==u64", binding.BigIntValue(bigMaxUint), binding.Uint64Value(math.MaxUint64), nil, true},
		{"big==big", binding.BigIntValue(bigHuge), binding.BigIntValue(new(big.Int).Set(bigHuge)), nil, true},
		{"big!=i64", binding.BigIntValue(bigHuge), binding.Int64Value(0), nil, false},
		{"big!=u64", binding.BigIntValue(bigHuge), binding.Uint64Value(0), nil, false},

		{"f64==f64", binding.Float64Value(1.5), binding.Float64Value(1.5), nil, true},
		{"+0!=-0", binding.Float64Value(0), binding.Float64Value(negZero), nil, false},
		{"-0==-0", binding.Float64Value(negZero), binding.Float64Value(negZero), nil, true},
		{"NaN==NaN", binding.Float64Value(math.NaN()), binding.Float64Value(math.NaN()), nil, true},
		{"NaN!=1", binding.Float64Value(math.NaN()), binding.Float64Value(1), nil, false},
		{"NaN!=bigFloat", binding.Float64Value(math.NaN()), binding.BigFloatValue(big.NewFloat(0)), nil, false},
		{"f64==bigFloat", binding.Float64Value(1.5), binding.BigFloatValue(big.NewFloat(1.5)), nil, true},
		{"bigFloat==f64", binding.BigFloatValue(big.NewFloat(1.5)), binding.Float64Value(1.5), nil, true},
		{"f64 -0==big -0", binding.Float64Value(negZero), binding.BigFloatValue(bigNegZero), nil, true},
		{"f64 +0!=big -0", binding.Float64Value(0), binding.BigFloatValue(bigNegZero), nil, false},
		{"big +0!=big -0", binding.BigFloatValue(bigPosZero), binding.BigFloatValue(bigNegZero), nil, false},
		{"big==big", binding.BigFloatValue(big.NewFloat(2.5)), binding.BigFloatValue(big.NewFloat(2.5)), nil, true},

		{"bytes eq", binding.BytesValue([]byte{1, 2}), binding.BytesValue([]byte{1, 2}), nil, true},
		{"bytes nil==empty", binding.BytesValue(nil), binding.BytesValue([]byte{}), nil, true},
		{"str eq", binding.StringValue("abc"), binding.StringValue("abc"), nil, true},
		{"str ne", binding.StringValue("abc"), binding.StringValue("abd"), nil, false},
		{"bytes!=str without schema", binding.BytesValue([]byte("abc")), binding.StringValue("abc"), nil, false},
		{"bytes==str octet string", binding.BytesValue([]byte("abc")), binding.StringValue("abc"), &asn1.Schema{Builtin: asn1.BuiltinOctetString}, true},
		{"str==bytes octet string", binding.StringValue("abc"), binding.BytesValue([]byte("abc")), &asn1.Schema{Builtin: asn1.BuiltinOctetString}, true},
		{"bytes!=str octet string", binding.BytesValue([]byte("abc")), binding.StringValue("abd"), &asn1.Schema{Builtin: asn1.BuiltinOctetString}, false},

		{"time same instant", binding.TimeValue(utc), binding.TimeValue(plusTwo), nil, true},
		{"local==local", binding.TimeValue(localA), binding.TimeValue(localB), nil, true},
		{"local!=utc", binding.TimeValue(localA), binding.TimeValue(utc), nil, false},
		{"duration eq", binding.DurationValue(time.Minute), binding.DurationValue(60 * time.Second), nil, true},

		{"bitstring eq ignore pad", binding.BitStringValue(asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3}), binding.BitStringValue(asn1.BitString{Bytes: []byte{0xBF, 0xFF}, BitLength: 3}), nil, true},
		{"bitstring ne len", bs1, bs2, nil, false},
		{"bitstring empty", binding.BitStringValue(asn1.BitString{}), binding.BitStringValue(asn1.BitString{Bytes: []byte{0xFF}, BitLength: 0}), nil, true},
		{"named bitstring trailing zeros", bs1, bs2, namedBitsSchema, true},
		{"named bitstring cross-byte", bs1, bs3, namedBitsSchema, true},
		{"named bitstring all-zero==empty", bsZero, binding.BitStringValue(asn1.BitString{}), namedBitsSchema, true},
		{"bitstring uint eq", binding.BitStringUintValue(0b101, 8), binding.BitStringUintValue(0b101, 8), nil, true},
		{"bitstring uint ne len", binding.BitStringUintValue(0b101, 8), binding.BitStringUintValue(0b101, 16), nil, false},
		{"named bitstring uint eq diff len", binding.BitStringUintValue(0b101, 8), binding.BitStringUintValue(0b101, 16), namedBitsSchema, true},
		{"bitstring uint==slice exact", binding.BitStringUintValue(1, 8), binding.BitStringValue(asn1.BitString{Bytes: []byte{0x80}, BitLength: 8}), nil, true},
		{"bitstring uint!=slice diff len", binding.BitStringUintValue(1, 8), bs1, nil, false},
		{"named bitstring uint==slice", binding.BitStringUintValue(1, 8), bs1, namedBitsSchema, true},
		{"named bitstring slice==uint", bs1, binding.BitStringUintValue(1, 16), namedBitsSchema, true},
		{"named bitstring uint!=slice >64", binding.BitStringUintValue(0, 8), binding.BitStringValue(asn1.BitString{Bytes: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x80}, BitLength: 65}), namedBitsSchema, false},

		{"oid eq", binding.OIDValue(asn1.ObjectIdentifier{1, 2}), binding.OIDValue(asn1.ObjectIdentifier{1, 2}), nil, true},
		{"roid eq", binding.RelativeOIDValue(asn1.RelativeOID{3, 4}), binding.RelativeOIDValue(asn1.RelativeOID{3, 4}), nil, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got bool
			if tc.schema != nil {
				got = tc.a.EqualFor(tc.b, tc.schema)
			} else {
				got = tc.a.Equal(tc.b)
			}
			if got != tc.want {
				t.Errorf("Equal() = %v, want %v", got, tc.want)
			}
		})
	}
}
