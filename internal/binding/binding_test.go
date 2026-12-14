// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package binding

import (
	"bytes"
	"errors"
	"io"
	"iter"
	"math"
	"math/big"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
)

//region helper types for tests

type validEnum int

func (e validEnum) IsValid() bool { return e >= 0 && e <= 2 }

type ptrValidUint uint8

func (e *ptrValidUint) IsValid() bool { return *e <= 10 }

type customBool bool
type customString string
type customTime time.Time
type customDuration time.Duration
type customBitString asn1.BitString
type customOID asn1.ObjectIdentifier
type customRelativeOID asn1.RelativeOID
type customEmpty struct{}

type binFull struct{ data []byte }

func (b binFull) MarshalBinary() ([]byte, error) { return b.data, nil }
func (b *binFull) UnmarshalBinary(p []byte) error {
	b.data = slices.Clone(p)
	return nil
}

type binMarshalOnly struct{ err error }

func (b binMarshalOnly) MarshalBinary() ([]byte, error) {
	if b.err != nil {
		return nil, b.err
	}
	return []byte{0xAB}, nil
}

type binUnmarshalOnly struct{ got []byte }

func (b *binUnmarshalOnly) UnmarshalBinary(p []byte) error {
	b.got = slices.Clone(p)
	return nil
}

type customBytesBin []byte

func (customBytesBin) MarshalBinary() ([]byte, error) { return []byte{0xFF}, nil }

type valuerSetterMap map[string]int

func (*valuerSetterMap) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinInteger}
}

func (m *valuerSetterMap) ASN1Value() (any, error) {
	return (*m)["v"], nil
}

func (m *valuerSetterMap) SetASN1Value(decode func(v any) error) error {
	var n int
	if err := decode(&n); err != nil {
		return err
	}
	*m = valuerSetterMap{"v": n}
	return nil
}

type valuerOnly struct{ n int }

func (v valuerOnly) ASN1Value() (any, error) { return v.n * 2, nil }

type setterOnly struct{ n int }

func (s *setterOnly) SetASN1Value(decode func(v any) error) error {
	var x int
	if err := decode(&x); err != nil {
		return err
	}
	s.n = x + 1
	return nil
}

type chainedValuer struct{}

func (chainedValuer) ASN1Value() (any, error) { return valuerOnly{n: 1}, nil }

type chainedSetter struct{}

func (*chainedSetter) SetASN1Value(decode func(v any) error) error {
	var next setterOnly
	return decode(&next)
}

type interfaceTargetSetter struct{}

func (*interfaceTargetSetter) SetASN1Value(decode func(v any) error) error {
	var next any
	return decode(&next)
}

type interfacePtrValuer struct{}

func (interfacePtrValuer) ASN1Value() (any, error) {
	var inner any = 5
	return &inner, nil
}

type recursiveNode struct {
	Val  int
	Next *recursiveNode `asn1:"optional"`
}

type mutualA struct {
	B *mutualB `asn1:"optional"`
}

type mutualB struct {
	A *mutualA `asn1:"optional"`
}

type concA struct {
	Next *concB `asn1:"optional"`
}

type concB struct {
	Back *concA `asn1:"optional"`
}

type treeNode struct {
	Val      int
	Children []treeNode
}

type selfPtr *selfPtr

type embeddedBase struct {
	A int
}

func (embeddedBase) ASN1Schema() *asn1.Schema {
	return asn1.ReflectSchema[embeddedBase]()
}

type outerPromotedSchema struct {
	embeddedBase
	Extra string
}

type unexportedInner struct {
	X int
}

type withUnexportedPtr struct {
	*unexportedInner
}

// testCache is a shared zero-value Cache used by binding tests.
var testCache Cache[struct{}]

func testFor[T any](s *asn1.Schema) (*Binding[struct{}], error) {
	return testCache.Bind[T](s)
}

//endregion

func TestForScalarTypes(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)

	t.Run("bool", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[bool](nil)
		if err != nil {
			t.Fatalf("For[bool] error = %v", err)
		}
		if b.Kind != KindBool {
			t.Errorf("Kind = %v, want KindBool", b.Kind)
		}
		var x bool
		if err := b.Set(reflect.ValueOf(&x).Elem(), BoolValue(true)); err != nil {
			t.Fatalf("Set error = %v", err)
		}
		if !x {
			t.Fatal("x = false, want true")
		}
		v, err := b.Get(reflect.ValueOf(x))
		if err != nil || !v.Bool() {
			t.Fatalf("Get = %v, %v", v, err)
		}
		if err := b.Set(reflect.ValueOf(&x).Elem(), Int64Value(1)); err == nil {
			t.Error("expected error assigning Int64 to bool")
		}
	})

	t.Run("defined bool", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[customBool](&asn1.Schema{Builtin: asn1.BuiltinBoolean})
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		var x customBool
		if err := b.Set(reflect.ValueOf(&x).Elem(), BoolValue(true)); err != nil || !x {
			t.Fatalf("Set = %v, err = %v", x, err)
		}
	})

	t.Run("signed ints and overflow", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[int8](nil)
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		if b.Kind != KindInt64 {
			t.Errorf("Kind = %v, want KindInt64", b.Kind)
		}
		var x int8
		rv := reflect.ValueOf(&x).Elem()
		if err := b.Set(rv, Int64Value(-128)); err != nil || x != -128 {
			t.Fatalf("Set(-128) = %d, %v", x, err)
		}
		if err := b.Set(rv, Uint64Value(127)); err != nil || x != 127 {
			t.Fatalf("Set(uint 127) = %d, %v", x, err)
		}
		if err := b.Set(rv, BigIntValue(big.NewInt(10))); err != nil || x != 10 {
			t.Fatalf("Set(big 10) = %d, %v", x, err)
		}
		if v, err := b.Get(rv); err != nil || v.Int64() != 10 {
			t.Fatalf("Get = %v, %v", v, err)
		}
		for _, bad := range []Value{
			Int64Value(128),
			Uint64Value(math.MaxUint64),
			BigIntValue(new(big.Int).Lsh(big.NewInt(1), 80)),
			StringValue("1"),
		} {
			if err := b.Set(rv, bad); err == nil {
				t.Errorf("expected error for %v", bad.Kind())
			}
		}
	})

	t.Run("unsigned ints and overflow", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[uint8](nil)
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		if b.Kind != KindUint64 {
			t.Errorf("Kind = %v, want KindUint64", b.Kind)
		}
		var x uint8
		rv := reflect.ValueOf(&x).Elem()
		if err := b.Set(rv, Uint64Value(255)); err != nil || x != 255 {
			t.Fatalf("Set(255) = %d, %v", x, err)
		}
		if err := b.Set(rv, Int64Value(42)); err != nil || x != 42 {
			t.Fatalf("Set(int 42) = %d, %v", x, err)
		}
		if err := b.Set(rv, BigIntValue(big.NewInt(7))); err != nil || x != 7 {
			t.Fatalf("Set(big 7) = %d, %v", x, err)
		}
		if v, err := b.Get(rv); err != nil || v.Uint64() != 7 {
			t.Fatalf("Get = %v, %v", v, err)
		}
		for _, bad := range []Value{
			Int64Value(-1),
			Uint64Value(256),
			BigIntValue(big.NewInt(-1)),
			BigIntValue(new(big.Int).Lsh(big.NewInt(1), 80)),
			BoolValue(true),
		} {
			if err := b.Set(rv, bad); err == nil {
				t.Errorf("expected error for %v", bad.Kind())
			}
		}
	})

	t.Run("enum validator", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[validEnum](nil)
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		var e validEnum
		rv := reflect.ValueOf(&e).Elem()
		if err := b.Set(rv, Int64Value(2)); err != nil {
			t.Fatalf("Set(2) error = %v", err)
		}
		if err := b.Set(rv, Int64Value(9)); err == nil {
			t.Error("expected IsValid error on Set(9)")
		}
		if _, err := b.Get(reflect.ValueOf(validEnum(9))); err == nil {
			t.Error("expected IsValid error on Get(9)")
		}

		bu, err := testFor[ptrValidUint](nil)
		if err != nil {
			t.Fatalf("For[ptrValidUint] error = %v", err)
		}
		var u ptrValidUint
		if err := bu.Set(reflect.ValueOf(&u).Elem(), Uint64Value(20)); err == nil {
			t.Error("expected pointer-receiver IsValid error on Set(20)")
		}
		if _, err := bu.Get(reflect.ValueOf(ptrValidUint(20))); err == nil {
			t.Error("expected pointer-receiver IsValid error on Get(20)")
		}
	})

	t.Run("big.Int", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[*big.Int](nil)
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		if b.Kind != KindBigInt {
			t.Fatalf("Kind = %v, want KindBigInt", b.Kind)
		}
		var p *big.Int
		dv, err := Alloc(reflect.ValueOf(&p).Elem())
		if err != nil {
			t.Fatalf("Alloc error = %v", err)
		}
		huge := new(big.Int).Lsh(big.NewInt(1), 128)
		if err := b.Set(dv, BigIntValue(huge)); err != nil || p.Cmp(huge) != 0 {
			t.Fatalf("Set(big) = %v, %v", p, err)
		}
		if err := b.Set(dv, Int64Value(-99)); err != nil || p.Int64() != -99 {
			t.Fatalf("Set(i64) = %v, %v", p, err)
		}
		if err := b.Set(dv, Uint64Value(math.MaxUint64)); err != nil || p.Uint64() != math.MaxUint64 {
			t.Fatalf("Set(u64) = %v, %v", p, err)
		}
		if v, err := b.Get(dv); err != nil || v.BigInt().Uint64() != math.MaxUint64 {
			t.Fatalf("Get = %v, %v", v, err)
		}
		if err := b.Set(dv, Float64Value(1)); err == nil {
			t.Error("expected error assigning float to big.Int")
		}
	})

	t.Run("float32 float64 big.Float", func(t *testing.T) {
		t.Parallel()
		b32, err := testFor[float32](nil)
		if err != nil || b32.Kind != KindFloat32 {
			t.Fatalf("For[float32] = %v, %v", b32, err)
		}
		var f32 float32
		rv32 := reflect.ValueOf(&f32).Elem()
		if err := b32.Set(rv32, Float64Value(1.5)); err != nil || f32 != 1.5 {
			t.Fatalf("Set float32 = %v, %v", f32, err)
		}
		if err := b32.Set(rv32, Float64Value(math.Inf(1))); err != nil || !math.IsInf(float64(f32), 1) {
			t.Fatalf("Set +Inf float32 = %v, %v", f32, err)
		}
		if err := b32.Set(rv32, Float64Value(math.MaxFloat64)); err == nil {
			t.Error("expected overflow error for MaxFloat64 into float32")
		}
		if err := b32.Set(rv32, BigFloatValue(big.NewFloat(2.25))); err != nil || f32 != 2.25 {
			t.Fatalf("Set bigFloat into float32 = %v, %v", f32, err)
		}

		b64, err := testFor[float64](nil)
		if err != nil || b64.Kind != KindFloat64 {
			t.Fatalf("For[float64] = %v, %v", b64, err)
		}
		var f64 float64
		rv64 := reflect.ValueOf(&f64).Elem()
		if err := b64.Set(rv64, Float64Value(math.NaN())); err != nil || !math.IsNaN(f64) {
			t.Fatalf("Set NaN float64 = %v, %v", f64, err)
		}
		tooBig, _, _ := new(big.Float).SetPrec(64).Parse("1e400", 10)
		if err := b64.Set(rv64, BigFloatValue(tooBig)); err == nil {
			t.Error("expected overflow error for 1e400 into float64")
		}

		bbf, err := testFor[big.Float](nil)
		if err != nil || bbf.Kind != KindBigFloat {
			t.Fatalf("For[big.Float] = %v, %v", bbf, err)
		}
		var bf big.Float
		rvbf := reflect.ValueOf(&bf).Elem()
		if err := bbf.Set(rvbf, Float64Value(3.5)); err != nil {
			t.Fatalf("Set big.Float = %v", err)
		}
		if v, err := bbf.Get(rvbf); err != nil || !v.Equal(Float64Value(3.5)) {
			t.Fatalf("Get big.Float = %v, %v", v, err)
		}
		if err := bbf.Set(rvbf, Float64Value(math.NaN())); err == nil {
			t.Error("expected error setting NaN on big.Float")
		}
	})

	t.Run("OCTET STRING variants", func(t *testing.T) {
		t.Parallel()
		// []byte
		bs, err := testFor[[]byte](nil)
		if err != nil || bs.Kind != KindBytes {
			t.Fatalf("For[[]byte] = %v, %v", bs, err)
		}
		var dst []byte
		if err := bs.Set(reflect.ValueOf(&dst).Elem(), BytesValue([]byte{1, 2})); err != nil || !bytes.Equal(dst, []byte{1, 2}) {
			t.Fatalf("Set nil []byte = %x, %v", dst, err)
		}
		// Reuse existing slice backing array
		buf := make([]byte, 4)
		origPtr := &buf[0]
		if err := bs.Set(reflect.ValueOf(&buf).Elem(), BytesValue([]byte{9, 8})); err != nil || !bytes.Equal(buf, []byte{9, 8}) || &buf[0] != origPtr {
			t.Fatalf("Set existing []byte = %x, %v", buf, err)
		}

		// [3]byte (addressable & unaddressable Get, exact-length Set)
		ba, err := testFor[[3]byte](nil)
		if err != nil {
			t.Fatalf("For[[3]byte] error = %v", err)
		}
		arr := [3]byte{4, 5, 6}
		if v, err := ba.Get(reflect.ValueOf(arr)); err != nil || !bytes.Equal(v.Bytes(), []byte{4, 5, 6}) {
			t.Fatalf("Get unaddressable [3]byte = %x, %v", v.Bytes(), err)
		}
		if v, err := ba.Get(reflect.ValueOf(&arr).Elem()); err != nil || !bytes.Equal(v.Bytes(), []byte{4, 5, 6}) {
			t.Fatalf("Get addressable [3]byte = %x, %v", v.Bytes(), err)
		}
		if err := ba.Set(reflect.ValueOf(&arr).Elem(), BytesValue([]byte{7, 8, 9})); err != nil || arr != [3]byte{7, 8, 9} {
			t.Fatalf("Set [3]byte = %v, %v", arr, err)
		}
		if err := ba.Set(reflect.ValueOf(&arr).Elem(), BytesValue([]byte{1, 2})); err == nil {
			t.Error("expected too-short error for [3]byte")
		}
		if err := ba.Set(reflect.ValueOf(&arr).Elem(), BytesValue([]byte{1, 2, 3, 4})); err == nil {
			t.Error("expected too-long error for [3]byte")
		}

		// BinaryMarshaler / BinaryUnmarshaler
		bb, err := testFor[binFull](nil)
		if err != nil {
			t.Fatalf("For[binFull] error = %v", err)
		}
		var bf binFull
		if err := bb.Set(reflect.ValueOf(&bf).Elem(), BytesValue([]byte{0xCA, 0xFE})); err != nil || !bytes.Equal(bf.data, []byte{0xCA, 0xFE}) {
			t.Fatalf("Set binFull = %x, %v", bf.data, err)
		}
		if v, err := bb.Get(reflect.ValueOf(bf)); err != nil || !bytes.Equal(v.Bytes(), []byte{0xCA, 0xFE}) {
			t.Fatalf("Get binFull = %x, %v", v.Bytes(), err)
		}

		// Marshal-only & Unmarshal-only
		bmo, err := testFor[binMarshalOnly](nil)
		if err != nil || bmo.Get == nil || bmo.Set != nil {
			t.Fatalf("For[binMarshalOnly] = %+v, %v", bmo, err)
		}
		if _, err := bmo.Get(reflect.ValueOf(binMarshalOnly{err: errors.New("boom")})); err == nil {
			t.Error("expected MarshalBinary error")
		}
		buo, err := testFor[binUnmarshalOnly](nil)
		if err != nil || buo.Get != nil || buo.Set == nil {
			t.Fatalf("For[binUnmarshalOnly] = %+v, %v", buo, err)
		}

		// Custom byte slice with MarshalBinary takes precedence over raw slice bytes.
		bcb, err := testFor[customBytesBin](&asn1.Schema{Builtin: asn1.BuiltinOctetString})
		if err != nil {
			t.Fatalf("For[customBytesBin] error = %v", err)
		}
		if v, err := bcb.Get(reflect.ValueOf(customBytesBin{1, 2})); err != nil || !bytes.Equal(v.Bytes(), []byte{0xFF}) {
			t.Fatalf("Get customBytesBin = %x, %v", v.Bytes(), err)
		}

		// time.Time explicitly bound to OCTET STRING uses BinaryMarshaler/BinaryUnmarshaler.
		btBin, err := testFor[time.Time](&asn1.Schema{Builtin: asn1.BuiltinOctetString})
		if err != nil {
			t.Fatalf("For[time.Time](OctetString) error = %v", err)
		}
		tb, err := btBin.Get(reflect.ValueOf(now))
		if err != nil {
			t.Fatalf("Get time.Time as OctetString error = %v", err)
		}
		var roundTrip time.Time
		if err := btBin.Set(reflect.ValueOf(&roundTrip).Elem(), tb); err != nil || !roundTrip.Equal(now) {
			t.Fatalf("Set time.Time from OctetString = %v, %v", roundTrip, err)
		}
	})

	t.Run("strings", func(t *testing.T) {
		t.Parallel()
		stringCases := []struct {
			builtin asn1.Builtin
			valid   string
			invalid string
		}{
			{asn1.BuiltinUTF8String, "héllo", "\xff"},
			{asn1.BuiltinNumericString, "123 45", "abc"},
			{asn1.BuiltinPrintableString, "Hello, 123", "bad@char"},
			{asn1.BuiltinIA5String, "hi@example.com", "ä"},
			{asn1.BuiltinVisibleString, "hi!", "\x00"},
			{asn1.BuiltinUniversalString, "😀", "\xff"},
			{asn1.BuiltinBMPString, "héllo", "😀"},
		}
		for _, tc := range stringCases {
			b, err := testFor[customString](&asn1.Schema{Builtin: tc.builtin})
			if err != nil || b.Kind != KindString {
				t.Fatalf("For[customString](%s) = %v, %v", tc.builtin, b, err)
			}
			var s customString
			if err := b.Set(reflect.ValueOf(&s).Elem(), StringValue(tc.valid)); err != nil || string(s) != tc.valid {
				t.Fatalf("Set(%s) = %q, %v", tc.builtin, s, err)
			}
			if v, err := b.Get(reflect.ValueOf(s)); err != nil || v.Str() != tc.valid {
				t.Fatalf("Get(%s) = %v, %v", tc.builtin, v, err)
			}
			if _, err := b.Get(reflect.ValueOf(customString(tc.invalid))); err == nil {
				t.Errorf("Get(%s, %q) succeeded, want error", tc.builtin, tc.invalid)
			}
			if err := b.Set(reflect.ValueOf(&s).Elem(), StringValue(tc.invalid)); err == nil {
				t.Errorf("Set(%s, %q) succeeded, want error", tc.builtin, tc.invalid)
			}
		}
	})

	t.Run("times and duration", func(t *testing.T) {
		t.Parallel()
		badZone := time.FixedZone("bad", 30) // not a whole number of minutes
		timeCases := []struct {
			builtin asn1.Builtin
			valid   time.Time
			invalid time.Time
		}{
			{asn1.BuiltinTime, now, time.Date(2025, 1, 1, 0, 0, 0, 0, badZone)},
			{asn1.BuiltinUTCTime, now, time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC)},
			{asn1.BuiltinGeneralizedTime, now, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)},
			{asn1.BuiltinDate, time.Date(2025, 3, 4, 0, 0, 0, 0, asn1.LocalTime), now},
			{asn1.BuiltinTimeOfDay, time.Date(1, 1, 1, 5, 6, 7, 0, asn1.LocalTime), now},
			{asn1.BuiltinDateTime, now, time.Date(2025, 3, 4, 5, 6, 7, 1, time.UTC)},
		}
		for _, tc := range timeCases {
			b, err := testFor[customTime](&asn1.Schema{Builtin: tc.builtin})
			if err != nil || b.Kind != KindTime {
				t.Fatalf("For[customTime](%s) = %v, %v", tc.builtin, b, err)
			}
			var ct customTime
			if err := b.Set(reflect.ValueOf(&ct).Elem(), TimeValue(tc.valid)); err != nil || !time.Time(ct).Equal(tc.valid) {
				t.Fatalf("Set(%s) = %v, %v", tc.builtin, ct, err)
			}
			if v, err := b.Get(reflect.ValueOf(&ct).Elem()); err != nil || !v.Time().Equal(tc.valid) {
				t.Fatalf("Get(%s) = %v, %v", tc.builtin, v, err)
			}
			if _, err := b.Get(reflect.ValueOf(customTime(tc.invalid))); err == nil {
				t.Errorf("Get(%s, %v) succeeded, want error", tc.builtin, tc.invalid)
			}
			if err := b.Set(reflect.ValueOf(&ct).Elem(), TimeValue(tc.invalid)); err == nil {
				t.Errorf("Set(%s, %v) succeeded, want error", tc.builtin, tc.invalid)
			}
		}

		bd, err := testFor[customDuration](&asn1.Schema{Builtin: asn1.BuiltinDuration})
		if err != nil || bd.Kind != KindDuration {
			t.Fatalf("For[customDuration] = %v, %v", bd, err)
		}
		var d customDuration
		if err := bd.Set(reflect.ValueOf(&d).Elem(), DurationValue(3*time.Second)); err != nil || time.Duration(d) != 3*time.Second {
			t.Fatalf("Set duration = %v, %v", d, err)
		}
		if v, err := bd.Get(reflect.ValueOf(d)); err != nil || v.Duration() != 3*time.Second {
			t.Fatalf("Get duration = %v, %v", v, err)
		}
		if _, err := bd.Get(reflect.ValueOf(customDuration(-time.Second))); err == nil {
			t.Error("expected error getting negative duration")
		}
		if err := bd.Set(reflect.ValueOf(&d).Elem(), DurationValue(-time.Second)); err == nil {
			t.Error("expected error setting negative duration")
		}
		if bInt64, err := testFor[int64](&asn1.Schema{Builtin: asn1.BuiltinDuration}); err != nil || bInt64.Kind != KindDuration {
			t.Errorf("Bind[int64](DURATION) = %v, %v; want KindDuration", bInt64, err)
		}
		if _, err := testFor[int32](&asn1.Schema{Builtin: asn1.BuiltinDuration}); err == nil {
			t.Error("expected int32 to fail binding to DURATION")
		}
	})

	t.Run("BitString OID RelativeOID Null", func(t *testing.T) {
		t.Parallel()
		bbs, err := testFor[customBitString](&asn1.Schema{Builtin: asn1.BuiltinBitString})
		if err != nil || bbs.Kind != KindBitString {
			t.Fatalf("For[customBitString] = %v, %v", bbs, err)
		}
		var cbs customBitString
		wantBS := asn1.BitString{Bytes: []byte{0xC0}, BitLength: 2}
		if err := bbs.Set(reflect.ValueOf(&cbs).Elem(), BitStringValue(wantBS)); err != nil || cbs.BitLength != 2 {
			t.Fatalf("Set customBitString = %+v, %v", cbs, err)
		}
		if v, err := bbs.Get(reflect.ValueOf(cbs)); err != nil || !v.Equal(BitStringValue(wantBS)) {
			t.Fatalf("Get customBitString = %+v, %v", v, err)
		}
		if _, err := bbs.Get(reflect.ValueOf(customBitString{BitLength: -1})); err == nil {
			t.Error("expected error getting invalid BitString")
		}

		boid, err := testFor[customOID](&asn1.Schema{Builtin: asn1.BuiltinOID})
		if err != nil || boid.Kind != KindOID {
			t.Fatalf("For[customOID] = %v, %v", boid, err)
		}
		var coid customOID
		if err := boid.Set(reflect.ValueOf(&coid).Elem(), OIDValue(asn1.ObjectIdentifier{1, 2})); err != nil || !slices.Equal(coid, customOID{1, 2}) {
			t.Fatalf("Set customOID = %v, %v", coid, err)
		}
		if v, err := boid.Get(reflect.ValueOf(coid)); err != nil || !slices.Equal(v.OID(), asn1.ObjectIdentifier{1, 2}) {
			t.Fatalf("Get customOID = %v, %v", v, err)
		}
		if _, err := boid.Get(reflect.ValueOf(customOID{3, 0})); err == nil {
			t.Error("expected error getting invalid ObjectIdentifier")
		}
		if err := boid.Set(reflect.ValueOf(&coid).Elem(), OIDValue(asn1.ObjectIdentifier{3, 0})); err == nil {
			t.Error("expected error setting invalid ObjectIdentifier")
		}

		broid, err := testFor[customRelativeOID](&asn1.Schema{Builtin: asn1.BuiltinRelativeOID})
		if err != nil || broid.Kind != KindRelativeOID {
			t.Fatalf("For[customRelativeOID] = %v, %v", broid, err)
		}
		var croid customRelativeOID
		if err := broid.Set(reflect.ValueOf(&croid).Elem(), RelativeOIDValue(asn1.RelativeOID{5, 6})); err != nil || !slices.Equal(croid, customRelativeOID{5, 6}) {
			t.Fatalf("Set customRelativeOID = %v, %v", croid, err)
		}
		if v, err := broid.Get(reflect.ValueOf(croid)); err != nil || !slices.Equal(v.RelativeOID(), asn1.RelativeOID{5, 6}) {
			t.Fatalf("Get customRelativeOID = %v, %v", v, err)
		}
		if _, err := broid.Get(reflect.ValueOf(customRelativeOID{})); err == nil {
			t.Error("expected error getting empty RelativeOID")
		}
		if err := broid.Set(reflect.ValueOf(&croid).Elem(), RelativeOIDValue(asn1.RelativeOID{})); err == nil {
			t.Error("expected error setting empty RelativeOID")
		}

		bnull, err := testFor[customEmpty](&asn1.Schema{Builtin: asn1.BuiltinNull})
		if err != nil || bnull.Kind != KindNull {
			t.Fatalf("For[customEmpty] = %v, %v", bnull, err)
		}
		var ce customEmpty
		if err := bnull.Set(reflect.ValueOf(&ce).Elem(), NullValue()); err != nil {
			t.Fatalf("Set customEmpty error = %v", err)
		}
		if v, err := bnull.Get(reflect.ValueOf(ce)); err != nil || v.Kind() != KindNull {
			t.Fatalf("Get customEmpty = %v, %v", v, err)
		}
	})
}

func TestPointersAndOpen(t *testing.T) {
	t.Parallel()

	b, err := testFor[**int](nil)
	if err != nil {
		t.Fatalf("For[**int] error = %v", err)
	}
	bInt, err := testFor[int](nil)
	if err != nil || b != bInt {
		t.Fatalf("For[**int] = %p, want For[int] = %p, err = %v", b, bInt, err)
	}
	if b.Kind != KindInt64 {
		t.Fatalf("Kind = %v, want KindInt64", b.Kind)
	}
	var pp **int
	if _, err := Deref(reflect.ValueOf(pp)); err == nil {
		t.Error("expected nil pointer error on Deref")
	}
	if _, err := Alloc(reflect.ValueOf(pp)); err == nil {
		t.Error("expected unsettable pointer error on Alloc")
	}
	if _, err := Alloc(reflect.ValueOf(5)); err == nil {
		t.Error("expected unsettable value error on Alloc")
	}
	if _, err := Alloc(reflect.ValueOf(struct{ A any }{}).Field(0)); err == nil {
		t.Error("expected unsettable interface error on Alloc")
	}
	if _, err := Alloc(reflect.Value{}); err == nil {
		t.Error("expected invalid value error on Alloc")
	}
	dv, err := Alloc(reflect.ValueOf(&pp).Elem())
	if err != nil {
		t.Fatalf("Alloc error = %v", err)
	}
	if err := b.Set(dv, Int64Value(77)); err != nil || pp == nil || *pp == nil || **pp != 77 {
		t.Fatalf("Alloc+Set failed: pp=%v, err=%v", pp, err)
	}
	rv, err := Deref(reflect.ValueOf(pp))
	if err != nil {
		t.Fatalf("Deref error = %v", err)
	}
	if v, err := b.Get(rv); err != nil || v.Int64() != 77 {
		t.Fatalf("Get after Deref = %v, %v", v, err)
	}

	// Self-referential pointer to interface: var v any; v = &v
	ba, err := testFor[*any](nil)
	if err != nil || !ba.IsDeferred() {
		t.Fatalf("For[*any] = %+v, %v", ba, err)
	}
	var selfAny any
	selfAny = &selfAny
	pAny := selfAny.(*any)
	if _, err := Deref(reflect.ValueOf(pAny)); err == nil {
		t.Error("expected self-referential error on Deref")
	}
	av, err := Alloc(reflect.ValueOf(pAny))
	if err != nil || av.Kind() != reflect.Interface || !av.IsNil() {
		t.Fatalf("Alloc self-ref = %v, %v", av, err)
	}

	// Nil interface in Deref and nil concrete pointer inside interface in Alloc.
	var nilAny any
	if _, err := Deref(reflect.ValueOf(&nilAny).Elem()); err == nil {
		t.Error("expected nil interface error on Deref")
	}
	var anyNilInt any = (*int)(nil)
	dvInt, err := Alloc(reflect.ValueOf(&anyNilInt).Elem())
	if err != nil || dvInt.Kind() != reflect.Int {
		t.Fatalf("Alloc any((*int)(nil)) = %v, %v", dvInt, err)
	}
	dvInt.SetInt(99)
	if p, ok := anyNilInt.(*int); !ok || p == nil || *p != 99 {
		t.Fatalf("anyNilInt after Alloc+SetInt = %#v", anyNilInt)
	}

	// Self-referential pointer type rejected
	if _, err := testFor[selfPtr](&asn1.Schema{Builtin: asn1.BuiltinInteger}); err == nil {
		t.Error("expected error for self-pointer type")
	}
	var cycP selfPtr
	cycP = &cycP
	if _, err := Alloc(reflect.ValueOf(&cycP).Elem()); err == nil {
		t.Error("expected cycle error for Alloc(selfPtr)")
	}

	// Deferred / interface types
	bOpen, err := testFor[any](nil)
	if err != nil || !bOpen.IsDeferred() {
		t.Fatalf("For[any] = %+v, %v", bOpen, err)
	}
	bAnyInt, err := testFor[any](&asn1.Schema{Builtin: asn1.BuiltinInteger})
	if err != nil || !bAnyInt.IsDeferred() {
		t.Fatalf("For[any](Integer) = %+v, %v", bAnyInt, err)
	}
	if _, err := testFor[int](&asn1.Schema{Builtin: asn1.BuiltinOpen}); err == nil {
		t.Error("expected error binding concrete int to BuiltinOpen")
	}
}

func TestValuerAndValueSetter(t *testing.T) {
	t.Parallel()

	b, err := testFor[valuerSetterMap](nil)
	if err != nil {
		t.Fatalf("For[valuerSetterMap] error = %v", err)
	}
	if b.Valuer == nil || b.ValueSetter == nil {
		t.Fatalf("expected Valuer and ValueSetter hooks: %+v", b)
	}
	m := valuerSetterMap{"v": 99}
	got, err := b.Valuer(reflect.ValueOf(m))
	if err != nil || got != 99 {
		t.Fatalf("Valuer = %v, %v", got, err)
	}
	var dst valuerSetterMap
	err = b.ValueSetter(reflect.ValueOf(&dst).Elem(), func(target any) error {
		*target.(*int) = 123
		return nil
	})
	if err != nil || dst["v"] != 123 {
		t.Fatalf("ValueSetter = %v, %v", dst, err)
	}

	// Partial implementations (non-matching underlying struct)
	bvo, err := testFor[valuerOnly](&asn1.Schema{Builtin: asn1.BuiltinInteger})
	if err != nil || bvo.Valuer == nil || bvo.ValueSetter != nil || bvo.Set != nil {
		t.Fatalf("For[valuerOnly] = %+v, %v", bvo, err)
	}
	if x, err := bvo.Valuer(reflect.ValueOf(valuerOnly{n: 5})); err != nil || x != 10 {
		t.Fatalf("valuerOnly = %v, %v", x, err)
	}

	bso, err := testFor[setterOnly](&asn1.Schema{Builtin: asn1.BuiltinInteger})
	if err != nil || bso.Valuer != nil || bso.ValueSetter == nil || bso.Get != nil {
		t.Fatalf("For[setterOnly] = %+v, %v", bso, err)
	}
	var so setterOnly
	err = bso.ValueSetter(reflect.ValueOf(&so).Elem(), func(target any) error {
		*target.(*int) = 7
		return nil
	})
	if err != nil || so.n != 8 {
		t.Fatalf("setterOnly = %+v, %v", so, err)
	}

	intDefaultSchema := &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "c", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 1},
		},
	}

	// Interface holding a Valuer / ValueSetter works in one step without chaining.
	type withAnyInt struct{ C any }
	bai, err := testFor[withAnyInt](intDefaultSchema)
	if err != nil {
		t.Fatalf("For[withAnyInt] error = %v", err)
	}
	if p, err := bai.Components[0].Present(reflect.ValueOf(withAnyInt{C: valuerSetterMap{"v": 1}})); err != nil || p {
		t.Errorf("any(Valuer) matching default: Present = %v, %v; want false, nil", p, err)
	}
	vsTarget := valuerSetterMap{"v": 0}
	dstAny := withAnyInt{C: &vsTarget}
	if err := bai.Components[0].SetDefault(reflect.ValueOf(&dstAny).Elem()); err != nil || vsTarget["v"] != 1 {
		t.Fatalf("SetDefault into any(*ValueSetter) = %v, %v", vsTarget, err)
	}

	// Valuer / ValueSetter chaining and interface targets are rejected.
	intSchema := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	bcv, err := testFor[chainedValuer](intSchema)
	if err != nil {
		t.Fatalf("Bind[chainedValuer] error = %v", err)
	}
	if _, err := bcv.readScalar(reflect.ValueOf(chainedValuer{})); err == nil {
		t.Error("expected error for chainedValuer")
	}
	biv, err := testFor[interfacePtrValuer](intSchema)
	if err != nil {
		t.Fatalf("Bind[interfacePtrValuer] error = %v", err)
	}
	if _, err := biv.readScalar(reflect.ValueOf(interfacePtrValuer{})); err == nil {
		t.Error("expected error for interfacePtrValuer")
	}
	type withChainedSetter struct{ C chainedSetter }
	bcs, err := testFor[withChainedSetter](intDefaultSchema)
	if err != nil {
		t.Fatalf("For[withChainedSetter] error = %v", err)
	}
	var wcs withChainedSetter
	if err := bcs.Components[0].SetDefault(reflect.ValueOf(&wcs).Elem()); err == nil {
		t.Error("expected error for chainedSetter")
	}
	type withIfaceTargetSetter struct{ C interfaceTargetSetter }
	bits, err := testFor[withIfaceTargetSetter](intDefaultSchema)
	if err != nil {
		t.Fatalf("For[withIfaceTargetSetter] error = %v", err)
	}
	var wits withIfaceTargetSetter
	if err := bits.Components[0].SetDefault(reflect.ValueOf(&wits).Elem()); err == nil {
		t.Error("expected error for interfaceTargetSetter")
	}
}

func TestStructOptionalDefaultGroupsAndEmbedded(t *testing.T) {
	t.Parallel()

	t.Run("embedded inline optional and schema authority", func(t *testing.T) {
		t.Parallel()
		type inlineSub struct {
			B *string
		}
		type EmbeddedSub struct {
			A int
		}
		type S struct {
			*EmbeddedSub
			Sub inlineSub `asn1:"inline"`
			C   []byte
			D   int // non-nilable bound to OPTIONAL schema component
		}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinSet, // schema authoritative: SET even though struct has no tags
			Components: []asn1.Component{
				{Name: "a", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
				{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinIA5String}, Optional: true},
				{Name: "c", Schema: &asn1.Schema{Builtin: asn1.BuiltinOctetString}, Optional: true},
				{Name: "d", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Optional: true},
			},
		}
		b, err := testFor[S](schema)
		if err != nil {
			t.Fatalf("For[S] error = %v", err)
		}
		if len(b.Components) != 4 {
			t.Fatalf("len(Components) = %d, want 4", len(b.Components))
		}

		// Nil embedded pointer errors on encode (Present / Field(alloc=false)), allocates on decode (Field(alloc=true)).
		var zeroS S
		if _, err := b.Components[0].Present(reflect.ValueOf(zeroS)); err == nil {
			t.Error("expected error for nil embedded pointer on Present")
		}
		if _, err := b.Components[0].Field(reflect.ValueOf(zeroS), false); err == nil {
			t.Error("expected error for nil embedded pointer on Field(false)")
		}
		fv0, err := b.Components[0].Field(reflect.ValueOf(&zeroS).Elem(), true)
		if err != nil || zeroS.EmbeddedSub == nil {
			t.Fatalf("Field(true) failed: %v", err)
		}
		fv0.SetInt(11)

		// Optional nil pointer / nil slice vs non-nil empty slice / non-nilable field
		if p, err := b.Components[1].Present(reflect.ValueOf(zeroS)); err != nil || p {
			t.Errorf("nil *string Present = %v, %v; want false, nil", p, err)
		}
		if p, err := b.Components[2].Present(reflect.ValueOf(zeroS)); err != nil || p {
			t.Errorf("nil []byte Present = %v, %v; want false, nil", p, err)
		}
		zeroS.C = []byte{} // non-nil empty slice IS present
		if p, err := b.Components[2].Present(reflect.ValueOf(zeroS)); err != nil || !p {
			t.Errorf("empty []byte Present = %v, %v; want true, nil", p, err)
		}
		if p, err := b.Components[3].Present(reflect.ValueOf(zeroS)); err != nil || !p {
			t.Errorf("non-nilable optional int Present = %v, %v; want true, nil", p, err)
		}
	})

	t.Run("unexported embedded pointer decode error", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[withUnexportedPtr](nil)
		if err != nil {
			t.Fatalf("For[withUnexportedPtr] error = %v", err)
		}
		var v withUnexportedPtr
		if _, err := b.Components[0].Field(reflect.ValueOf(&v).Elem(), true); err == nil {
			t.Error("expected error allocating unexported embedded pointer")
		}
	})

	t.Run("DEFAULT values with scalars, Valuer, ValueSetter, any, and mutable clones", func(t *testing.T) {
		t.Parallel()
		defaultBytes := []byte{1, 2, 3}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "num", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 42},
				{Name: "ptr", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: int64(7)},
				{Name: "custom", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 9},
				{Name: "bytes", Schema: &asn1.Schema{Builtin: asn1.BuiltinOctetString}, Default: defaultBytes},
				{Name: "open", Schema: &asn1.Schema{Builtin: asn1.BuiltinUTF8String}, Default: "hi"},
			},
		}
		type S struct {
			Num    uint16
			Ptr    *int
			Custom valuerSetterMap
			Bytes  []byte
			Open   any
		}
		b, err := testFor[S](schema)
		if err != nil {
			t.Fatalf("For[S] error = %v", err)
		}

		// Present returns false when matching default (across int/uint16, ptr, Valuer)
		seven := 7
		s := S{
			Num:    42,
			Ptr:    &seven,
			Custom: valuerSetterMap{"v": 9},
			Bytes:  []byte{1, 2, 3},
			Open:   "hi",
		}
		for i := range b.Components {
			if p, err := b.Components[i].Present(reflect.ValueOf(s)); err != nil || p {
				t.Errorf("component %d matching default: Present = %v, %v; want false, nil", i, p, err)
			}
		}

		// Present returns an error for a nil pointer or nil interface on a DEFAULT component.
		if _, err := b.Components[1].Present(reflect.ValueOf(S{})); err == nil {
			t.Error("component 1 nil pointer on DEFAULT: Present error = nil, want error")
		}
		if _, err := b.Components[4].Present(reflect.ValueOf(S{})); err == nil {
			t.Error("component 4 nil interface on DEFAULT: Present error = nil, want error")
		}

		// Present returns true when differing from default
		eight := 8
		s2 := S{
			Num:    43,
			Ptr:    &eight,
			Custom: valuerSetterMap{"v": 10},
			Bytes:  []byte{1, 2},
			Open:   "bye",
		}
		for i := range b.Components {
			if p, err := b.Components[i].Present(reflect.ValueOf(s2)); err != nil || !p {
				t.Errorf("component %d non-default: Present = %v, %v; want true, nil", i, p, err)
			}
		}

		// SetDefault populates all fields and clones mutable slice defaults
		var dst S
		rv := reflect.ValueOf(&dst).Elem()
		for i := range b.Components {
			if err := b.Components[i].SetDefault(rv); err != nil {
				t.Fatalf("component %d SetDefault error = %v", i, err)
			}
		}
		if dst.Num != 42 || dst.Ptr == nil || *dst.Ptr != 7 || dst.Custom["v"] != 9 || !bytes.Equal(dst.Bytes, []byte{1, 2, 3}) || dst.Open != "hi" {
			t.Fatalf("SetDefault result = %+v", dst)
		}
		dst.Bytes[0] = 0xFF
		if defaultBytes[0] != 1 {
			t.Error("mutating decoded default mutated schema Default slice")
		}

		// Mutating original schema Default slice after Bind does not corrupt cached default.
		defaultBytes[1] = 0xAA
		var dstClone S
		if err := b.Components[3].SetDefault(reflect.ValueOf(&dstClone).Elem()); err != nil || !bytes.Equal(dstClone.Bytes, []byte{1, 2, 3}) {
			t.Errorf("SetDefault after mutating schema Default = %v, err=%v; want [1 2 3]", dstClone.Bytes, err)
		}
		defaultBytes[1] = 2

		// SetDefault into non-nil any (value and pointer)
		var dst2 S
		dst2.Open = "old"
		if err := b.Components[4].SetDefault(reflect.ValueOf(&dst2).Elem()); err != nil || dst2.Open != "hi" {
			t.Fatalf("SetDefault into non-nil any = %v, %v", dst2.Open, err)
		}
		strTarget := "old"
		dst2.Open = &strTarget
		if err := b.Components[4].SetDefault(reflect.ValueOf(&dst2).Elem()); err != nil || strTarget != "hi" {
			t.Fatalf("SetDefault into pointer in any = %q, %v", strTarget, err)
		}

		// Pointers to interfaces inside any: follow on Present and SetDefault.
		var inner any = "hi"
		dst2.Open = &inner
		if p, err := b.Components[4].Present(reflect.ValueOf(dst2)); err != nil || p {
			t.Errorf("any(&inner == default) Present = %v, %v; want false, nil", p, err)
		}
		inner = "other"
		if p, err := b.Components[4].Present(reflect.ValueOf(dst2)); err != nil || !p {
			t.Errorf("any(&inner != default) Present = %v, %v; want true, nil", p, err)
		}
		inner = nil
		if err := b.Components[4].SetDefault(reflect.ValueOf(&dst2).Elem()); err != nil || inner != "hi" || dst2.Open != &inner {
			t.Fatalf("SetDefault into any(&nilInner) = %v (inner=%v), err=%v", dst2.Open, inner, err)
		}
		// Nil pointer to interface inside any: error on Present, allocate on SetDefault.
		dst2.Open = (*any)(nil)
		if _, err := b.Components[4].Present(reflect.ValueOf(dst2)); err == nil {
			t.Error("expected error for any((*any)(nil)) Present")
		}
		if err := b.Components[4].SetDefault(reflect.ValueOf(&dst2).Elem()); err != nil {
			t.Fatalf("SetDefault into any((*any)(nil)) error = %v", err)
		}
		if p, ok := dst2.Open.(*any); !ok || p == nil || *p != "hi" {
			t.Fatalf("SetDefault into any((*any)(nil)) = %#v", dst2.Open)
		}
		// Cyclic pointers to interface: error on Present, break cycle on SetDefault.
		dst2.Open = &dst2.Open
		if _, err := b.Components[4].Present(reflect.ValueOf(dst2)); err == nil {
			t.Error("expected error for self-referential any Present")
		}
		if err := b.Components[4].SetDefault(reflect.ValueOf(&dst2).Elem()); err != nil || dst2.Open != "hi" {
			t.Fatalf("SetDefault into self-referential any = %v, err=%v", dst2.Open, err)
		}
		var cycleB any
		dst2.Open = &cycleB
		cycleB = &dst2.Open
		if _, err := b.Components[4].Present(reflect.ValueOf(dst2)); err == nil {
			t.Error("expected error for 2-step cyclic any Present")
		}
		if err := b.Components[4].SetDefault(reflect.ValueOf(&dst2).Elem()); err != nil || dst2.Open != "hi" {
			t.Fatalf("SetDefault into 2-step cyclic any = %v, err=%v", dst2.Open, err)
		}

		// Default into nil any uses the schema's builtin Go type (int for INTEGER, asn1.Enumerated for ENUMERATED).
		type anyDefaults struct {
			Int  any
			Enum any
			Big  any
		}
		huge := new(big.Int).Lsh(big.NewInt(1), 80)
		bAnyDef, err := testFor[anyDefaults](&asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "int", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: uint8(7)},
				{Name: "enum", Schema: &asn1.Schema{Builtin: asn1.BuiltinEnumerated}, Default: int64(2)},
				{Name: "big", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: huge},
			},
		})
		if err != nil {
			t.Fatalf("Bind[anyDefaults] error = %v", err)
		}
		var ad anyDefaults
		rvAD := reflect.ValueOf(&ad).Elem()
		if err := bAnyDef.Components[0].SetDefault(rvAD); err != nil || ad.Int != int(7) {
			t.Fatalf("INTEGER default into any = %#v (%T), err=%v; want int(7)", ad.Int, ad.Int, err)
		}
		if err := bAnyDef.Components[1].SetDefault(rvAD); err != nil || ad.Enum != asn1.Enumerated(2) {
			t.Fatalf("ENUMERATED default into any = %#v (%T), err=%v; want asn1.Enumerated(2)", ad.Enum, ad.Enum, err)
		}
		if err := bAnyDef.Components[2].SetDefault(rvAD); err == nil {
			t.Error("expected overflow error decoding huge INTEGER default into any")
		}
	})

	t.Run("extension addition groups", func(t *testing.T) {
		t.Parallel()
		type extGroup struct {
			B int
			C *string `asn1:"optional"`
		}
		type S struct {
			A int
			asn1.Extensible
			G *extGroup `asn1:"group"`
		}
		b, err := testFor[S](nil)
		if err != nil {
			t.Fatalf("For[S] error = %v", err)
		}
		if len(b.Components) != 1 || len(b.Extensions) != 2 || len(b.Components2) != 0 {
			t.Fatalf("lens = (%d, %d, %d), want (1, 2, 0)", len(b.Components), len(b.Extensions), len(b.Components2))
		}

		// Nil group pointer -> group fields absent
		var s S
		if p, err := b.Extensions[0].Present(reflect.ValueOf(s)); err != nil || p {
			t.Errorf("nil group B Present = %v, %v", p, err)
		}
		if p, err := b.Extensions[1].Present(reflect.ValueOf(s)); err != nil || p {
			t.Errorf("nil group C Present = %v, %v", p, err)
		}

		// Non-nil group pointer -> mandatory B present, optional nil C absent
		s.G = &extGroup{B: 5}
		if p, err := b.Extensions[0].Present(reflect.ValueOf(s)); err != nil || !p {
			t.Errorf("present group B Present = %v, %v", p, err)
		}
		if p, err := b.Extensions[1].Present(reflect.ValueOf(s)); err != nil || p {
			t.Errorf("present group nil C Present = %v, %v", p, err)
		}

		// Decode lazily allocates group pointer
		var dst S
		fv, err := b.Extensions[0].Field(reflect.ValueOf(&dst).Elem(), true)
		if err != nil || dst.G == nil {
			t.Fatalf("group Field(true) failed: %v", err)
		}
		fv.SetInt(99)
		if dst.G.B != 99 {
			t.Errorf("dst.G.B = %d, want 99", dst.G.B)
		}

		// Standalone extension additions: mandatory ones stay present even if nil; optional ones omit nil.
		type standaloneExt struct {
			A int
			asn1.Extensible
			L []int
			M *int `asn1:"optional"`
			_ asn1.Extensible
			Z int
		}
		bExt, err := testFor[standaloneExt](nil)
		if err != nil {
			t.Fatalf("Bind[standaloneExt] error = %v", err)
		}
		if len(bExt.Components) != 1 || len(bExt.Extensions) != 2 || len(bExt.Components2) != 1 {
			t.Fatalf("standaloneExt lens = (%d, %d, %d), want (1, 2, 1)", len(bExt.Components), len(bExt.Extensions), len(bExt.Components2))
		}
		var se standaloneExt
		if p, err := bExt.Extensions[0].Present(reflect.ValueOf(se)); err != nil || !p {
			t.Errorf("mandatory extension addition nil slice L Present = %v, %v; want true, nil", p, err)
		}
		if p, err := bExt.Extensions[1].Present(reflect.ValueOf(se)); err != nil || p {
			t.Errorf("optional extension addition nil M Present = %v, %v; want false, nil", p, err)
		}
	})
}

func TestLists(t *testing.T) {
	t.Parallel()

	t.Run("slice and SetOf", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[asn1.SetOf[int]](nil)
		if err != nil {
			t.Fatalf("For[SetOf[int]] error = %v", err)
		}
		if b.Schema.Builtin != asn1.BuiltinSetOf || b.Elem.Binding == nil || b.Elem.Binding.Kind != KindInt64 {
			t.Fatalf("unexpected SetOf binding: %+v", b)
		}

		var dst asn1.SetOf[int]
		rv := reflect.ValueOf(&dst).Elem()
		b.Reset(rv)
		if dst == nil || len(dst) != 0 {
			t.Fatalf("Reset nil slice = %#v", dst)
		}
		for i := range 5 {
			slot, err := b.Append(rv, i)
			if err != nil {
				t.Fatalf("Append(%d) error = %v", i, err)
			}
			if err := b.Elem.Binding.Set(slot, Int64Value(int64(i*10))); err != nil {
				t.Fatalf("Elem.Set error = %v", err)
			}
		}
		if b.Len(rv) != 5 {
			t.Fatalf("Len = %d, want 5", b.Len(rv))
		}
		if b.Elems != nil {
			t.Error("slice Elems should be nil")
		}
		var collected []int64
		for i := range b.Len(rv) {
			v, err := b.Elem.Binding.Get(b.Index(rv, i))
			if err != nil {
				t.Fatalf("Elem.Get error = %v", err)
			}
			collected = append(collected, v.Int64())
		}
		if !slices.Equal(collected, []int64{0, 10, 20, 30, 40}) {
			t.Errorf("collected = %v", collected)
		}

		// Reset clears existing elements and Append zeroes reused slots.
		b.Reset(rv)
		slot, err := b.Append(rv, 0)
		if err != nil || slot.Int() != 0 {
			t.Fatalf("reused slot = %v, %v; want 0", slot, err)
		}
	})

	t.Run("fixed-length array", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[[2]int](nil)
		if err != nil {
			t.Fatalf("For[[2]int] error = %v", err)
		}
		var arr [2]int
		rv := reflect.ValueOf(&arr).Elem()
		if b.Len(rv) != 2 {
			t.Fatalf("Len = %d, want 2", b.Len(rv))
		}
		if b.Reset != nil {
			t.Error("array Reset should be nil")
		}
		s0, err := b.Append(rv, 0)
		if err != nil {
			t.Fatalf("Append(0) error = %v", err)
		}
		s0.SetInt(1)
		if err := b.Finish(rv, 1); err == nil {
			t.Error("expected not-enough-elements error on Finish(1)")
		}
		s1, err := b.Append(rv, 1)
		if err != nil {
			t.Fatalf("Append(1) error = %v", err)
		}
		s1.SetInt(2)
		if _, err := b.Append(rv, 2); err == nil {
			t.Error("expected too-many-elements error on Append(2)")
		}
		if err := b.Finish(rv, 2); err != nil || arr != [2]int{1, 2} {
			t.Fatalf("Finish(2) = %v, arr = %v", err, arr)
		}
	})

	t.Run("iter.Seq", func(t *testing.T) {
		t.Parallel()
		b, err := testFor[iter.Seq[int]](nil)
		if err != nil {
			t.Fatalf("For[iter.Seq[int]] error = %v", err)
		}
		if b.Reset != nil || b.Append != nil {
			t.Error("iter.Seq must not be decodable")
		}
		var nilSeq iter.Seq[int]
		if b.Len(reflect.ValueOf(nilSeq)) != -1 {
			t.Error("iter.Seq Len should be -1")
		}
		for range b.Elems(reflect.ValueOf(nilSeq)) {
			t.Error("nil iter.Seq should yield nothing")
		}
		seq := iter.Seq[int](func(yield func(int) bool) {
			for i := 1; i <= 3; i++ {
				if !yield(i) {
					return
				}
			}
		})
		var got []int64
		for elem := range b.Elems(reflect.ValueOf(seq)) {
			v, _ := b.Elem.Binding.Get(elem)
			got = append(got, v.Int64())
		}
		if !slices.Equal(got, []int64{1, 2, 3}) {
			t.Errorf("iter.Seq got %v, want [1 2 3]", got)
		}
	})

	t.Run("byte slice as SEQUENCE OF INTEGER", func(t *testing.T) {
		t.Parallel()
		s := &asn1.Schema{
			Builtin: asn1.BuiltinSequenceOf,
			Elem:    &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
		}
		b, err := testFor[[]byte](s)
		if err != nil || b.Elem.Binding == nil || b.Elem.Binding.Kind != KindUint64 {
			t.Fatalf("For[[]byte](SequenceOf Integer) = %+v, %v", b, err)
		}
	})
}

func TestRecursiveAndConcurrent(t *testing.T) {
	t.Parallel()

	b, err := testFor[recursiveNode](nil)
	if err != nil {
		t.Fatalf("For[recursiveNode] error = %v", err)
	}
	if b.Components[1].Binding != b {
		t.Error("recursiveNode.Next binding != recursiveNode binding")
	}
	b2, err := testFor[recursiveNode](b.Schema)
	if err != nil || b2 != b {
		t.Errorf("cache hit returned different binding: %p vs %p, err=%v", b2, b, err)
	}

	// Distinct bare built-in schema pointers share one canonical cache entry.
	bIA5a, err := testFor[string](&asn1.Schema{Builtin: asn1.BuiltinIA5String})
	if err != nil {
		t.Fatalf("For[string](IA5String) error = %v", err)
	}
	bIA5b, err := testFor[string](&asn1.Schema{Builtin: asn1.BuiltinIA5String})
	if err != nil || bIA5b != bIA5a {
		t.Errorf("bare built-in schemas did not share cache entry: %p vs %p, err=%v", bIA5b, bIA5a, err)
	}

	ba, err := testFor[mutualA](nil)
	if err != nil {
		t.Fatalf("For[mutualA] error = %v", err)
	}
	bb := ba.Components[0].Binding
	if bb.Components[0].Binding != ba {
		t.Error("mutual recursion cycle not closed")
	}

	bt, err := testFor[treeNode](nil)
	if err != nil {
		t.Fatalf("For[treeNode] error = %v", err)
	}
	if bt.Components[1].Binding.Elem.Binding != bt {
		t.Error("treeNode slice recursion cycle not closed")
	}

	// Concurrent resolution across goroutines (checked under -race).
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			if i%2 == 0 {
				if _, err := testFor[concA](nil); err != nil {
					t.Errorf("For[concA] error = %v", err)
				}
			} else {
				if _, err := testFor[concB](nil); err != nil {
					t.Errorf("For[concB] error = %v", err)
				}
			}
		})
	}
	wg.Wait()
}

func TestErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		typ  reflect.Type
		s    *asn1.Schema
	}{
		{"nil type", nil, &asn1.Schema{Builtin: asn1.BuiltinInteger}},
		{"invalid schema", reflect.TypeFor[int](), &asn1.Schema{}},
		{"unresolved ComponentSchema", reflect.TypeFor[int](), asn1.ComponentSchema[int]()},
		{"promoted schema mismatch", reflect.TypeFor[outerPromotedSchema](), nil},
		{"struct field count mismatch", reflect.TypeFor[struct{ A int }](), &asn1.Schema{Builtin: asn1.BuiltinSequence}},
		{"non-struct for SEQUENCE", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinSequence}},
		{"non-list for SEQUENCE OF", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}}}},
		{"iter.Seq2 for SEQUENCE OF", reflect.TypeFor[iter.Seq2[int, int]](), &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}}}},
		{"CHOICE unsupported", reflect.TypeFor[struct{ A *int }](), &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "a", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}}}}},
		{"External unsupported", reflect.TypeFor[struct{}](), &asn1.Schema{Builtin: asn1.BuiltinExternal}},
		{"int for BOOLEAN", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinBoolean}},
		{"string for INTEGER", reflect.TypeFor[string](), &asn1.Schema{Builtin: asn1.BuiltinInteger}},
		{"int for REAL", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinReal}},
		{"int for OCTET STRING", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinOctetString}},
		{"int for NULL", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinNull}},
		{"non-empty struct for NULL", reflect.TypeFor[struct{ A int }](), &asn1.Schema{Builtin: asn1.BuiltinNull}},
		{"int for BIT STRING", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinBitString}},
		{"int for OID", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinOID}},
		{"int for RELATIVE-OID", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinRelativeOID}},
		{"int for UTF8String", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinUTF8String}},
		{"int for UTCTime", reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinUTCTime}},
		{"non-scalar default", reflect.TypeFor[struct{ A []int }](), &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{{
				Name:    "a",
				Schema:  &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}}},
				Default: []int{1},
			}},
		}},
		{"wrong default type", reflect.TypeFor[struct{ A int }](), &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{{
				Name:    "a",
				Schema:  &asn1.Schema{Builtin: asn1.BuiltinInteger},
				Default: "not an int",
			}},
		}},
		{"invalid default value", reflect.TypeFor[struct{ S string }](), &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{{
				Name:    "s",
				Schema:  &asn1.Schema{Builtin: asn1.BuiltinNumericString},
				Default: "not numeric",
			}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := testCache.BindType(tc.typ, tc.s); err == nil {
				t.Errorf("BindType(%v, %+v) succeeded, want error", tc.typ, tc.s)
			}
		})
	}

	// Non-empty nil interface cannot receive default
	s := &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{{
			Name:    "r",
			Schema:  &asn1.Schema{Builtin: asn1.BuiltinUTF8String},
			Default: "x",
		}},
	}
	type withReader struct{ R io.Reader }
	br, err := testFor[withReader](s)
	if err != nil {
		t.Fatalf("For[withReader] error = %v", err)
	}
	var wr withReader
	if err := br.Components[0].SetDefault(reflect.ValueOf(&wr).Elem()); err == nil {
		t.Error("expected error setting default into nil io.Reader")
	}
}

func TestSetUnaddressablePanics(t *testing.T) {
	t.Parallel()
	bBin, err := testFor[binFull](nil)
	if err != nil {
		t.Fatalf("For[binFull] error = %v", err)
	}
	bVS, err := testFor[valuerSetterMap](nil)
	if err != nil {
		t.Fatalf("For[valuerSetterMap] error = %v", err)
	}
	bBig, err := testFor[big.Int](nil)
	if err != nil {
		t.Fatalf("For[big.Int] error = %v", err)
	}

	cases := map[string]func(){
		"BinaryUnmarshaler": func() { _ = bBin.Set(reflect.ValueOf(binFull{}), BytesValue([]byte{1})) },
		"ValueSetter":       func() { _ = bVS.ValueSetter(reflect.ValueOf(valuerSetterMap{}), func(any) error { return nil }) },
		"big.Int":           func() { _ = bBig.Set(reflect.ValueOf(big.Int{}), Int64Value(1)) },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic on unaddressable value", name)
				}
			}()
			fn()
		})
	}
}

type fakeRaw []byte

func (fakeRaw) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

type fakeFlag bool

func (fakeFlag) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }

type customDecodeInt int

func (customDecodeInt) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }

func TestCacheCodec(t *testing.T) {
	t.Parallel()

	type envelope struct {
		Raw  fakeRaw
		Flag fakeFlag
		Num  customDecodeInt
	}

	// Default cache rejects BER-style non-interface open types.
	if _, err := testFor[fakeRaw](nil); err == nil {
		t.Error("default cache unexpectedly accepted fakeRaw")
	}
	if _, err := testFor[envelope](nil); err == nil {
		t.Error("default cache unexpectedly accepted envelope containing fakeRaw")
	}

	// Cache with Codec attaches rule-specific codecs and isolates its bindings from the default cache.
	berCache := Cache[string]{
		Codec: func(typ reflect.Type) (codec string, encode, decode bool) {
			switch typ {
			case reflect.TypeFor[fakeRaw]():
				return "raw", true, true
			case reflect.TypeFor[fakeFlag]():
				return "flag", false, true
			case reflect.TypeFor[customDecodeInt]():
				return "custom-int", false, true
			default:
				return "", false, false
			}
		},
	}

	bEnv, err := berCache.Bind[envelope](nil)
	if err != nil {
		t.Fatalf("berCache.Bind[envelope] error = %v", err)
	}
	if bRaw := bEnv.Components[0].Binding; bRaw.Codec != "raw" || bRaw.Get != nil || bRaw.Set != nil || bRaw.Schema.Builtin != asn1.BuiltinOpen {
		t.Errorf("fakeRaw binding = %+v", bRaw)
	}
	if bFlag := bEnv.Components[1].Binding; bFlag.Codec != "flag" || bFlag.Get != nil || bFlag.Set != nil || bFlag.Schema.Builtin != asn1.BuiltinOpen {
		t.Errorf("fakeFlag binding = %+v", bFlag)
	}
	// customDecodeInt has a decode-only codec, so fallback Get is still bound alongside Codec.
	bNum := bEnv.Components[2].Binding
	if bNum.Codec != "custom-int" || bNum.Get == nil || bNum.Kind != KindInt64 {
		t.Errorf("customDecodeInt binding = %+v, want Codec and fallback Get", bNum)
	}
	if v, err := bNum.Get(reflect.ValueOf(customDecodeInt(7))); err != nil || v.Int64() != 7 {
		t.Errorf("customDecodeInt Get = %v, %v", v, err)
	}

	// Pointer to custom type passes dereferenced type to Codec.
	bRawPtr, err := berCache.Bind[*fakeRaw](nil)
	if err != nil || bRawPtr != bEnv.Components[0].Binding {
		t.Errorf("berCache.Bind[*fakeRaw] = %p, want %p, err=%v", bRawPtr, bEnv.Components[0].Binding, err)
	}
}

func TestBinding_ZeroAllocs(t *testing.T) { //nolint:paralleltest // testing.AllocsPerRun panics in parallel tests.
	type sample struct {
		A int
		B string
		C *int `asn1:"optional"`
	}
	b, err := testFor[sample](nil)
	if err != nil {
		t.Fatalf("For[sample] error = %v", err)
	}
	n := 42
	s := sample{A: 10, B: "hello", C: &n}
	rv := reflect.ValueOf(&s).Elem()
	bInt := b.Components[0].Binding
	bStr := b.Components[1].Binding

	bSlice, err := testFor[[]int](nil)
	if err != nil {
		t.Fatalf("For[[]int] error = %v", err)
	}
	sl := make([]int, 0, 4)
	rvSl := reflect.ValueOf(&sl).Elem()

	type anyDefault struct{ X any }
	bAny, err := testFor[anyDefault](&asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{{
			Name:    "x",
			Schema:  &asn1.Schema{Builtin: asn1.BuiltinInteger},
			Default: 5,
		}},
	})
	if err != nil {
		t.Fatalf("For[anyDefault] error = %v", err)
	}
	var innerAny any = 5
	ad := anyDefault{X: &innerAny}
	rvAd := reflect.ValueOf(&ad).Elem()
	_, _ = bAny.Components[0].Present(rvAd) // warm cache

	checks := []struct {
		name string
		fn   func()
	}{
		{"BindType cache hit", func() { _, _ = testCache.BindType(b.Type, b.Schema) }},
		{"Component.Present", func() { _, _ = b.Components[2].Present(rv) }},
		{"Component.Present any(&inner)", func() { _, _ = bAny.Components[0].Present(rvAd) }},
		{"Component.Field", func() { _, _ = b.Components[0].Field(rv, false) }},
		{"Int Get", func() { fv, _ := b.Components[0].Field(rv, false); _, _ = bInt.Get(fv) }},
		{"Int Set", func() { fv, _ := b.Components[0].Field(rv, false); _ = bInt.Set(fv, Int64Value(10)) }},
		{"String Get", func() { fv, _ := b.Components[1].Field(rv, false); _, _ = bStr.Get(fv) }},
		{"String Set", func() { fv, _ := b.Components[1].Field(rv, false); _ = bStr.Set(fv, StringValue("hello")) }},
		{"Deref pointer", func() { fv, _ := b.Components[2].Field(rv, false); _, _ = Deref(fv) }},
		{"Slice Reset+Append (prealloc)", func() {
			bSlice.Reset(rvSl)
			slot, _ := bSlice.Append(rvSl, 0)
			_ = bSlice.Elem.Binding.Set(slot, Int64Value(5))
		}},
		{"Binding.Use(none)", func() {
			u, _ := bInt.Use(options.TypeOptions{})
			_ = u.Tag()
		}},
		{"Binding.Use(IMPLICIT)", func() {
			u, _ := bInt.Use(options.TypeOptions{Tag: uint16(asn1.ClassContextSpecific | 0)})
			_ = u.Tag()
		}},
		{"Component.Tag", func() {
			_ = b.Components[0].Tag()
		}},
	}
	for _, tc := range checks {
		allocs := testing.AllocsPerRun(50, tc.fn)
		if allocs != 0 {
			t.Errorf("%s allocated %v times, want 0", tc.name, allocs)
		}
	}
}

func TestTags(t *testing.T) {
	t.Parallel()
	ctx0 := asn1.ClassContextSpecific | 0
	ctx1 := asn1.ClassContextSpecific | 1
	ctx2 := asn1.ClassContextSpecific | 2

	intSchema := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	openSchema := &asn1.Schema{Builtin: asn1.BuiltinOpen}
	taggedOpen := openSchema.With(asn1.Explicit(ctx0))

	bInt, err := testFor[int](intSchema)
	if err != nil {
		t.Fatalf("Bind(int) error = %v", err)
	}
	bOpen, err := testFor[any](openSchema)
	if err != nil {
		t.Fatalf("Bind(open) error = %v", err)
	}
	bTaggedOpen, err := testFor[any](taggedOpen)
	if err != nil {
		t.Fatalf("Bind(taggedOpen) error = %v", err)
	}

	uInt, err := bInt.Use(options.TypeOptions{})
	if err != nil || uInt.Binding != bInt {
		t.Fatalf("bInt.Use(none) = (%+v, %v), want ({Binding:bInt}, nil)", uInt, err)
	}
	if len(uInt.ExplicitTags) != 0 || uInt.ValueTag != asn1.TagInteger {
		t.Errorf("uInt tags = (%v, %v), want ([], %v)", uInt.ExplicitTags, uInt.ValueTag, asn1.TagInteger)
	}
	if got := uInt.Tag(); got != asn1.TagInteger {
		t.Errorf("uInt.Tag() = %v, want %v", got, asn1.TagInteger)
	}

	uIntImp, err := bInt.Use(options.TypeOptions{Tag: uint16(ctx1)})
	if err != nil {
		t.Fatalf("bInt.Use(IMPLICIT) error = %v", err)
	}
	if len(uIntImp.ExplicitTags) != 0 || uIntImp.ValueTag != ctx1 || uIntImp.Tag() != ctx1 {
		t.Errorf("uIntImp tags = (%v, %v, %v), want ([], %v, %v)", uIntImp.ExplicitTags, uIntImp.ValueTag, uIntImp.Tag(), ctx1, ctx1)
	}

	if _, err := bOpen.Use(options.TypeOptions{Tag: uint16(ctx1)}); err == nil {
		t.Error("bOpen.Use(IMPLICIT) = nil, want error")
	}
	uOpen, err := bTaggedOpen.Use(options.TypeOptions{Tag: uint16(ctx1)})
	if err != nil {
		t.Fatalf("bTaggedOpen.Use(IMPLICIT) error = %v", err)
	}
	if !slices.Equal(uOpen.ExplicitTags, []asn1.Tag{ctx1}) || uOpen.ValueTag != 0 {
		t.Errorf("uOpen tags = (%v, %v), want ([%v], 0)", uOpen.ExplicitTags, uOpen.ValueTag, ctx1)
	}
	if got := uOpen.Tag(); got != ctx1 {
		t.Errorf("uOpen.Tag() = %v, want %v", got, ctx1)
	}

	stacked := intSchema.With(asn1.Implicit(ctx1), asn1.Explicit(ctx2))
	bStacked, err := testFor[int](stacked)
	if err != nil {
		t.Fatalf("Bind(stacked) error = %v", err)
	}
	uStacked, err := bStacked.Use(options.TypeOptions{Tag: uint16(ctx0), Explicit: true})
	if err != nil {
		t.Fatalf("bStacked.Use(EXPLICIT) error = %v", err)
	}
	if !slices.Equal(uStacked.ExplicitTags, []asn1.Tag{ctx0, ctx2}) || uStacked.ValueTag != ctx1 {
		t.Errorf("uStacked tags = (%v, %v), want ([%v %v], %v)", uStacked.ExplicitTags, uStacked.ValueTag, ctx0, ctx2, ctx1)
	}
	if got := uStacked.Tag(); got != ctx0 {
		t.Errorf("uStacked.Tag() = %v, want %v", got, ctx0)
	}
}
