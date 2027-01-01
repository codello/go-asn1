package binding_test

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
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
)

type validEnum int

func (e validEnum) ASN1Validate() error {
	if e < 0 || e > 2 {
		return errors.New("out of range")
	}
	return nil
}

type ptrValidUint uint8

func (e *ptrValidUint) ASN1Validate() error {
	if *e > 10 {
		return errors.New("out of range")
	}
	return nil
}

type binFull struct{ data []byte }

func (b binFull) MarshalBinary() ([]byte, error) { return b.data, nil }
func (b *binFull) UnmarshalBinary(p []byte) error {
	b.data = slices.Clone(p)
	return nil
}

type binMarshalOnly struct{ err error }

func (b binMarshalOnly) MarshalBinary() ([]byte, error) { return []byte{0xAB}, b.err }

type binAppendOnly struct{ err error }

func (b binAppendOnly) AppendBinary(dst []byte) ([]byte, error) {
	return append(dst, 0xCD, 0xEF), b.err
}

type binUnmarshalOnly struct{ got []byte }

func (b *binUnmarshalOnly) UnmarshalBinary(p []byte) error {
	b.got = slices.Clone(p)
	return nil
}

type customBytesBin []byte

func (customBytesBin) MarshalBinary() ([]byte, error) { return []byte{0xFF}, nil }

type customStringBin string

func (customStringBin) MarshalBinary() ([]byte, error) { return []byte{0xFE}, nil }

type valuerSetterMap map[string]int

func (*valuerSetterMap) ASN1Schema() *asn1.Schema  { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }
func (m *valuerSetterMap) ASN1Value() (any, error) { return (*m)["v"], nil }
func (m *valuerSetterMap) SetASN1Value(decode func(v any) error) error {
	var n int
	if err := decode(&n); err != nil {
		return err
	}
	*m = valuerSetterMap{"v": n}
	return nil
}

type valuerFunc func() (any, error)

func (f valuerFunc) ASN1Value() (any, error) { return f() }

type setterFunc func(decode func(any) error) error

func (f *setterFunc) SetASN1Value(decode func(any) error) error { return (*f)(decode) }

type (
	recursiveNode struct {
		Val  int
		Next *recursiveNode `asn1:"optional"`
	}
	mutualA struct {
		B *mutualB `asn1:"optional"`
	}
	mutualB struct {
		A *mutualA `asn1:"optional"`
	}
	treeNode struct {
		Val      int
		Children []treeNode
	}
	embeddedBase struct{ A int }
	outerBadBase struct {
		embeddedBase
		Extra string
	}
	fakeRaw         []byte
	fakeFlag        bool
	customDecodeInt int
)

func (embeddedBase) ASN1Schema() *asn1.Schema    { return asn1.ReflectSchema[embeddedBase]() }
func (fakeRaw) ASN1Schema() *asn1.Schema         { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }
func (fakeFlag) ASN1Schema() *asn1.Schema        { return &asn1.Schema{Builtin: asn1.BuiltinOpen} }
func (customDecodeInt) ASN1Schema() *asn1.Schema { return &asn1.Schema{Builtin: asn1.BuiltinInteger} }

func mustBind[T any](t *testing.T, c *binding.Cache[struct{}], s *asn1.Schema) binding.Binding[struct{}] {
	t.Helper()
	b, err := c.Bind[T](s)
	if err != nil {
		t.Fatalf("Bind[%s](%v) error = %v", reflect.TypeFor[T](), s, err)
	}
	return b
}

func TestBindScalar(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	now := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)

	type (
		customBool        bool
		customString      string
		customTime        time.Time
		customDuration    time.Duration
		customBitString   asn1.BitString
		customOID         asn1.ObjectIdentifier
		customRelativeOID asn1.RelativeOID
		customEmpty       struct{}
	)

	roundTrips := []struct {
		name    string
		typ     reflect.Type
		schema  *asn1.Schema
		kind    binding.Kind
		val     binding.Value
		invalid binding.Value
	}{
		{"bool", reflect.TypeFor[bool](), nil, binding.KindBool, binding.BoolValue(true), binding.Int64Value(1)},
		{"defined bool", reflect.TypeFor[customBool](), &asn1.Schema{Builtin: asn1.BuiltinBoolean}, binding.KindBool, binding.BoolValue(true), binding.Value{}},
		{"string/UTF8", reflect.TypeFor[customString](), &asn1.Schema{Builtin: asn1.BuiltinUTF8String}, binding.KindString, binding.StringValue("héllo"), binding.StringValue("\xff")},
		{"string/IA5", reflect.TypeFor[customString](), &asn1.Schema{Builtin: asn1.BuiltinIA5String}, binding.KindString, binding.StringValue("hi@example.com"), binding.StringValue("ä")},
		{"string/OctetString", reflect.TypeFor[customString](), &asn1.Schema{Builtin: asn1.BuiltinOctetString}, binding.KindString, binding.StringValue("\x00\xffa"), binding.Int64Value(1)},
		{"time/UTCTime", reflect.TypeFor[customTime](), &asn1.Schema{Builtin: asn1.BuiltinUTCTime}, binding.KindTime, binding.TimeValue(now), binding.TimeValue(time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC))},
		{"time/Date", reflect.TypeFor[customTime](), &asn1.Schema{Builtin: asn1.BuiltinDate}, binding.KindTime, binding.TimeValue(time.Date(2025, 3, 4, 0, 0, 0, 0, asn1.LocalTime)), binding.TimeValue(now)},
		{"duration", reflect.TypeFor[customDuration](), &asn1.Schema{Builtin: asn1.BuiltinDuration}, binding.KindDuration, binding.DurationValue(3 * time.Second), binding.DurationValue(-time.Second)},
		{"duration/int64", reflect.TypeFor[int64](), &asn1.Schema{Builtin: asn1.BuiltinDuration}, binding.KindDuration, binding.DurationValue(time.Second), binding.Value{}},
		{"BitString", reflect.TypeFor[customBitString](), &asn1.Schema{Builtin: asn1.BuiltinBitString}, binding.KindBitString, binding.BitStringValue(asn1.BitString{Bytes: []byte{0xC0}, BitLength: 2}), binding.Value{}},
		{"BitString/uint16", reflect.TypeFor[uint16](), &asn1.Schema{Builtin: asn1.BuiltinBitString}, binding.KindBitString, binding.BitStringUintValue(0b101, 16), binding.BitStringUintValue(1<<16, 32)},
		{"OID", reflect.TypeFor[customOID](), &asn1.Schema{Builtin: asn1.BuiltinOID}, binding.KindOID, binding.OIDValue(asn1.ObjectIdentifier{1, 2}), binding.OIDValue(asn1.ObjectIdentifier{3, 0})},
		{"RelativeOID", reflect.TypeFor[customRelativeOID](), &asn1.Schema{Builtin: asn1.BuiltinRelativeOID}, binding.KindRelativeOID, binding.RelativeOIDValue(asn1.RelativeOID{5, 6}), binding.RelativeOIDValue(asn1.RelativeOID{})},
		{"Null", reflect.TypeFor[customEmpty](), &asn1.Schema{Builtin: asn1.BuiltinNull}, binding.KindNull, binding.NullValue(), binding.Value{}},
		{"BinaryFull", reflect.TypeFor[binFull](), nil, binding.KindBytes, binding.BytesValue([]byte{0xCA, 0xFE}), binding.Value{}},
		{"TimeAsOctetString", reflect.TypeFor[time.Time](), &asn1.Schema{Builtin: asn1.BuiltinOctetString}, binding.KindBytes, binding.Value{}, binding.Value{}},
	}
	for _, tc := range roundTrips {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, err := cache.BindType(tc.typ, tc.schema)
			if err != nil {
				t.Fatalf("BindType() error = %v", err)
			}
			if b.Kind != tc.kind {
				t.Fatalf("Kind = %v, want %v", b.Kind, tc.kind)
			}
			if tc.val.Kind() == binding.KindNone {
				// Round-trip via Get -> Set (used for time.Time -> OCTET STRING).
				v, err := b.Get(reflect.ValueOf(now))
				if err != nil {
					t.Fatalf("Get error = %v", err)
				}
				var got time.Time
				if err := b.Set(reflect.ValueOf(&got).Elem(), v); err != nil || !got.Equal(now) {
					t.Fatalf("Set = %v, %v", got, err)
				}
				return
			}
			dst := reflect.New(tc.typ).Elem()
			if err := b.Set(dst, tc.val); err != nil {
				t.Fatalf("Set error = %v", err)
			}
			got, err := b.Get(dst)
			if err != nil || !got.Equal(tc.val) {
				t.Fatalf("Get = (%v, %v), want %v", got, err, tc.val)
			}
			if tc.invalid.Kind() != binding.KindNone {
				if err := b.Set(dst, tc.invalid); err == nil {
					t.Error("Set(invalid) = nil, want error")
				}
			}
		})
	}

	t.Run("EnumValidators", func(t *testing.T) {
		t.Parallel()
		bv := mustBind[validEnum](t, &cache, nil)
		if err := bv.Validate(reflect.ValueOf(validEnum(2)), asn1.Options{}); err != nil {
			t.Errorf("Validate(2) = %v, want nil", err)
		}
		if err := bv.Validate(reflect.ValueOf(validEnum(9)), asn1.Options{}); err == nil {
			t.Error("Validate(9) = nil, want error")
		}

		bp := mustBind[ptrValidUint](t, &cache, nil)
		u := ptrValidUint(20)
		if err := bp.Validate(reflect.ValueOf(&u).Elem(), asn1.Options{}); err == nil {
			t.Error("pointer-receiver Validate(20) = nil, want error")
		}
		u = 5
		if err := bp.Validate(reflect.ValueOf(&u).Elem(), asn1.Options{}); err != nil {
			t.Errorf("pointer-receiver Validate(5) = %v, want nil", err)
		}
	})

	t.Run("OctetStringDetails", func(t *testing.T) {
		t.Parallel()
		// Slice backing array reuse.
		bs := mustBind[[]byte](t, &cache, nil)
		buf := make([]byte, 4)
		origPtr := &buf[0]
		if err := bs.Set(reflect.ValueOf(&buf).Elem(), binding.BytesValue([]byte{9, 8})); err != nil || !bytes.Equal(buf, []byte{9, 8}) || &buf[0] != origPtr {
			t.Fatalf("Set existing []byte = %x (reused=%t), %v", buf, &buf[0] == origPtr, err)
		}

		// Fixed array: unaddressable Get and exact-length Set.
		ba := mustBind[[3]byte](t, &cache, nil)
		arr := [3]byte{4, 5, 6}
		if v, err := ba.Get(reflect.ValueOf(arr)); err != nil || !bytes.Equal(v.Bytes(), []byte{4, 5, 6}) {
			t.Fatalf("Get unaddressable [3]byte = %x, %v", v.Bytes(), err)
		}
		if err := ba.Set(reflect.ValueOf(&arr).Elem(), binding.BytesValue([]byte{7, 8, 9})); err != nil || arr != [3]byte{7, 8, 9} {
			t.Fatalf("Set [3]byte = %v, %v", arr, err)
		}
		for _, bad := range [][]byte{{1, 2}, {1, 2, 3, 4}} {
			if err := ba.Set(reflect.ValueOf(&arr).Elem(), binding.BytesValue(bad)); err == nil {
				t.Errorf("Set [3]byte(%x) = nil, want error", bad)
			}
		}

		// Marshal-only / Unmarshal-only / MarshalBinary precedence over []byte.
		bmo := mustBind[binMarshalOnly](t, &cache, nil)
		if bmo.Get == nil || bmo.Set != nil || bmo.AppendBytes != nil {
			t.Fatalf("binMarshalOnly hooks = (Get:%v, Set:%v, AppendBytes:%v)", bmo.Get != nil, bmo.Set != nil, bmo.AppendBytes != nil)
		}
		if _, err := bmo.Get(reflect.ValueOf(binMarshalOnly{err: errors.New("boom")})); err == nil {
			t.Error("MarshalBinary error was ignored")
		}
		bao := mustBind[binAppendOnly](t, &cache, nil)
		if bao.Get == nil || bao.AppendBytes == nil || bao.Set != nil {
			t.Fatalf("binAppendOnly hooks = (Get:%v, AppendBytes:%v, Set:%v)", bao.Get != nil, bao.AppendBytes != nil, bao.Set != nil)
		}
		if got, err := bao.AppendBytes(reflect.ValueOf(binAppendOnly{}), []byte{0x01}); err != nil || !bytes.Equal(got, []byte{0x01, 0xCD, 0xEF}) {
			t.Fatalf("binAppendOnly AppendBytes = %x, %v", got, err)
		}
		if v, err := bao.Get(reflect.ValueOf(binAppendOnly{})); err != nil || !bytes.Equal(v.Bytes(), []byte{0xCD, 0xEF}) {
			t.Fatalf("binAppendOnly Get = %x, %v", v.Bytes(), err)
		}
		if _, err := bao.AppendBytes(reflect.ValueOf(binAppendOnly{err: errors.New("boom")}), nil); err == nil {
			t.Error("AppendBinary error was ignored")
		}
		buo := mustBind[binUnmarshalOnly](t, &cache, nil)
		if buo.Get != nil || buo.Set == nil {
			t.Fatalf("binUnmarshalOnly hooks = (Get:%v, Set:%v)", buo.Get != nil, buo.Set != nil)
		}
		bcb := mustBind[customBytesBin](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinOctetString})
		if v, err := bcb.Get(reflect.ValueOf(customBytesBin{1, 2})); err != nil || !bytes.Equal(v.Bytes(), []byte{0xFF}) {
			t.Fatalf("customBytesBin Get = %x, %v", v.Bytes(), err)
		}
		// Cross-kind Set between KindBytes and KindString for DEFAULT interoperability.
		var s string
		bstr := mustBind[string](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinOctetString})
		if err := bstr.Set(reflect.ValueOf(&s).Elem(), binding.BytesValue([]byte{0x00, 0xFF})); err != nil || s != "\x00\xff" {
			t.Fatalf("string Set(BytesValue) = %q, %v", s, err)
		}
		if err := bs.Set(reflect.ValueOf(&buf).Elem(), binding.StringValue("xy")); err != nil || string(buf) != "xy" || &buf[0] != origPtr {
			t.Fatalf("[]byte Set(StringValue) = %q (reused=%t), %v", buf, &buf[0] == origPtr, err)
		}
		if err := ba.Set(reflect.ValueOf(&arr).Elem(), binding.StringValue("abc")); err != nil || arr != [3]byte{'a', 'b', 'c'} {
			t.Fatalf("[3]byte Set(StringValue) = %v, %v", arr, err)
		}
		bcs := mustBind[customStringBin](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinOctetString})
		if bcs.Kind != binding.KindBytes {
			t.Fatalf("customStringBin Kind = %v, want KindBytes", bcs.Kind)
		}
		if v, err := bcs.Get(reflect.ValueOf(customStringBin("ab"))); err != nil || !bytes.Equal(v.Bytes(), []byte{0xFE}) {
			t.Fatalf("customStringBin Get = %x, %v", v.Bytes(), err)
		}
	})
}

func TestBindScalar_Conversions(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	hugeInt := new(big.Int).Lsh(big.NewInt(1), 80)
	tooBigFloat, _, _ := new(big.Float).SetPrec(64).Parse("1e400", 10)

	tests := []struct {
		name string
		typ  reflect.Type
		kind binding.Kind
		good []binding.Value
		bad  []binding.Value
	}{
		{
			name: "int8",
			typ:  reflect.TypeFor[int8](),
			kind: binding.KindInt64,
			good: []binding.Value{binding.Int64Value(-128), binding.Uint64Value(127), binding.BigIntValue(big.NewInt(10))},
			bad:  []binding.Value{binding.Int64Value(128), binding.Uint64Value(math.MaxUint64), binding.BigIntValue(hugeInt), binding.StringValue("1")},
		},
		{
			name: "uint8",
			typ:  reflect.TypeFor[uint8](),
			kind: binding.KindUint64,
			good: []binding.Value{binding.Uint64Value(255), binding.Int64Value(42), binding.BigIntValue(big.NewInt(7))},
			bad:  []binding.Value{binding.Int64Value(-1), binding.Uint64Value(256), binding.BigIntValue(big.NewInt(-1)), binding.BigIntValue(hugeInt), binding.BoolValue(true)},
		},
		{
			name: "big.Int",
			typ:  reflect.TypeFor[big.Int](),
			kind: binding.KindBigInt,
			good: []binding.Value{binding.BigIntValue(hugeInt), binding.Int64Value(-99), binding.Uint64Value(math.MaxUint64)},
			bad:  []binding.Value{binding.Float64Value(1)},
		},
		{
			name: "float32",
			typ:  reflect.TypeFor[float32](),
			kind: binding.KindFloat64,
			good: []binding.Value{binding.Float64Value(1.5), binding.Float64Value(math.Inf(1)), binding.BigFloatValue(big.NewFloat(2.25))},
			bad:  []binding.Value{binding.Float64Value(math.MaxFloat64)},
		},
		{
			name: "float64",
			typ:  reflect.TypeFor[float64](),
			kind: binding.KindFloat64,
			good: []binding.Value{binding.Float64Value(math.NaN()), binding.BigFloatValue(big.NewFloat(1.5))},
			bad:  []binding.Value{binding.BigFloatValue(tooBigFloat)},
		},
		{
			name: "big.Float",
			typ:  reflect.TypeFor[big.Float](),
			kind: binding.KindBigFloat,
			// A value does not keep the precision of the previous value.
			good: []binding.Value{binding.BigFloatValue(new(big.Float).SetPrec(1)), binding.Float64Value(3.5), binding.BigFloatValue(big.NewFloat(2.5))},
			bad:  []binding.Value{binding.Float64Value(math.NaN())},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, err := cache.BindType(tc.typ, nil)
			if err != nil || b.Kind != tc.kind {
				t.Fatalf("BindType(%s) = (%v, %v), want kind %v", tc.typ, b, err, tc.kind)
			}
			dst := reflect.New(tc.typ).Elem()
			for _, v := range tc.good {
				if err := b.Set(dst, v); err != nil {
					t.Errorf("Set(%v) error = %v", v.Kind(), err)
					continue
				}
				got, err := b.Get(dst)
				if err != nil || !got.Equal(v) {
					t.Errorf("round-trip %v got (%v, %v)", v.Kind(), got, err)
				}
			}
			for _, v := range tc.bad {
				if err := b.Set(dst, v); err == nil {
					t.Errorf("Set(%v) = nil, want error", v.Kind())
				}
			}
		})
	}
}

func TestDerefAndAlloc(t *testing.T) {
	t.Parallel()
	type selfPtr *selfPtr

	t.Run("Deref", func(t *testing.T) {
		t.Parallel()
		n := 77
		p := &n
		pp := &p
		if rv, err := binding.Deref(reflect.ValueOf(pp)); err != nil || rv.Int() != 77 {
			t.Errorf("Deref(**int) = (%v, %v), want 77", rv, err)
		}
		var nilPP **int
		if _, err := binding.Deref(reflect.ValueOf(nilPP)); err == nil {
			t.Error("Deref(nil **int) = nil, want error")
		}
		var nilAny any
		if _, err := binding.Deref(reflect.ValueOf(&nilAny).Elem()); err == nil {
			t.Error("Deref(nil any) = nil, want error")
		}
		var selfAny any
		selfAny = &selfAny
		if _, err := binding.Deref(reflect.ValueOf(selfAny.(*any))); err == nil {
			t.Error("Deref(cyclic *any) = nil, want error")
		}
	})

	t.Run("Alloc", func(t *testing.T) {
		t.Parallel()
		// Invalid / unsettable targets.
		var nilPP **int
		for name, v := range map[string]reflect.Value{
			"Invalid":       {},
			"UnsettableVal": reflect.ValueOf(5),
			"UnsettablePtr": reflect.ValueOf(nilPP),
			"UnsettableAny": reflect.ValueOf(struct{ A any }{}).Field(0),
		} {
			if _, err := binding.Alloc(v); err == nil {
				t.Errorf("Alloc(%s) = nil, want error", name)
			}
		}

		// Allocates pointer chain.
		var pp **int
		dv, err := binding.Alloc(reflect.ValueOf(&pp).Elem())
		if err != nil {
			t.Fatalf("Alloc(**int) error = %v", err)
		}
		dv.SetInt(77)
		if pp == nil || *pp == nil || **pp != 77 {
			t.Fatalf("after Alloc+SetInt: pp = %v", pp)
		}

		// Stops at interface without unwrapping its dynamic value.
		var anyPtr any = new(5)
		dvIface, err := binding.Alloc(reflect.ValueOf(&anyPtr).Elem())
		if err != nil || dvIface.Kind() != reflect.Interface {
			t.Fatalf("Alloc(any(*int)) = (%v, %v), want interface", dvIface, err)
		}

		// Self-referential *any stops at the interface without looping.
		var selfAny any
		selfAny = &selfAny
		av, err := binding.Alloc(reflect.ValueOf(selfAny.(*any)))
		if err != nil || av.Kind() != reflect.Interface {
			t.Fatalf("Alloc(self-ref *any) = (%v, %v), want interface", av, err)
		}

		// Self-referential concrete pointer type fails.
		var cycP selfPtr
		cycP = &cycP
		if _, err := binding.Alloc(reflect.ValueOf(&cycP).Elem()); err == nil {
			t.Error("Alloc(selfPtr) = nil, want error")
		}
	})
}

func TestBindEntryPoints(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	ctx1 := asn1.ClassContextSpecific | 1

	t.Run("BindEncode", func(t *testing.T) {
		t.Parallel()
		if _, err := cache.BindEncode(reflect.Value{}, options.TypeOptions{}); err == nil {
			t.Error("BindEncode(invalid) = nil, want error")
		}
		if _, err := cache.BindEncode(reflect.ValueOf(make(chan int)), options.TypeOptions{}); err == nil {
			t.Error("BindEncode(chan) = nil, want error")
		}
		// Concrete value with explicit open schema binds as deferred (any).
		open := &asn1.Schema{Builtin: asn1.BuiltinOpen}
		b, err := cache.BindEncode(reflect.ValueOf(42), options.TypeOptions{Schema: open, Tag: uint16(ctx1), Explicit: true})
		if err != nil || !b.IsDeferred() || b.OuterTag() != ctx1 {
			t.Fatalf("BindEncode(42, open) = (%+v, %v)", b, err)
		}
	})

	t.Run("BindDecode", func(t *testing.T) {
		t.Parallel()
		var nilPtr *int
		for name, v := range map[string]reflect.Value{
			"Invalid": {},
			"NonPtr":  reflect.ValueOf(1),
			"NilPtr":  reflect.ValueOf(nilPtr),
			"BadElem": reflect.ValueOf(new(chan int)),
		} {
			if _, _, err := cache.BindDecode(v, options.TypeOptions{}); err == nil {
				t.Errorf("BindDecode(%s) = nil, want error", name)
			}
		}
		var x int
		u, elem, err := cache.BindDecode(reflect.ValueOf(&x), options.TypeOptions{Tag: uint16(ctx1)})
		if err != nil || u.OuterTag() != ctx1 || !elem.CanSet() {
			t.Fatalf("BindDecode(&x) = (%+v, %v, %v)", u, elem, err)
		}
	})

	t.Run("BindDecodeAll", func(t *testing.T) {
		t.Parallel()
		var notList int
		if _, _, err := cache.BindDecodeAll(reflect.ValueOf(&notList), options.TypeOptions{}); err == nil {
			t.Error("BindDecodeAll(&int) = nil, want error")
		}
		var nilSlicePtr *[]int
		if _, _, err := cache.BindDecodeAll(reflect.ValueOf(nilSlicePtr), options.TypeOptions{}); err == nil {
			t.Error("BindDecodeAll(nil) = nil, want error")
		}
		var sl []int
		bs, target, err := cache.BindDecodeAll(reflect.ValueOf(&sl), options.TypeOptions{Tag: uint16(ctx1)})
		if err != nil || bs.Reset == nil || bs.Append == nil || bs.Finalize == nil || bs.Elem.OuterTag() != ctx1 || !target.CanSet() {
			t.Fatalf("BindDecodeAll(&[]int) = (%+v, %v)", bs, err)
		}
		var arr [2]int
		ba, _, err := cache.BindDecodeAll(reflect.ValueOf(&arr), options.TypeOptions{})
		if err != nil || ba.Reset != nil || ba.Append == nil || ba.Finalize == nil {
			t.Fatalf("BindDecodeAll(&[2]int) = (%+v, %v)", ba, err)
		}
	})
}

func TestDeferred(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	ctx1 := asn1.ClassContextSpecific | 1
	intSchema := &asn1.Schema{Builtin: asn1.BuiltinInteger}

	bOpen := mustBind[any](t, &cache, nil)
	bAnyInt := mustBind[any](t, &cache, intSchema)
	if !bOpen.IsDeferred() || !bAnyInt.IsDeferred() {
		t.Fatal("interface bindings should be deferred")
	}

	t.Run("BindDeferred", func(t *testing.T) {
		t.Parallel()
		// Open schema resolves the concrete type's own schema and tags.
		b, err := bOpen.BindDeferred(reflect.ValueOf(0))
		if err != nil || b.ValueTag != asn1.TagInteger {
			t.Fatalf("bOpen.BindDeferred(int) = (%+v, %v)", b, err)
		}
		// Non-open schema keeps the enclosing schema and valueTag.
		anyIntTagged := bAnyInt
		anyIntTagged.ValueTag = ctx1
		b, err = anyIntTagged.BindDeferred(reflect.ValueOf(0))
		if err != nil || b.ValueTag != ctx1 || b.Schema.Builtin != asn1.BuiltinInteger {
			t.Fatalf("bAnyInt.BindDeferred(int) = (%+v, %v)", b, err)
		}
		if _, err := anyIntTagged.BindDeferred(reflect.ValueOf("")); err == nil {
			t.Error("bAnyInt.BindDeferred(string) = nil, want error")
		}
		if _, err := bOpen.BindDeferred(reflect.Value{}); err == nil {
			t.Error("bOpen.BindDeferred(invalid) = nil, want error")
		}
	})

	t.Run("AllocDeferred", func(t *testing.T) {
		t.Parallel()
		decode42 := func(b binding.Binding[struct{}], v reflect.Value) error {
			inner, target, err := b.AllocDeferred(v)
			if err != nil {
				return err
			}
			if err := inner.Set(target.Value, binding.Int64Value(42)); err != nil {
				return err
			}
			target.Commit()
			return nil
		}

		// Populated any with typed schema overwrites with default Go type.
		var vVal any = int16(0)
		if err := decode42(bAnyInt, reflect.ValueOf(&vVal).Elem()); err != nil || vVal != int(42) {
			t.Errorf("AllocDeferred(any(int16), INTEGER) = (%#v, %v), want int(42)", vVal, err)
		}

		// Nil any with typed schema uses default Go type.
		var vNil any
		if err := decode42(bAnyInt, reflect.ValueOf(&vNil).Elem()); err != nil || vNil != int(42) {
			t.Errorf("AllocDeferred(nil any, INTEGER) = (%#v, %v), want int(42)", vNil, err)
		}

		// Open schema has no default Go type and must use AllocOpen.
		var vOpen any
		if _, _, err := bOpen.AllocDeferred(reflect.ValueOf(&vOpen).Elem()); err == nil {
			t.Error("AllocDeferred(any, open) = nil, want error")
		}
		inner, target, err := bOpen.AllocOpen(reflect.ValueOf(&vOpen).Elem(), reflect.TypeFor[string](), nil)
		if err != nil {
			t.Fatalf("AllocOpen(any, string) = (%+v, %+v, %v)", inner, target, err)
		}
		if err := inner.Set(target.Value, binding.StringValue("chosen")); err != nil {
			t.Fatalf("Set(chosen) = %v", err)
		}
		target.Commit()
		if vOpen != "chosen" {
			t.Errorf("AllocOpen(any, string) = %#v, want \"chosen\"", vOpen)
		}

		// Non-empty non-CHOICE interface is not decodable (even when populated).
		bReader := mustBind[io.Reader](t, &cache, intSchema)
		var r io.Reader
		if _, _, err := bReader.AllocDeferred(reflect.ValueOf(&r).Elem()); err == nil {
			t.Error("AllocDeferred(io.Reader) = nil, want error")
		}
		if _, _, err := bReader.AllocOpen(reflect.ValueOf(&r).Elem(), reflect.TypeFor[string](), nil); err == nil {
			t.Error("AllocOpen(io.Reader) = nil, want error")
		}
	})
}

func TestValuerAndValueSetter(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	intSchema := &asn1.Schema{Builtin: asn1.BuiltinInteger}

	t.Run("Full", func(t *testing.T) {
		t.Parallel()
		b := mustBind[valuerSetterMap](t, &cache, nil)
		inner, rv, err := b.InvokeValuer(reflect.ValueOf(valuerSetterMap{"v": 99}))
		if err != nil || rv.Int() != 99 || inner.ValueTag != asn1.TagInteger {
			t.Fatalf("InvokeValuer = (%+v, %v, %v)", inner, rv, err)
		}
		var dst valuerSetterMap
		err = b.InvokeValueSetter(reflect.ValueOf(&dst).Elem(), func(inner binding.Binding[struct{}], tdv reflect.Value) error {
			if inner.ValueTag != 0 {
				t.Errorf("non-open InvokeValueSetter ValueTag = %v, want 0", inner.ValueTag)
			}
			return inner.Set(tdv, binding.Int64Value(123))
		})
		if err != nil || dst["v"] != 123 {
			t.Fatalf("InvokeValueSetter = (%v, %v)", dst, err)
		}

		// Open-type ValueSetter preserves the concrete target's ValueTag.
		openB := mustBind[setterFunc](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinOpen})
		openSetter := setterFunc(func(decode func(any) error) error {
			var x int
			return decode(&x)
		})
		if err := openB.InvokeValueSetter(reflect.ValueOf(&openSetter).Elem(), func(inner binding.Binding[struct{}], _ reflect.Value) error {
			if inner.ValueTag != asn1.TagInteger {
				t.Errorf("open InvokeValueSetter ValueTag = %v, want %v", inner.ValueTag, asn1.TagInteger)
			}
			return nil
		}); err != nil {
			t.Fatalf("open InvokeValueSetter error = %v", err)
		}
	})

	t.Run("InvokeValuerErrors", func(t *testing.T) {
		t.Parallel()
		b := mustBind[valuerFunc](t, &cache, intSchema)
		if b.Valuer == nil || b.ValueSetter != nil || b.Set != nil {
			t.Fatalf("valuer-only hooks = %+v", b)
		}
		var inner any = 5
		cases := map[string]valuerFunc{
			"Error":        func() (any, error) { return nil, errors.New("boom") },
			"Nil":          func() (any, error) { return nil, nil }, //nolint:nilnil // tests InvokeValuer rejecting (nil, nil)
			"Chained":      func() (any, error) { return valuerFunc(func() (any, error) { return 1, nil }), nil },
			"InterfacePtr": func() (any, error) { return &inner, nil },
			"WrongType":    func() (any, error) { return "not an int", nil },
		}
		for name, fn := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if _, _, err := b.InvokeValuer(reflect.ValueOf(fn)); err == nil {
					t.Error("InvokeValuer() = nil, want error")
				}
			})
		}
	})

	t.Run("InvokeValueSetterErrors", func(t *testing.T) {
		t.Parallel()
		b := mustBind[setterFunc](t, &cache, intSchema)
		if b.Valuer != nil || b.ValueSetter == nil || b.Get != nil {
			t.Fatalf("setter-only hooks = %+v", b)
		}
		noop := func(binding.Binding[struct{}], reflect.Value) error { return nil }
		cases := map[string]setterFunc{
			"NotCalled": func(func(any) error) error { return nil },
			"CalledTwice": func(decode func(any) error) error {
				var x int
				if err := decode(&x); err != nil {
					return err
				}
				return decode(&x)
			},
			"NonPointer": func(decode func(any) error) error { return decode(5) },
			"NilPointer": func(decode func(any) error) error { return decode((*int)(nil)) },
			"InterfaceTarget": func(decode func(any) error) error {
				var x any
				return decode(&x)
			},
			"ChainedSetter": func(decode func(any) error) error {
				var next setterFunc
				return decode(&next)
			},
			"WrongTargetType": func(decode func(any) error) error {
				var s string
				return decode(&s)
			},
		}
		for name, fn := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := fn
				if err := b.InvokeValueSetter(reflect.ValueOf(&f).Elem(), noop); err == nil {
					t.Error("InvokeValueSetter() = nil, want error")
				}
			})
		}
	})
}

func TestComponent_Present(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	t.Run("OptionalAndSchemaAuthority", func(t *testing.T) {
		t.Parallel()
		type S struct {
			A *string
			B []byte
			C int
		}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinSet,
			Components: []asn1.Component{
				{Name: "a", Schema: &asn1.Schema{Builtin: asn1.BuiltinIA5String}, Optional: true},
				{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinOctetString}, Optional: true},
				{Name: "c", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Optional: true},
			},
		}
		b := mustBind[S](t, &cache, schema)
		compByName := make(map[string]*binding.Component[struct{}], len(b.Components))
		for i := range b.Components {
			compByName[b.Components[i].Schema.Name] = &b.Components[i]
		}
		str := "x"
		tests := map[string]struct {
			comp string
			val  S
			want bool
		}{
			"NilPtr":           {"a", S{}, false},
			"NonNilPtr":        {"a", S{A: &str}, true},
			"NilSlice":         {"b", S{}, false},
			"EmptyNonNilSlice": {"b", S{B: []byte{}}, true},
			"NonNilable":       {"c", S{}, true},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if got, err := compByName[tt.comp].Present(reflect.ValueOf(tt.val)); err != nil || got != tt.want {
					t.Errorf("Present() = (%t, %v), want (%t, nil)", got, err, tt.want)
				}
			})
		}
	})

	t.Run("ExtensionsAndGroups", func(t *testing.T) {
		t.Parallel()
		type extGroup struct {
			B int
			C *string `asn1:"optional"`
		}
		type S struct {
			A int
			asn1.Extensible
			G *extGroup `asn1:"group"`
			L []int
			M *int `asn1:"optional"`
			_ asn1.Extensible
			Z int
		}
		b := mustBind[S](t, &cache, nil)
		if len(b.Components) != 1 || len(b.Extensions) != 4 || len(b.Components2) != 1 {
			t.Fatalf("lens = (%d, %d, %d), want (1, 4, 1)", len(b.Components), len(b.Extensions), len(b.Components2))
		}
		tests := map[string]struct {
			ext  int
			val  S
			want bool
		}{
			"NilGroupMandatory":       {0, S{}, false},
			"NilGroupOptional":        {1, S{}, false},
			"PresentGroupMandatory":   {0, S{G: &extGroup{B: 5}}, true},
			"PresentGroupOptionalNil": {1, S{G: &extGroup{B: 5}}, false},
			"StandaloneMandatoryNil":  {2, S{}, true},
			"StandaloneOptionalNil":   {3, S{}, false},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if got, err := b.Extensions[tt.ext].Present(reflect.ValueOf(tt.val)); err != nil || got != tt.want {
					t.Errorf("Present() = (%t, %v), want (%t, nil)", got, err, tt.want)
				}
			})
		}
	})

	t.Run("DefaultPresence", func(t *testing.T) {
		t.Parallel()
		type S struct {
			Num    uint16
			Ptr    *int
			Custom valuerSetterMap
			Open   any
		}
		b := mustBind[S](t, &cache, &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "num", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 42},
				{Name: "ptr", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: int64(7)},
				{Name: "custom", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 9},
				{Name: "open", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 1},
			},
		})
		seven, eight := 7, 8
		var innerDefault any = 1
		var innerOther any = 2
		var cyc S
		cyc.Open = &cyc.Open

		tests := map[string]struct {
			comp    int
			val     S
			want    bool
			wantErr bool
		}{
			"ScalarMatch":      {0, S{Num: 42}, false, false},
			"ScalarDiff":       {0, S{Num: 43}, true, false},
			"PtrMatch":         {1, S{Ptr: &seven}, false, false},
			"PtrDiff":          {1, S{Ptr: &eight}, true, false},
			"PtrNil":           {1, S{}, false, true},
			"ValuerMatch":      {2, S{Custom: valuerSetterMap{"v": 9}}, false, false},
			"ValuerDiff":       {2, S{Custom: valuerSetterMap{"v": 10}}, true, false},
			"AnyMatch":         {3, S{Open: 1}, false, false},
			"AnyValuerMatch":   {3, S{Open: valuerSetterMap{"v": 1}}, false, false},
			"AnyPtrToAnyMatch": {3, S{Open: &innerDefault}, false, false},
			"AnyPtrToAnyDiff":  {3, S{Open: &innerOther}, true, false},
			"AnyNil":           {3, S{}, false, true},
			"AnyNilPtr":        {3, S{Open: (*any)(nil)}, false, true},
			"AnyCycle":         {3, cyc, false, true},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := b.Components[tt.comp].Present(reflect.ValueOf(tt.val))
				if (err != nil) != tt.wantErr || (!tt.wantErr && got != tt.want) {
					t.Errorf("Present() = (%t, %v), want (%t, err=%t)", got, err, tt.want, tt.wantErr)
				}
			})
		}
	})
}

func TestComponent_Default(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	defaultBytes := []byte{1, 2, 3}
	type S struct {
		Num    uint16
		Ptr    *int
		Custom valuerSetterMap
		Bytes  []byte
		Open   any
	}
	b := mustBind[S](t, &cache, &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "num", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 42},
			{Name: "ptr", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: int64(7)},
			{Name: "custom", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 9},
			{Name: "bytes", Schema: &asn1.Schema{Builtin: asn1.BuiltinOctetString}, Default: defaultBytes},
			{Name: "open", Schema: &asn1.Schema{Builtin: asn1.BuiltinUTF8String}, Default: "hi"},
		},
	})

	// Basic SetDefault and clone isolation (both mutating result and mutating schema slice).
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
	defaultBytes[1] = 0xAA
	var dstClone S
	if err := b.Components[3].SetDefault(reflect.ValueOf(&dstClone).Elem()); err != nil || !bytes.Equal(dstClone.Bytes, []byte{1, 2, 3}) {
		t.Errorf("SetDefault after mutating schema slice = %v, %v", dstClone.Bytes, err)
	}

	// SetDefault into a pre-populated any overwrites without mutating the previous target.
	strTarget := "old"
	s := S{Open: &strTarget}
	if err := b.Components[4].SetDefault(reflect.ValueOf(&s).Elem()); err != nil || s.Open != "hi" || strTarget != "old" {
		t.Errorf("SetDefault(pre-populated any) = (%#v, target=%q, %v), want \"hi\", target=\"old\"", s.Open, strTarget, err)
	}

	// Default Go type selection and overflow for nil any, and non-empty interface rejection.
	type anyDefaults struct {
		Int    any
		Enum   any
		Big    any
		Reader io.Reader
	}
	huge := new(big.Int).Lsh(big.NewInt(1), 80)
	bAD := mustBind[anyDefaults](t, &cache, &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "int", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: uint8(7)},
			{Name: "enum", Schema: &asn1.Schema{Builtin: asn1.BuiltinEnumerated}, Default: int64(2)},
			{Name: "big", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: huge},
			{Name: "reader", Schema: &asn1.Schema{Builtin: asn1.BuiltinUTF8String}, Default: "x"},
		},
	})
	var ad anyDefaults
	rvAD := reflect.ValueOf(&ad).Elem()
	if err := bAD.Components[0].SetDefault(rvAD); err != nil || ad.Int != int(7) {
		t.Errorf("INTEGER default into any = (%#v, %v), want int(7)", ad.Int, err)
	}
	if err := bAD.Components[1].SetDefault(rvAD); err != nil || ad.Enum != asn1.Enumerated(2) {
		t.Errorf("ENUMERATED default into any = (%#v, %v), want Enumerated(2)", ad.Enum, err)
	}
	if err := bAD.Components[2].SetDefault(rvAD); err == nil {
		t.Error("huge INTEGER default into any = nil, want overflow error")
	}
	if err := bAD.Components[3].SetDefault(rvAD); err == nil {
		t.Error("default into nil io.Reader = nil, want error")
	}
}

func TestLists(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	t.Run("SetOfSlice", func(t *testing.T) {
		t.Parallel()
		b := mustBind[asn1.SetOf[int]](t, &cache, nil)
		if b.Elems != nil || b.Index == nil {
			t.Fatalf("slice list hooks: Elems=%v Index=%v", b.Elems != nil, b.Index != nil)
		}
		var dst asn1.SetOf[int]
		rv := reflect.ValueOf(&dst).Elem()
		b.Reset(rv)
		if err := b.Finalize(rv, 0); err != nil {
			t.Fatalf("Finalize(0) error = %v", err)
		}
		if dst == nil || len(dst) != 0 {
			t.Fatalf("Finalize(0) nil slice = %#v", dst)
		}
		dst = nil
		b.Reset(rv)
		for i := range 3 {
			slot, err := b.Append(rv, i)
			if err != nil {
				t.Fatalf("Append(%d) error = %v", i, err)
			}
			_ = b.Elem.Set(slot, binding.Int64Value(int64(i*10)))
		}
		if b.Len(rv) != 3 {
			t.Fatalf("Len = %d, want 3", b.Len(rv))
		}
		var got []int64
		for i := range b.Len(rv) {
			v, _ := b.Elem.Get(b.Index(rv, i))
			got = append(got, v.Int64())
		}
		if !slices.Equal(got, []int64{0, 10, 20}) {
			t.Errorf("collected = %v, want [0 10 20]", got)
		}
		// Reset + Append zeroes reused slots.
		b.Reset(rv)
		if slot, err := b.Append(rv, 0); err != nil || slot.Int() != 0 {
			t.Errorf("reused slot = (%v, %v), want 0", slot, err)
		}
	})

	t.Run("FixedArray", func(t *testing.T) {
		t.Parallel()
		b := mustBind[[2]int](t, &cache, nil)
		var arr [2]int
		rv := reflect.ValueOf(&arr).Elem()
		if b.Len(rv) != 2 || b.Reset != nil {
			t.Fatalf("array hooks: Len=%d Reset=%v", b.Len(rv), b.Reset != nil)
		}
		s0, _ := b.Append(rv, 0)
		s0.SetInt(1)
		if err := b.Finalize(rv, 1); err == nil {
			t.Error("Finalize(1) = nil, want underflow error")
		}
		s1, _ := b.Append(rv, 1)
		s1.SetInt(2)
		if _, err := b.Append(rv, 2); err == nil {
			t.Error("Append(2) = nil, want overflow error")
		}
		if err := b.Finalize(rv, 2); err != nil || arr != [2]int{1, 2} {
			t.Fatalf("Finalize(2) = (%v, %v)", arr, err)
		}
	})

	t.Run("IterSeq", func(t *testing.T) {
		t.Parallel()
		b := mustBind[iter.Seq[int]](t, &cache, nil)
		if b.Reset != nil || b.Append != nil || b.Index != nil {
			t.Error("iter.Seq must be encode-only with Elems")
		}
		var nilSeq iter.Seq[int]
		if b.Len(reflect.ValueOf(nilSeq)) != -1 {
			t.Error("iter.Seq Len should be -1")
		}
		for range b.Elems(reflect.ValueOf(nilSeq)) {
			t.Error("nil iter.Seq yielded an element")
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
			v, _ := b.Elem.Get(elem)
			got = append(got, v.Int64())
		}
		if !slices.Equal(got, []int64{1, 2, 3}) {
			t.Errorf("Elems = %v, want [1 2 3]", got)
		}
	})

	t.Run("BytesAsSequenceOf", func(t *testing.T) {
		t.Parallel()
		s := &asn1.Schema{
			Builtin: asn1.BuiltinSequenceOf,
			Elem:    &asn1.Component{Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
		}
		b := mustBind[[]byte](t, &cache, s)
		if b.Elem.Type == nil || b.Elem.Kind != binding.KindUint64 {
			t.Fatalf("[]byte as SEQUENCE OF INTEGER: Elem = %+v", b.Elem)
		}
	})
}

func TestTags(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	ctx0 := asn1.ClassContextSpecific | 0
	ctx1 := asn1.ClassContextSpecific | 1
	ctx2 := asn1.ClassContextSpecific | 2

	intS := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	openS := &asn1.Schema{Builtin: asn1.BuiltinOpen}
	taggedOpen := openS.With(asn1.Explicit(ctx0))
	stacked := intS.With(asn1.Implicit(ctx1), asn1.Explicit(ctx2))

	tests := map[string]struct {
		b            binding.Binding[struct{}]
		opts         options.TypeOptions
		wantExplicit []asn1.Tag
		wantValue    asn1.Tag
		wantTag      asn1.Tag
		wantErr      bool
	}{
		"Plain":           {b: mustBind[int](t, &cache, intS), wantValue: asn1.TagInteger, wantTag: asn1.TagInteger},
		"Implicit":        {b: mustBind[int](t, &cache, intS), opts: options.TypeOptions{Tag: uint16(ctx1)}, wantValue: ctx1, wantTag: ctx1},
		"ImplicitOnOpen":  {b: mustBind[any](t, &cache, openS), opts: options.TypeOptions{Tag: uint16(ctx1)}, wantErr: true},
		"ImplicitTagged":  {b: mustBind[any](t, &cache, taggedOpen), opts: options.TypeOptions{Tag: uint16(ctx1)}, wantExplicit: []asn1.Tag{ctx1}, wantTag: ctx1},
		"ExplicitStacked": {b: mustBind[int](t, &cache, stacked), opts: options.TypeOptions{Tag: uint16(ctx0), Explicit: true}, wantExplicit: []asn1.Tag{ctx0, ctx2}, wantValue: ctx1, wantTag: ctx0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, err := tt.b.WithOptions(tt.opts)
			if (err != nil) != tt.wantErr {
				t.Fatalf("WithOptions() error = %v, wantErr %t", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if !slices.Equal(b.ExplicitTags, tt.wantExplicit) || b.ValueTag != tt.wantValue || b.OuterTag() != tt.wantTag {
				t.Errorf("WithOptions = (Explicit:%v Value:%v OuterTag:%v), want (%v, %v, %v)",
					b.ExplicitTags, b.ValueTag, b.OuterTag(), tt.wantExplicit, tt.wantValue, tt.wantTag)
			}
		})
	}
}

func TestRecursiveAndConcurrent(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	b := mustBind[recursiveNode](t, &cache, nil)
	if &b.Components[1].Components[0] != &b.Components[0] {
		t.Error("recursiveNode.Next binding != recursiveNode")
	}
	if b2 := mustBind[recursiveNode](t, &cache, b.Schema); &b2.Components[0] != &b.Components[0] {
		t.Error("cache hit returned different binding")
	}
	if a, b := mustBind[int](t, &cache, nil), mustBind[**int](t, &cache, nil); a.Type != b.Type || a.Schema != b.Schema {
		t.Error("pointer type did not share binding with dereferenced type")
	}
	if a, b := mustBind[string](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinIA5String}),
		mustBind[string](t, &cache, &asn1.Schema{Builtin: asn1.BuiltinIA5String}); a.Schema != b.Schema {
		t.Error("distinct bare built-in schemas did not share canonical cache entry")
	}
	namedA := &asn1.Schema{Name: "A", Builtin: asn1.BuiltinOctetString}
	namedB := &asn1.Schema{Name: "B", Builtin: asn1.BuiltinOctetString}
	if a, b := mustBind[string](t, &cache, namedA), mustBind[string](t, &cache, namedB); a.Schema != namedA || b.Schema != namedB {
		t.Error("default cache did not preserve named bare built-in schemas")
	}
	ignoreNames := binding.Cache[struct{}]{IgnoreName: true}
	bare := mustBind[string](t, &ignoreNames, &asn1.Schema{Builtin: asn1.BuiltinOctetString})
	if a, b := mustBind[string](t, &ignoreNames, namedA), mustBind[string](t, &ignoreNames, namedB); a.Schema != bare.Schema || b.Schema != bare.Schema {
		t.Error("IgnoreSchemaName cache did not share canonical entry for named bare built-in schemas")
	}
	taggedNamed := &asn1.Schema{
		Name:     "Tagged",
		Builtin:  asn1.BuiltinOctetString,
		Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}},
	}
	if got := mustBind[string](t, &ignoreNames, taggedNamed); got.Schema != taggedNamed {
		t.Error("IgnoreSchemaName cache canonicalized tagged schema")
	}
	if bs := mustBind[struct{ A, B string }](t, &ignoreNames, &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "a", Schema: namedA},
			{Name: "b", Schema: namedB},
		},
	}); bs.Components[0].Binding.Schema != bare.Schema || bs.Components[1].Binding.Schema != bare.Schema {
		t.Error("IgnoreSchemaName cache did not canonicalize component schemas")
	}
	if bt := mustBind[treeNode](t, &cache, nil); &bt.Components[1].Elem.Components[0] != &bt.Components[0] {
		t.Error("treeNode slice recursion cycle not closed")
	}

	// Cold concurrent mutual-recursion resolution (verified under -race).
	var fresh binding.Cache[struct{}]
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			if i%2 == 0 {
				ba, err := fresh.Bind[mutualA](nil)
				if err != nil || &ba.Components[0].Components[0].Components[0] != &ba.Components[0] {
					t.Errorf("Bind[mutualA] = (%v, %v)", ba, err)
				}
			} else {
				bb, err := fresh.Bind[mutualB](nil)
				if err != nil || &bb.Components[0].Components[0].Components[0] != &bb.Components[0] {
					t.Errorf("Bind[mutualB] = (%v, %v)", bb, err)
				}
			}
		})
	}
	wg.Wait()
}

func TestCacheCodec(t *testing.T) {
	t.Parallel()
	type envelope struct {
		Raw  fakeRaw
		Flag fakeFlag
		Num  customDecodeInt
	}

	var defaultCache binding.Cache[struct{}]
	if _, err := defaultCache.Bind[envelope](nil); err == nil {
		t.Error("default cache accepted non-interface open type")
	}

	custom := binding.Cache[string]{
		Codec: func(typ reflect.Type) (string, bool, bool) {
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

	bEnv, err := custom.Bind[envelope](nil)
	if err != nil {
		t.Fatalf("Bind[envelope] error = %v", err)
	}
	if bRaw := bEnv.Components[0].Binding; bRaw.Codec != "raw" || bRaw.Get != nil || bRaw.Set != nil {
		t.Errorf("fakeRaw binding = %+v", bRaw)
	}
	if bFlag := bEnv.Components[1].Binding; bFlag.Codec != "flag" || bFlag.Get != nil || bFlag.Set != nil {
		t.Errorf("fakeFlag binding = %+v", bFlag)
	}
	// Decode-only custom codec still binds standard Get hook.
	bNum := bEnv.Components[2].Binding
	if bNum.Codec != "custom-int" || bNum.Get == nil {
		t.Fatalf("customDecodeInt binding = %+v, want Codec and fallback Get", bNum)
	}
	if v, err := bNum.Get(reflect.ValueOf(customDecodeInt(7))); err != nil || v.Int64() != 7 {
		t.Errorf("customDecodeInt Get = (%v, %v)", v, err)
	}
	if bPtr, err := custom.Bind[*fakeRaw](nil); err != nil || bPtr.Codec != "raw" || bPtr.Schema != bEnv.Components[0].Binding.Schema {
		t.Errorf("Bind[*fakeRaw] = (%+v, %v), want raw codec with shared schema", bPtr, err)
	}
}

func TestBindType_Errors(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	type selfPtr *selfPtr

	intS := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	seqOfInt := &asn1.Schema{Builtin: asn1.BuiltinSequenceOf, Elem: &asn1.Component{Schema: intS}}

	choiceOneInt := &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "a", Schema: intS}}}
	choiceTwoInt := &asn1.Schema{Builtin: asn1.BuiltinChoice, Components: []asn1.Component{{Name: "a", Schema: intS}, {Name: "b", Schema: intS}}}
	type dupChoiceAlts struct {
		asn1.Choice
		A *int
		B *int
	}
	type dupChoiceIface interface {
		isDup(_ asn1.ChoiceOf[dupChoiceAlts])
	}
	type unimplChoiceAlts struct {
		asn1.Choice
		A *int
	}
	type unimplChoiceIface interface {
		isUnimpl(_ asn1.ChoiceOf[unimplChoiceAlts])
	}
	type ifaceAltAlts struct {
		asn1.Choice
		A any
	}
	type ifaceAltChoice interface {
		isIfaceAlt(_ asn1.ChoiceOf[ifaceAltAlts])
	}
	cases := map[string]struct {
		typ reflect.Type
		s   *asn1.Schema
	}{
		"NilType":            {nil, intS},
		"InvalidSchema":      {reflect.TypeFor[int](), &asn1.Schema{}},
		"UnresolvedRef":      {reflect.TypeFor[int](), asn1.ComponentSchema[int]()},
		"SelfPtr":            {reflect.TypeFor[selfPtr](), intS},
		"PromotedSchema":     {reflect.TypeFor[outerBadBase](), nil},
		"FieldCountMismatch": {reflect.TypeFor[struct{ A int }](), &asn1.Schema{Builtin: asn1.BuiltinSequence}},
		"NonStructSequence":  {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinSequence}},
		"NonListSequenceOf":  {reflect.TypeFor[int](), seqOfInt},
		"IterSeq2":           {reflect.TypeFor[iter.Seq2[int, int]](), seqOfInt},
		"ChoiceNonStruct":    {reflect.TypeFor[int](), choiceOneInt},
		"ChoiceFieldCount":   {reflect.TypeFor[struct{ A *int }](), choiceTwoInt},
		"ChoiceNonNilable":   {reflect.TypeFor[struct{ A int }](), choiceOneInt},
		"ChoiceGroup": {reflect.TypeFor[struct {
			A *int
			asn1.Extensible
			G *struct{ B *int } `asn1:"group"`
		}](), &asn1.Schema{
			Builtin:    asn1.BuiltinChoice,
			Extensible: true,
			Components: []asn1.Component{{Name: "a", Schema: intS}},
			Extensions: []asn1.Component{{Name: "b", Schema: intS}},
		}},
		"ChoiceIfaceDuplicate":     {reflect.TypeFor[dupChoiceIface](), choiceTwoInt},
		"ChoiceIfaceUnimplemented": {reflect.TypeFor[unimplChoiceIface](), choiceOneInt},
		"ChoiceIfaceFieldCount":    {reflect.TypeFor[unimplChoiceIface](), choiceTwoInt},
		"ChoiceIfaceAltIsIface":    {reflect.TypeFor[ifaceAltChoice](), choiceOneInt},
		"External":                 {reflect.TypeFor[struct{}](), &asn1.Schema{Builtin: asn1.BuiltinExternal}},
		"ConcreteOpen":             {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinOpen}},
		"WrongBool":                {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinBoolean}},
		"WrongInt":                 {reflect.TypeFor[string](), intS},
		"WrongReal":                {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinReal}},
		"WrongOctetString":         {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinOctetString}},
		"WrongNull":                {reflect.TypeFor[struct{ A int }](), &asn1.Schema{Builtin: asn1.BuiltinNull}},
		"WrongBitString":           {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinBitString}},
		"UintptrBitString":         {reflect.TypeFor[uintptr](), &asn1.Schema{Builtin: asn1.BuiltinBitString}},
		"WrongOID":                 {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinOID}},
		"WrongRelativeOID":         {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinRelativeOID}},
		"WrongString":              {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinUTF8String}},
		"WrongTime":                {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinUTCTime}},
		"WrongDuration":            {reflect.TypeFor[int32](), &asn1.Schema{Builtin: asn1.BuiltinDuration}},
		"NonScalarDefault": {reflect.TypeFor[struct{ A []int }](), &asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Components: []asn1.Component{{Name: "a", Schema: seqOfInt, Default: []int{1}}},
		}},
		"WrongDefaultType": {reflect.TypeFor[struct{ A int }](), &asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Components: []asn1.Component{{Name: "a", Schema: intS, Default: "not an int"}},
		}},
		"InvalidDefaultValue": {reflect.TypeFor[struct{ S string }](), &asn1.Schema{
			Builtin:    asn1.BuiltinSequence,
			Components: []asn1.Component{{Name: "s", Schema: &asn1.Schema{Builtin: asn1.BuiltinNumericString}, Default: "abc"}},
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := cache.BindType(tc.typ, tc.s); err == nil {
				t.Errorf("BindType(%v, %+v) = nil, want error", tc.typ, tc.s)
			}
		})
	}
}

func TestSet_CopiesBytes(t *testing.T) {
	t.Parallel()
	type namedBytes []byte
	type namedArray [3]byte
	var cache binding.Cache[struct{}]
	for name, tt := range map[string]struct {
		target any // pointer to the value passed to Set
		want   any
	}{
		"Slice":             {&[]byte{0}, []byte("abc")},
		"EmptySlice":        {&[]byte{}, []byte("abc")},
		"NamedSlice":        {&namedBytes{0}, namedBytes("abc")},
		"Array":             {new([3]byte), [3]byte{'a', 'b', 'c'}},
		"NamedArray":        {new(namedArray), namedArray{'a', 'b', 'c'}},
		"String":            {new(string), "abc"},
		"BinaryUnmarshaler": {new(binUnmarshalOnly), binUnmarshalOnly{got: []byte("abc")}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := reflect.ValueOf(tt.target).Elem()
			b, err := cache.BindType(v.Type(), &asn1.Schema{Builtin: asn1.BuiltinOctetString})
			if err != nil {
				t.Fatalf("BindType() error = %v", err)
			}
			src := []byte("abc")
			if err := b.Set(v, binding.BytesValue(src)); err != nil {
				t.Fatalf("Set() error = %v", err)
			}
			clear(src)
			if got := v.Interface(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("value after overwriting the source = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSet_UnaddressablePanics(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	bBin := mustBind[binFull](t, &cache, nil)
	bVS := mustBind[valuerSetterMap](t, &cache, nil)
	bBig := mustBind[big.Int](t, &cache, nil)

	cases := map[string]func(){
		"BinaryUnmarshaler": func() { _ = bBin.Set(reflect.ValueOf(binFull{}), binding.BytesValue([]byte{1})) },
		"ValueSetter":       func() { _ = bVS.ValueSetter(reflect.ValueOf(valuerSetterMap{}), func(any) error { return nil }) },
		"big.Int":           func() { _ = bBig.Set(reflect.ValueOf(big.Int{}), binding.Int64Value(1)) },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("expected panic on unaddressable value")
				}
			}()
			fn()
		})
	}
}

type (
	choiceValAlt  string
	choicePtrAlt  struct{ N int }
	choiceBadAlt  int
	choiceTestAlt struct {
		asn1.Choice
		Val *choiceValAlt `asn1:"tag:0"`
		Ptr *choicePtrAlt `asn1:"tag:1"`
		asn1.Extensible
		Ext *choiceValAlt2 `asn1:"tag:2"`
	}
	choiceValAlt2 int
	choiceIface   interface {
		isChoiceIface(_ asn1.ChoiceOf[choiceTestAlt])
	}
)

func (choiceValAlt) isChoiceIface(asn1.ChoiceOf[choiceTestAlt])  {}
func (*choicePtrAlt) isChoiceIface(asn1.ChoiceOf[choiceTestAlt]) {}
func (choiceValAlt2) isChoiceIface(asn1.ChoiceOf[choiceTestAlt]) {}
func (choiceBadAlt) isChoiceIface(asn1.ChoiceOf[choiceTestAlt])  {}

func TestChoice(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	t.Run("FatStruct", func(t *testing.T) {
		t.Parallel()
		type C struct {
			asn1.Choice
			A *int   `asn1:"tag:0"`
			B []byte `asn1:"tag:1"`
			asn1.Extensible
			C *string `asn1:"tag:2"`
		}
		b := mustBind[C](t, &cache, nil)
		if b.IsDeferred() || b.GetChoice == nil || b.AllocChoice == nil {
			t.Fatalf("unexpected CHOICE binding: deferred=%t", b.IsDeferred())
		}
		if len(b.Components) != 2 || len(b.Extensions) != 1 {
			t.Fatalf("components=%d extensions=%d, want 2, 1", len(b.Components), len(b.Extensions))
		}

		// Select root and extension alternatives.
		comp, val, err := b.GetChoice(reflect.ValueOf(C{A: new(5)}))
		if err != nil || comp != &b.Components[0] || val.Elem().Int() != 5 {
			t.Errorf("GetChoice(A) = (%v, %v, %v), want (&Components[0], *5, nil)", comp, val, err)
		}
		comp, val, err = b.GetChoice(reflect.ValueOf(C{C: new("x")}))
		if err != nil || comp != &b.Extensions[0] || val.Elem().String() != "x" {
			t.Errorf("GetChoice(C) = (%v, %v, %v), want (&Extensions[0], *x, nil)", comp, val, err)
		}
		if _, _, err := b.GetChoice(reflect.ValueOf(C{})); err == nil {
			t.Error("GetChoice(empty) = nil, want error")
		}
		if _, _, err := b.GetChoice(reflect.ValueOf(C{A: new(1), B: []byte{}})); err == nil {
			t.Error("GetChoice(multiple) = nil, want error")
		}

		// AllocChoice clears previous alternative when switching.
		c := C{A: new(7)}
		altB := &b.Components[1]
		target, err := b.AllocChoice(reflect.ValueOf(&c).Elem(), altB)
		if err == nil {
			err = altB.Set(target.Value, binding.BytesValue(nil))
		}
		if err == nil {
			target.Commit()
		}
		if err != nil || c.A != nil || c.B == nil || len(c.B) != 0 {
			t.Errorf("AllocChoice(B empty) = %+v, err=%v, want A=nil, B=[]byte{}", c, err)
		}
	})

	t.Run("Interface", func(t *testing.T) {
		t.Parallel()
		b := mustBind[choiceIface](t, &cache, nil)
		if b.IsDeferred() || b.GetChoice == nil || b.AllocChoice == nil {
			t.Fatalf("unexpected CHOICE interface binding: deferred=%t", b.IsDeferred())
		}

		// Select value, pointer-to-value (dereferenced), pointer receiver, extension.
		var v choiceIface = choiceValAlt("hi")
		comp, dv, err := b.GetChoice(reflect.ValueOf(&v).Elem())
		if err != nil || comp != &b.Components[0] || dv.String() != "hi" {
			t.Errorf("GetChoice(val) = (%v, %v, %v), want (&Components[0], hi, nil)", comp, dv, err)
		}
		v = new(choiceValAlt("ptr"))
		comp, dv, err = b.GetChoice(reflect.ValueOf(&v).Elem())
		if err != nil || comp != &b.Components[0] || dv.String() != "ptr" {
			t.Errorf("GetChoice(*val) = (%v, %v, %v), want (&Components[0], ptr, nil)", comp, dv, err)
		}
		v = &choicePtrAlt{N: 9}
		comp, dv, err = b.GetChoice(reflect.ValueOf(&v).Elem())
		if err != nil || comp != &b.Components[1] || dv.Field(0).Int() != 9 {
			t.Errorf("GetChoice(*ptr) = (%v, %v, %v), want (&Components[1], {9}, nil)", comp, dv, err)
		}
		v = choiceValAlt2(4)
		comp, dv, err = b.GetChoice(reflect.ValueOf(&v).Elem())
		if err != nil || comp != &b.Extensions[0] || dv.Int() != 4 {
			t.Errorf("GetChoice(ext) = (%v, %v, %v), want (&Extensions[0], 4, nil)", comp, dv, err)
		}

		// Errors: nil interface, typed nil, unlisted type.
		var nilIface choiceIface
		if _, _, err := b.GetChoice(reflect.ValueOf(&nilIface).Elem()); err == nil {
			t.Error("GetChoice(nil) = nil, want error")
		}
		var typedNil choiceIface = (*choicePtrAlt)(nil)
		if _, _, err := b.GetChoice(reflect.ValueOf(&typedNil).Elem()); err == nil {
			t.Error("GetChoice(typed nil) = nil, want error")
		}
		var unlisted choiceIface = choiceBadAlt(1)
		if _, _, err := b.GetChoice(reflect.ValueOf(&unlisted).Elem()); err == nil {
			t.Error("GetChoice(unlisted) = nil, want error")
		}

		// AllocChoice produces value for value receiver and pointer for pointer receiver,
		// and replaces an existing pointer value without unwrapping into it.
		var target choiceIface = &choicePtrAlt{N: 1}
		alt0 := &b.Components[0]
		ct, err := b.AllocChoice(reflect.ValueOf(&target).Elem(), alt0)
		if err == nil {
			err = alt0.Set(ct.Value, binding.StringValue("ok"))
		}
		if err != nil {
			t.Fatalf("AllocChoice(val) error = %v", err)
		}
		ct.Commit()
		if got, ok := target.(choiceValAlt); !ok || got != "ok" {
			t.Errorf("target = %#v, want choiceValAlt(\"ok\")", target)
		}

		ct, err = b.AllocChoice(reflect.ValueOf(&target).Elem(), &b.Components[1])
		if err != nil {
			t.Fatalf("AllocChoice(ptr) error = %v", err)
		}
		ct.Value.Field(0).SetInt(42)
		ct.Commit()
		if got, ok := target.(*choicePtrAlt); !ok || got.N != 42 {
			t.Errorf("target = %#v, want &choicePtrAlt{N: 42}", target)
		}
	})

	t.Run("MatchesTag", func(t *testing.T) {
		t.Parallel()
		type Inner struct {
			asn1.Choice
			Leaf *int `asn1:"tag:0"`
		}
		type Outer struct {
			asn1.Choice
			Nest *Inner
			B    *string `asn1:"tag:1"`
		}
		intB := mustBind[int](t, &cache, nil)
		if !intB.MatchesTag(asn1.TagInteger) || intB.MatchesTag(asn1.TagBoolean) {
			t.Errorf("int MatchesTag mismatch")
		}
		openB := mustBind[any](t, &cache, nil)
		if !openB.MatchesTag(asn1.TagBoolean) || !openB.MatchesTag(asn1.ClassContextSpecific|9) {
			t.Errorf("open MatchesTag mismatch")
		}
		outerB := mustBind[Outer](t, &cache, nil)
		if !outerB.MatchesTag(asn1.ClassContextSpecific|0) || !outerB.MatchesTag(asn1.ClassContextSpecific|1) || outerB.MatchesTag(asn1.ClassContextSpecific|2) {
			t.Errorf("nested CHOICE MatchesTag mismatch")
		}
		if got := outerB.MinOuterTag(true); got != asn1.ClassContextSpecific|0 {
			t.Errorf("nested CHOICE MinOuterTag(true) = %s, want [0]", got)
		}
		if got := intB.MinOuterTag(true); got != asn1.TagInteger {
			t.Errorf("int MinOuterTag(true) = %s, want [UNIVERSAL 2]", got)
		}
		if got := openB.MinOuterTag(true); got != 0 {
			t.Errorf("open MinOuterTag(true) = %s, want 0", got)
		}
		customChoiceB := mustBind[valuerSetterMap](t, &cache, &asn1.Schema{
			Builtin: asn1.BuiltinChoice,
			Components: []asn1.Component{
				{Name: "a", Taggings: []asn1.Tagging{{Tag: asn1.ClassContextSpecific | 0}}, Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
			},
		})
		if !customChoiceB.MatchesTag(asn1.ClassContextSpecific|0) || customChoiceB.MatchesTag(asn1.TagInteger) {
			t.Errorf("custom-codec CHOICE MatchesTag mismatch")
		}
	})

	t.Run("MinRootTagAndCanonicalSetOrder", func(t *testing.T) {
		t.Parallel()
		type ExtChoice struct {
			asn1.Choice
			Root *int `asn1:"tag:5"`
			asn1.Extensible
			Ext *string `asn1:"tag:1"`
		}
		type SetWithChoice struct {
			asn1.Set
			C ExtChoice
			B int `asn1:"tag:3"`
			asn1.Extensible
			E *int `asn1:"tag:0"`
			_ asn1.Extensible
			A bool `asn1:"tag:2"`
		}

		// Verify MinOuterTag(false) ignores CHOICE extension alternatives, unlike MinOuterTag(true).
		var c1 binding.Cache[struct{}]
		choiceB := mustBind[ExtChoice](t, &c1, nil)
		if got := choiceB.MinOuterTag(true); got != asn1.ClassContextSpecific|1 {
			t.Errorf("ExtChoice.MinOuterTag(true) = %s, want [1]", got)
		}
		if got := choiceB.MinOuterTag(false); got != asn1.ClassContextSpecific|5 {
			t.Errorf("ExtChoice.MinOuterTag(false) = %s, want [5]", got)
		}

		// Check canonical SET order both in a fresh cache (where ExtChoice is
		// not bound yet) and in c1 (where ExtChoice is already bound).
		wantNames := []string{"A", "B", "C"}
		for name, cp := range map[string]*binding.Cache[struct{}]{
			"FreshCache": new(binding.Cache[struct{}]),
			"WarmCache":  &c1,
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				setB := mustBind[SetWithChoice](t, cp, nil)
				if len(setB.Components) != len(wantNames) {
					t.Fatalf("len(Components) = %d, want %d", len(setB.Components), len(wantNames))
				}
				if setB.Components2 != nil {
					t.Errorf("SET Components2 = %v, want nil", setB.Components2)
				}
				if len(setB.Extensions) != 1 || setB.Extensions[0].Schema.Name != "E" {
					t.Errorf("SET Extensions = %v, want [E]", setB.Extensions)
				}
				for i, want := range wantNames {
					if got := setB.Components[i].Schema.Name; got != want {
						t.Errorf("Components[%d].Name = %q, want %q", i, got, want)
					}
				}
			})
		}

		// SEQUENCE preserves declaration order across Components and Components2.
		type SeqWithOrder struct {
			C int `asn1:"tag:5"`
			B int `asn1:"tag:3"`
			asn1.Extensible
			E *int `asn1:"tag:0"`
			_ asn1.Extensible
			A bool `asn1:"tag:2"`
		}
		seqB := mustBind[SeqWithOrder](t, &c1, nil)
		if len(seqB.Components) != 2 || seqB.Components[0].Schema.Name != "C" || seqB.Components[1].Schema.Name != "B" {
			t.Errorf("SEQUENCE Components = %v, want [C B]", seqB.Components)
		}
		if len(seqB.Components2) != 1 || seqB.Components2[0].Schema.Name != "A" {
			t.Errorf("SEQUENCE Components2 = %v, want [A]", seqB.Components2)
		}
	})
}
