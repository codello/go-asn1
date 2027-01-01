package binding_test

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"reflect"
	"slices"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
)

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

func TestBindScalar(t *testing.T) {
	t.Parallel()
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
	var cache binding.Cache[struct{}]
	now := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	hugeInt := new(big.Int).Lsh(big.NewInt(1), 80)
	tooBigFloat, _, _ := new(big.Float).SetPrec(64).Parse("1e400", 10)

	tests := map[string]struct {
		typ     reflect.Type
		builtin asn1.Builtin
		kind    binding.Kind
		good    []binding.Value
		bad     []binding.Value
	}{
		"Bool": {
			typ: reflect.TypeFor[customBool](), builtin: asn1.BuiltinBoolean, kind: binding.KindBool,
			good: []binding.Value{binding.BoolValue(true), binding.BoolValue(false)},
		},
		"Int8": {
			typ: reflect.TypeFor[int8](), builtin: asn1.BuiltinInteger, kind: binding.KindInt64,
			good: []binding.Value{binding.Int64Value(-128), binding.Uint64Value(127), binding.BigIntValue(big.NewInt(10))},
			bad:  []binding.Value{binding.Int64Value(128), binding.Uint64Value(math.MaxUint64), binding.BigIntValue(hugeInt)},
		},
		"Uint8": {
			typ: reflect.TypeFor[uint8](), builtin: asn1.BuiltinInteger, kind: binding.KindUint64,
			good: []binding.Value{binding.Uint64Value(255), binding.Int64Value(42), binding.BigIntValue(big.NewInt(7))},
			bad:  []binding.Value{binding.Int64Value(-1), binding.Uint64Value(256), binding.BigIntValue(big.NewInt(-1)), binding.BigIntValue(hugeInt)},
		},
		"BigInt": {
			typ: reflect.TypeFor[big.Int](), builtin: asn1.BuiltinInteger, kind: binding.KindBigInt,
			good: []binding.Value{binding.BigIntValue(hugeInt), binding.BigIntValue(big.NewInt(-5)), binding.Int64Value(-99), binding.Uint64Value(math.MaxUint64)},
		},
		"Float32": {
			typ: reflect.TypeFor[float32](), builtin: asn1.BuiltinReal, kind: binding.KindFloat64,
			good: []binding.Value{binding.Float64Value(1.5), binding.Float64Value(math.Inf(1)), binding.BigFloatValue(big.NewFloat(2.25))},
			bad:  []binding.Value{binding.Float64Value(math.MaxFloat64)},
		},
		"Float64": {
			typ: reflect.TypeFor[float64](), builtin: asn1.BuiltinReal, kind: binding.KindFloat64,
			good: []binding.Value{binding.Float64Value(math.NaN()), binding.BigFloatValue(big.NewFloat(1.5))},
			bad:  []binding.Value{binding.BigFloatValue(tooBigFloat)},
		},
		"BigFloat": {
			typ: reflect.TypeFor[big.Float](), builtin: asn1.BuiltinReal, kind: binding.KindBigFloat,
			// A value does not keep the precision of the previous value.
			good: []binding.Value{binding.BigFloatValue(new(big.Float).SetPrec(1)), binding.Float64Value(3.5), binding.BigFloatValue(big.NewFloat(2.5))},
			bad:  []binding.Value{binding.Float64Value(math.NaN())},
		},
		"OctetString/Slice": {
			typ: reflect.TypeFor[[]byte](), builtin: asn1.BuiltinOctetString, kind: binding.KindBytes,
			good: []binding.Value{binding.BytesValue([]byte("abc")), binding.StringValue("xy")},
		},
		"OctetString/Array": {
			typ: reflect.TypeFor[[3]byte](), builtin: asn1.BuiltinOctetString, kind: binding.KindBytes,
			good: []binding.Value{binding.BytesValue([]byte{7, 8, 9}), binding.StringValue("abc")},
			bad:  []binding.Value{binding.BytesValue([]byte{1, 2}), binding.BytesValue([]byte{1, 2, 3, 4})},
		},
		"OctetString/String": {
			typ: reflect.TypeFor[customString](), builtin: asn1.BuiltinOctetString, kind: binding.KindString,
			good: []binding.Value{binding.StringValue("\x00\xffa"), binding.BytesValue([]byte{0x00, 0xFF})},
		},
		"OctetString/Binary": {
			typ: reflect.TypeFor[binFull](), builtin: asn1.BuiltinOctetString, kind: binding.KindBytes,
			good: []binding.Value{binding.BytesValue([]byte{0xCA, 0xFE}), binding.StringValue("xy")},
		},
		"BitString": {
			typ: reflect.TypeFor[customBitString](), builtin: asn1.BuiltinBitString, kind: binding.KindBitString,
			good: []binding.Value{binding.BitStringValue(asn1.BitString{Bytes: []byte{0xC0}, BitLength: 2})},
		},
		"BitString/Uint16": {
			typ: reflect.TypeFor[uint16](), builtin: asn1.BuiltinBitString, kind: binding.KindBitString,
			good: []binding.Value{binding.BitStringUintValue(0b101, 16)},
			bad:  []binding.Value{binding.BitStringUintValue(1<<16, 32)},
		},
		"OID": {
			typ: reflect.TypeFor[customOID](), builtin: asn1.BuiltinOID, kind: binding.KindOID,
			good: []binding.Value{binding.OIDValue(asn1.ObjectIdentifier{1, 2})},
			bad:  []binding.Value{binding.OIDValue(asn1.ObjectIdentifier{3, 0})},
		},
		"RelativeOID": {
			typ: reflect.TypeFor[customRelativeOID](), builtin: asn1.BuiltinRelativeOID, kind: binding.KindRelativeOID,
			good: []binding.Value{binding.RelativeOIDValue(asn1.RelativeOID{5, 6})},
			bad:  []binding.Value{binding.RelativeOIDValue(asn1.RelativeOID{})},
		},
		"Null": {
			typ: reflect.TypeFor[customEmpty](), builtin: asn1.BuiltinNull, kind: binding.KindNull,
			good: []binding.Value{binding.NullValue()},
		},
		"UTF8String": {
			typ: reflect.TypeFor[customString](), builtin: asn1.BuiltinUTF8String, kind: binding.KindString,
			good: []binding.Value{binding.StringValue("héllo")},
			bad:  []binding.Value{binding.StringValue("\xff")},
		},
		"IA5String": {
			typ: reflect.TypeFor[customString](), builtin: asn1.BuiltinIA5String, kind: binding.KindString,
			good: []binding.Value{binding.StringValue("hi@example.com")},
			bad:  []binding.Value{binding.StringValue("ä")},
		},
		"UTCTime": {
			typ: reflect.TypeFor[customTime](), builtin: asn1.BuiltinUTCTime, kind: binding.KindTime,
			good: []binding.Value{binding.TimeValue(now)},
			bad:  []binding.Value{binding.TimeValue(time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC))},
		},
		"Date": {
			typ: reflect.TypeFor[customTime](), builtin: asn1.BuiltinDate, kind: binding.KindTime,
			good: []binding.Value{binding.TimeValue(time.Date(2025, 3, 4, 0, 0, 0, 0, asn1.LocalTime))},
			bad:  []binding.Value{binding.TimeValue(now)},
		},
		"Duration": {
			typ: reflect.TypeFor[customDuration](), builtin: asn1.BuiltinDuration, kind: binding.KindDuration,
			good: []binding.Value{binding.DurationValue(3 * time.Second)},
			bad:  []binding.Value{binding.DurationValue(-time.Second)},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, err := cache.BindType(tt.typ, &asn1.Schema{Builtin: tt.builtin})
			if err != nil || b.Kind != tt.kind {
				t.Fatalf("BindType() = (kind %v, %v), want kind %v", b.Kind, err, tt.kind)
			}
			dst := reflect.New(tt.typ).Elem()
			for _, v := range tt.good {
				if err := b.Set(dst, v); err != nil {
					t.Errorf("Set(%+v) error = %v", v, err)
					continue
				}
				got, err := b.Get(dst)
				if err != nil || got.Kind() != tt.kind || !got.EqualFor(v, b.Schema) {
					t.Errorf("Get() after Set(%+v) = (%+v, %v)", v, got, err)
				}
			}
			for _, v := range tt.bad {
				if err := b.Set(dst, v); err == nil {
					t.Errorf("Set(%+v) error = nil, want error", v)
				}
			}
		})
	}
}

// Get accepts values that are not addressable. The binary interfaces have
// precedence over the underlying type.
func TestGet_OctetString(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	tests := map[string]struct {
		val     any
		want    []byte
		wantErr bool
	}{
		"Array":           {val: [3]byte{4, 5, 6}, want: []byte{4, 5, 6}},
		"Marshaler":       {val: binMarshalOnly{}, want: []byte{0xAB}},
		"MarshalerError":  {val: binMarshalOnly{err: errors.New("test")}, wantErr: true},
		"MarshalerSlice":  {val: customBytesBin{1, 2}, want: []byte{0xFF}},
		"MarshalerString": {val: customStringBin("ab"), want: []byte{0xFE}},
		"Appender":        {val: binAppendOnly{}, want: []byte{0xCD, 0xEF}},
		"AppenderError":   {val: binAppendOnly{err: errors.New("test")}, wantErr: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := reflect.ValueOf(tt.val)
			b, err := cache.BindType(v.Type(), &asn1.Schema{Builtin: asn1.BuiltinOctetString})
			if err != nil {
				t.Fatalf("BindType() error = %v", err)
			}
			got, err := b.Get(v)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Get() error = %v, wantErr %t", err, tt.wantErr)
			}
			if !tt.wantErr && !bytes.Equal(got.Bytes(), tt.want) {
				t.Errorf("Get() = % X, want % X", got.Bytes(), tt.want)
			}
		})
	}
}

func TestAppendBytes(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	b := mustBind[binAppendOnly](t, &cache, nil)
	if got, err := b.AppendBytes(reflect.ValueOf(binAppendOnly{}), []byte{0x01}); err != nil || !bytes.Equal(got, []byte{0x01, 0xCD, 0xEF}) {
		t.Errorf("AppendBytes() = (% X, %v), want 01 CD EF", got, err)
	}
}

// A type that supports only one direction has no hook for the other one.
func TestBindScalar_OneDirection(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	if b := mustBind[binMarshalOnly](t, &cache, nil); b.Get == nil || b.Set != nil {
		t.Errorf("BinaryMarshaler: has Get = %t, has Set = %t, want true, false", b.Get != nil, b.Set != nil)
	}
	if b := mustBind[binUnmarshalOnly](t, &cache, nil); b.Get != nil || b.Set == nil {
		t.Errorf("BinaryUnmarshaler: has Get = %t, has Set = %t, want false, true", b.Get != nil, b.Set != nil)
	}
}

func TestSet_ReusesSlice(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	b := mustBind[[]byte](t, &cache, nil)
	buf := make([]byte, 4)
	dst := buf
	if err := b.Set(reflect.ValueOf(&dst).Elem(), binding.BytesValue([]byte{9, 8})); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if !bytes.Equal(dst, []byte{9, 8}) || &dst[0] != &buf[0] {
		t.Errorf("Set() = % X, same array = %t, want 09 08 in the same array", dst, &dst[0] == &buf[0])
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
