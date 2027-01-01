package binding

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"slices"
	"strconv"
	"time"
	"unsafe"

	"codello.dev/asn1"
)

// Kind identifies the canonical Go value type held in a [Value].
type Kind uint8

// Predefined [Kind] values.
const (
	KindNone        Kind = iota
	KindBool             // bool
	KindInt64            // int64
	KindUint64           // uint64
	KindBigInt           // *big.Int
	KindFloat64          // float64
	KindBigFloat         // *big.Float
	KindBytes            // []byte
	KindString           // string
	KindTime             // time.Time
	KindDuration         // time.Duration
	KindBitString        // asn1.BitString
	KindOID              // asn1.ObjectIdentifier
	KindRelativeOID      // asn1.RelativeOID
	KindNull             // NULL (no payload)
)

// kindNames maps each [Kind] to its human-readable name.
var kindNames = [...]string{
	KindNone:        "none",
	KindBool:        "bool",
	KindInt64:       "int64",
	KindUint64:      "uint64",
	KindBigInt:      "*big.Int",
	KindFloat64:     "float64",
	KindBigFloat:    "*big.Float",
	KindBytes:       "[]byte",
	KindString:      "string",
	KindTime:        "time.Time",
	KindDuration:    "time.Duration",
	KindBitString:   "asn1.BitString",
	KindOID:         "asn1.ObjectIdentifier",
	KindRelativeOID: "asn1.RelativeOID",
	KindNull:        "NULL",
}

// String returns the name of k.
func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "Kind(" + strconv.FormatUint(uint64(k), 10) + ")"
}

// Distinct pointer types stored inside Value.any so slices and strings fit in a
// single interface word with zero heap allocations.
type (
	bytesPtr  *byte
	stringPtr *byte
	oidPtr    *uint
)

// Value holds a canonical scalar ASN.1 value, avoiding heap allocations in the
// common case.
//
// Values of time.Time outside the int64 UnixNano range may allocate.
type Value struct {
	kind   Kind
	bitLen uint8  // bit length (0..64) when kind == KindBitString and any == nil
	num    uint64 // scalar bits, slice/string length, BitString.BitLength, or UnixNano
	any    any    // *big.Int, *big.Float, bytesPtr, stringPtr, oidPtr, *time.Location, or time.Time
}

// Kind returns the [Kind] of v.
func (v Value) Kind() Kind { return v.kind }

// BoolValue returns a [Value] holding b.
func BoolValue(b bool) Value {
	var n uint64
	if b {
		n = 1
	}
	return Value{kind: KindBool, num: n}
}

// Int64Value returns a [Value] holding n.
func Int64Value(n int64) Value {
	return Value{kind: KindInt64, num: uint64(n)}
}

// Uint64Value returns a [Value] holding n.
func Uint64Value(n uint64) Value {
	return Value{kind: KindUint64, num: n}
}

// BigIntValue returns a [Value] holding n. n must not be nil.
func BigIntValue(n *big.Int) Value {
	if n == nil {
		panic("binding: nil *big.Int")
	}
	return Value{kind: KindBigInt, any: n}
}

// Float64Value returns a [Value] holding f.
func Float64Value(f float64) Value {
	return Value{kind: KindFloat64, num: math.Float64bits(f)}
}

// BigFloatValue returns a [Value] holding f. f must not be nil.
func BigFloatValue(f *big.Float) Value {
	if f == nil {
		panic("binding: nil *big.Float")
	}
	return Value{kind: KindBigFloat, any: f}
}

// BytesValue returns a [Value] holding b without copying it.
func BytesValue(b []byte) Value {
	return Value{kind: KindBytes, num: uint64(len(b)), any: bytesPtr(unsafe.SliceData(b))} //nolint:gosec // Stores pointer and length separately to avoid boxing a slice header in any, like log/slog.Value.
}

// StringValue returns a [Value] holding s without copying it.
func StringValue(s string) Value {
	return Value{kind: KindString, num: uint64(len(s)), any: stringPtr(unsafe.StringData(s))} //nolint:gosec // Stores pointer and length separately to avoid boxing a string header in any, like log/slog.Value.
}

// Unix second bounds within which time.Time.UnixNano does not overflow int64.
const (
	minUnixNanoSec = math.MinInt64/1_000_000_000 + 1
	maxUnixNanoSec = math.MaxInt64/1_000_000_000 - 1
)

// TimeValue returns a [Value] holding t.
func TimeValue(t time.Time) Value {
	if t.IsZero() && t.Location() == time.UTC {
		return Value{kind: KindTime}
	}
	if sec := t.Unix(); sec >= minUnixNanoSec && sec <= maxUnixNanoSec {
		return Value{kind: KindTime, num: uint64(t.UnixNano()), any: t.Location()}
	}
	return Value{kind: KindTime, any: t}
}

// DurationValue returns a [Value] holding d.
func DurationValue(d time.Duration) Value {
	return Value{kind: KindDuration, num: uint64(d)}
}

// BitStringValue returns a [Value] holding bs without copying its bytes.
// Unused trailing bytes beyond (bs.BitLength+7)/8 are not retained. It panics
// if !bs.IsValid().
func BitStringValue(bs asn1.BitString) Value {
	if !bs.IsValid() {
		panic("binding: invalid asn1.BitString")
	}
	return Value{
		kind: KindBitString,
		num:  uint64(bs.BitLength),
		any:  bytesPtr(unsafe.SliceData(bs.Bytes)), //nolint:gosec // Stores pointer and length separately to avoid boxing a slice header in any, like log/slog.Value.
	}
}

// BitStringUintValue returns a [KindBitString] [Value] holding a uint64 of
// bitLen bits (0 to 64). Bits at index bitLen or higher are masked off.
func BitStringUintValue(u uint64, bitLen int) Value {
	if bitLen < 0 || bitLen > 64 {
		panic("binding: invalid bit string length")
	}
	if bitLen < 64 {
		u &= 1<<uint(bitLen) - 1
	}
	return Value{kind: KindBitString, bitLen: uint8(bitLen), num: u}
}

// OIDValue returns a [Value] holding oid without copying it.
func OIDValue(oid asn1.ObjectIdentifier) Value {
	return Value{
		kind: KindOID,
		num:  uint64(len(oid)),
		any:  oidPtr(unsafe.SliceData(oid)), //nolint:gosec // Stores pointer and length separately to avoid boxing a slice header in any, like log/slog.Value.
	}
}

// RelativeOIDValue returns a [Value] holding oid without copying it.
func RelativeOIDValue(oid asn1.RelativeOID) Value {
	return Value{
		kind: KindRelativeOID,
		num:  uint64(len(oid)),
		any:  oidPtr(unsafe.SliceData(oid)), //nolint:gosec // Stores pointer and length separately to avoid boxing a slice header in any, like log/slog.Value.
	}
}

// NullValue returns a [Value] representing ASN.1 NULL.
func NullValue() Value {
	return Value{kind: KindNull}
}

// assertKind panics if v.Kind() != want.
func (v Value) assertKind(want Kind) {
	if v.kind != want {
		panic(fmt.Sprintf("binding: Value kind is %s, not %s", v.kind, want))
	}
}

// Bool returns v's value as a bool. It panics if v.Kind() != KindBool.
func (v Value) Bool() bool {
	v.assertKind(KindBool)
	return v.num != 0
}

// Int64 returns v's value as an int64. It panics if v.Kind() != KindInt64.
func (v Value) Int64() int64 {
	v.assertKind(KindInt64)
	return int64(v.num)
}

// Uint64 returns v's value as a uint64. It panics if v.Kind() != KindUint64.
func (v Value) Uint64() uint64 {
	v.assertKind(KindUint64)
	return v.num
}

// BigInt returns v's value as a *big.Int. It panics if v.Kind() != KindBigInt.
func (v Value) BigInt() *big.Int {
	v.assertKind(KindBigInt)
	return v.any.(*big.Int)
}

// Float64 returns v's value as a float64. It panics if v.Kind() != KindFloat64.
func (v Value) Float64() float64 {
	v.assertKind(KindFloat64)
	return math.Float64frombits(v.num)
}

// BigFloat returns v's value as a *big.Float. It panics if v.Kind() != KindBigFloat.
func (v Value) BigFloat() *big.Float {
	v.assertKind(KindBigFloat)
	return v.any.(*big.Float)
}

// Bytes returns v's value as a []byte. It panics if v.Kind() != KindBytes.
func (v Value) Bytes() []byte {
	v.assertKind(KindBytes)
	return unsafe.Slice((*byte)(v.any.(bytesPtr)), int(v.num)) //nolint:gosec // Reconstructs slice from pointer and length stored by BytesValue.
}

// Str returns v's value as a string. It panics if v.Kind() != KindString.
func (v Value) Str() string {
	v.assertKind(KindString)
	return unsafe.String((*byte)(v.any.(stringPtr)), int(v.num)) //nolint:gosec // Reconstructs string from pointer and length stored by StringValue.
}

// Time returns v's value as a time.Time. It panics if v.Kind() != KindTime.
func (v Value) Time() time.Time {
	v.assertKind(KindTime)
	if v.any == nil {
		return time.Time{}
	}
	if loc, ok := v.any.(*time.Location); ok {
		return time.Unix(0, int64(v.num)).In(loc)
	}
	return v.any.(time.Time)
}

// Duration returns v's value as a time.Duration. It panics if v.Kind() != KindDuration.
func (v Value) Duration() time.Duration {
	v.assertKind(KindDuration)
	return time.Duration(v.num)
}

// BitString returns v's value as an asn1.BitString. It panics if v.Kind() != KindBitString.
func (v Value) BitString() asn1.BitString {
	v.assertKind(KindBitString)
	if v.any == nil {
		return asn1.BitStringFromUint(v.num, int(v.bitLen))
	}
	bitLen := int(v.num)
	return asn1.BitString{
		Bytes:     unsafe.Slice((*byte)(v.any.(bytesPtr)), (bitLen+7)/8), //nolint:gosec // Reconstructs slice from pointer and length stored by BitStringValue.
		BitLength: bitLen,
	}
}

// BitStringBuf is like [Value.BitString] but does not allocate. The result can
// use buf or the memory of v.
func (v Value) BitStringBuf(buf *[8]byte) asn1.BitString {
	v.assertKind(KindBitString)
	if v.any != nil {
		return v.BitString()
	}
	binary.BigEndian.PutUint64(buf[:], bits.Reverse64(v.num))
	return asn1.BitString{Bytes: buf[:(v.bitLen+7)/8], BitLength: int(v.bitLen)}
}

// BitStringUint returns the bits of v as a uint64, with bit i of v in bit i of
// the result (1 << i), and the bit length of v. The bit length can be more
// than 64. If v has a 1 bit at index 64 or higher, ok is false. It panics if
// v.Kind() != KindBitString.
func (v Value) BitStringUint() (u uint64, bitLen int, ok bool) {
	v.assertKind(KindBitString)
	if v.any == nil {
		return v.num, int(v.bitLen), true
	}
	bs := v.BitString()
	u, ok = bs.Uint64()
	return u, bs.BitLength, ok
}

// BitStringLen returns the bit length of v. It panics if v.Kind() != KindBitString.
func (v Value) BitStringLen() int {
	v.assertKind(KindBitString)
	if v.any == nil {
		return int(v.bitLen)
	}
	return int(v.num)
}

// OID returns v's value as an asn1.ObjectIdentifier. It panics if v.Kind() != KindOID.
func (v Value) OID() asn1.ObjectIdentifier {
	v.assertKind(KindOID)
	return asn1.ObjectIdentifier(unsafe.Slice((*uint)(v.any.(oidPtr)), int(v.num))) //nolint:gosec // Reconstructs slice from pointer and length stored by OIDValue.
}

// RelativeOID returns v's value as an asn1.RelativeOID. It panics if v.Kind() != KindRelativeOID.
func (v Value) RelativeOID() asn1.RelativeOID {
	v.assertKind(KindRelativeOID)
	return asn1.RelativeOID(unsafe.Slice((*uint)(v.any.(oidPtr)), int(v.num))) //nolint:gosec // Reconstructs slice from pointer and length stored by RelativeOIDValue.
}

// Clone returns a copy of v with any mutable slice or big number storage cloned.
func (v Value) Clone() Value {
	switch v.kind {
	case KindBigInt:
		return BigIntValue(new(big.Int).Set(v.BigInt()))
	case KindBigFloat:
		return BigFloatValue(new(big.Float).Copy(v.BigFloat()))
	case KindBytes:
		return BytesValue(slices.Clone(v.Bytes()))
	case KindBitString:
		if v.any == nil {
			return v
		}
		bs := v.BitString()
		bs.Bytes = slices.Clone(bs.Bytes)
		return BitStringValue(bs)
	case KindOID:
		return OIDValue(slices.Clone(v.OID()))
	case KindRelativeOID:
		return RelativeOIDValue(slices.Clone(v.RelativeOID()))
	default:
		return v
	}
}

// Equal reports whether v and other represent the same abstract ASN.1 value.
// Numeric kinds (int64/uint64/*big.Int and float64/*big.Float) are compared by
// mathematical value across representations.
func (v Value) Equal(other Value) bool {
	return v.EqualFor(other, nil)
}

// EqualFor reports whether v and other represent the same abstract ASN.1 value
// under schema s. If s is a BIT STRING with named bits, trailing zero bits are
// ignored (Rec. ITU-T X.680, section 22.7).
func (v Value) EqualFor(other Value, s *asn1.Schema) bool {
	switch v.kind {
	case KindInt64, KindUint64, KindBigInt:
		return equalInts(v, other)
	case KindFloat64, KindBigFloat:
		return equalReals(v, other)
	case KindBytes:
		if other.kind == KindString && s != nil && s.Builtin == asn1.BuiltinOctetString {
			return string(v.Bytes()) == other.Str()
		}
	case KindString:
		if other.kind == KindBytes && s != nil && s.Builtin == asn1.BuiltinOctetString {
			return v.Str() == string(other.Bytes())
		}
	}
	if v.kind != other.kind {
		return false
	}
	switch v.kind {
	case KindNone, KindNull:
		return true
	case KindBool:
		return v.Bool() == other.Bool()
	case KindBytes:
		return bytes.Equal(v.Bytes(), other.Bytes())
	case KindString:
		return v.Str() == other.Str()
	case KindTime:
		return equalTimes(v.Time(), other.Time())
	case KindDuration:
		return v.Duration() == other.Duration()
	case KindBitString:
		namedBits := s != nil && s.Builtin == asn1.BuiltinBitString && len(s.NamedNumbers) > 0
		return equalBitStrings(v, other, namedBits)
	case KindOID:
		return slices.Equal(v.OID(), other.OID())
	case KindRelativeOID:
		return slices.Equal(v.RelativeOID(), other.RelativeOID())
	default:
		return false
	}
}

// equalInts reports whether a and b represent the same mathematical integer
// value, even if they are represented in different [Kind]s.
func equalInts(a, b Value) bool {
	switch a.kind {
	case KindInt64:
		av := a.Int64()
		switch b.kind {
		case KindInt64:
			return av == b.Int64()
		case KindUint64:
			return av >= 0 && uint64(av) == b.Uint64()
		case KindBigInt:
			bv := b.BigInt()
			return bv.IsInt64() && bv.Int64() == av
		}
	case KindUint64:
		av := a.Uint64()
		switch b.kind {
		case KindInt64:
			bv := b.Int64()
			return bv >= 0 && av == uint64(bv)
		case KindUint64:
			return av == b.Uint64()
		case KindBigInt:
			bv := b.BigInt()
			return bv.IsUint64() && bv.Uint64() == av
		}
	case KindBigInt:
		av := a.BigInt()
		switch b.kind {
		case KindInt64:
			return av.IsInt64() && av.Int64() == b.Int64()
		case KindUint64:
			return av.IsUint64() && av.Uint64() == b.Uint64()
		case KindBigInt:
			return av.Cmp(b.BigInt()) == 0
		}
	}
	return false
}

// equalReals reports whether a and b represent the same mathematical real
// value, even if they are represented in different [Kind]s.
func equalReals(a, b Value) bool {
	switch a.kind {
	case KindFloat64:
		af := a.Float64()
		switch b.kind {
		case KindFloat64:
			bf := b.Float64()
			if math.IsNaN(af) || math.IsNaN(bf) {
				return math.IsNaN(af) && math.IsNaN(bf)
			}
			// In ASN.1 REAL, -0 and +0 are distinct values (Rec. ITU-T X.680, section 21.1).
			if af == 0 && bf == 0 {
				return math.Signbit(af) == math.Signbit(bf)
			}
			return af == bf
		case KindBigFloat:
			return equalFloat64AndBigFloat(af, b.BigFloat())
		}
	case KindBigFloat:
		af := a.BigFloat()
		switch b.kind {
		case KindFloat64:
			return equalFloat64AndBigFloat(b.Float64(), af)
		case KindBigFloat:
			bf := b.BigFloat()
			if af.Sign() == 0 && bf.Sign() == 0 {
				return af.Signbit() == bf.Signbit()
			}
			return af.Cmp(bf) == 0
		}
	}
	return false
}

// equalFloat64AndBigFloat reports whether f and bf represent the same
// mathematical real value.
func equalFloat64AndBigFloat(f float64, bf *big.Float) bool {
	if math.IsNaN(f) {
		return false // big.Float cannot represent NaN
	}
	if f == 0 && bf.Sign() == 0 {
		return math.Signbit(f) == bf.Signbit()
	}
	var tmp big.Float
	tmp.SetFloat64(f)
	return tmp.Cmp(bf) == 0
}

// equalTimes reports whether a and b represent the same time.Time value.
// It considers time.Local and asn1.LocalTime to be equivalent locations.
func equalTimes(a, b time.Time) bool {
	al := a.Location() == time.Local || a.Location() == asn1.LocalTime
	bl := b.Location() == time.Local || b.Location() == asn1.LocalTime
	if al != bl {
		return false
	}
	if al {
		ay, am, ad := a.Date()
		by, bm, bd := b.Date()
		ah, amin, as := a.Clock()
		bh, bmin, bs := b.Clock()
		return ay == by && am == bm && ad == bd &&
			ah == bh && amin == bmin && as == bs &&
			a.Nanosecond() == b.Nanosecond()
	}
	return a.Equal(b)
}

// equalBitStrings reports whether a and b represent the same BIT STRING value.
// If namedBits is true, trailing zero bits are ignored.
func equalBitStrings(a, b Value, namedBits bool) bool {
	av, al, aok := a.BitStringUint()
	bv, bl, bok := b.BitStringUint()
	switch {
	case aok && bok:
		return av == bv && (namedBits || al == bl)
	case aok != bok:
		// Only one of a and b has a 1 bit at index 64 or higher.
		return false
	case namedBits:
		return a.BitString().Trim().Equal(b.BitString().Trim())
	default:
		return a.BitString().Equal(b.BitString())
	}
}

// readScalar reads the canonical scalar [Value] of v under b, following
// pointers and interfaces and invoking [asn1.Valuer] at most once.
func (b Binding[C]) readScalar(v reflect.Value) (Value, error) {
	dv, err := Deref(v)
	if err != nil {
		return Value{}, err
	}
	if b.IsDeferred() {
		b, err = b.BindDeferred(dv)
		if err != nil {
			return Value{}, err
		}
	}
	if b.Valuer == nil {
		return b.readNativeScalar(dv)
	}
	inner, rv, err := b.InvokeValuer(dv)
	if err != nil {
		return Value{}, err
	}
	return inner.readNativeScalar(rv)
}

// readNativeScalar dereferences pointers on v and reads its value using b.Get.
func (b Binding[C]) readNativeScalar(v reflect.Value) (Value, error) {
	dv, err := Deref(v)
	if err != nil {
		return Value{}, err
	}
	if b.Get == nil {
		return Value{}, fmt.Errorf("type %s cannot read %s", b.Type, b.Schema.Builtin)
	}
	return b.Get(dv)
}

// writeScalar writes the canonical scalar [Value] val into v under b,
// allocating pointers, handling interfaces, and invoking [asn1.ValueSetter] at
// most once.
func (b Binding[C]) writeScalar(v reflect.Value, val Value) error {
	if b.IsDeferred() {
		inner, target, err := b.AllocDeferred(v)
		if err != nil {
			return err
		}
		if err := inner.writeScalar(target.Value, val); err != nil {
			return err
		}
		target.Commit()
		return nil
	}
	dv, err := Alloc(v)
	if err != nil {
		return err
	}
	if b.ValueSetter == nil {
		return b.writeNativeScalar(dv, val)
	}
	return b.InvokeValueSetter(dv, func(inner Binding[C], tdv reflect.Value) error {
		return inner.writeNativeScalar(tdv, val)
	})
}

// writeNativeScalar allocates pointers on v and writes val using b.Set.
func (b Binding[C]) writeNativeScalar(v reflect.Value, val Value) error {
	dv, err := Alloc(v)
	if err != nil {
		return err
	}
	if b.Set == nil {
		return fmt.Errorf("type %s cannot write %s", b.Type, b.Schema.Builtin)
	}
	return b.Set(dv, val)
}

// defaultGoType returns the fixed Go type used when decoding an ASN.1 built-in
// type into a nil empty interface. Each built-in type maps to one Go type
// independent of the decoded value (for example, INTEGER always maps to int).
func defaultGoType(b asn1.Builtin) reflect.Type {
	switch b {
	case asn1.BuiltinBoolean:
		return reflect.TypeFor[bool]()
	case asn1.BuiltinInteger:
		return reflect.TypeFor[int]()
	case asn1.BuiltinEnumerated:
		return reflect.TypeFor[asn1.Enumerated]()
	case asn1.BuiltinReal:
		return reflect.TypeFor[float64]()
	case asn1.BuiltinOctetString:
		return reflect.TypeFor[[]byte]()
	case asn1.BuiltinNull:
		return reflect.TypeFor[asn1.Null]()
	case asn1.BuiltinBitString:
		return reflect.TypeFor[asn1.BitString]()
	case asn1.BuiltinOID:
		return reflect.TypeFor[asn1.ObjectIdentifier]()
	case asn1.BuiltinRelativeOID:
		return reflect.TypeFor[asn1.RelativeOID]()
	case asn1.BuiltinUTF8String, asn1.BuiltinNumericString, asn1.BuiltinPrintableString,
		asn1.BuiltinTeletexString, asn1.BuiltinVideotexString, asn1.BuiltinIA5String,
		asn1.BuiltinGraphicString, asn1.BuiltinVisibleString, asn1.BuiltinGeneralString,
		asn1.BuiltinUniversalString, asn1.BuiltinBMPString:
		return reflect.TypeFor[string]()
	case asn1.BuiltinUTCTime, asn1.BuiltinGeneralizedTime, asn1.BuiltinTime,
		asn1.BuiltinDate, asn1.BuiltinTimeOfDay, asn1.BuiltinDateTime:
		return reflect.TypeFor[time.Time]()
	case asn1.BuiltinDuration:
		return reflect.TypeFor[time.Duration]()
	case asn1.BuiltinSequenceOf:
		return reflect.TypeFor[[]any]()
	case asn1.BuiltinSetOf:
		return reflect.TypeFor[asn1.SetOf[any]]()
	default:
		return nil
	}
}
