// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package binding

import (
	"encoding"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"reflect"
	"time"

	"codello.dev/asn1"
)

// validator is implemented by Go integer and enum types that validate their own
// values.
type validator interface{ IsValid() bool }

// emptyBytes is a shared non-nil empty byte slice used when decoding a
// zero-length OCTET STRING into a nil []byte.
var emptyBytes = []byte{}

// isScalarBuiltin indicates whether the canonical representation of builtin
// type b is a scalar value.
func isScalarBuiltin(b asn1.Builtin) bool {
	switch b {
	case asn1.BuiltinBoolean,
		asn1.BuiltinInteger,
		asn1.BuiltinEnumerated,
		asn1.BuiltinReal,
		asn1.BuiltinOctetString,
		asn1.BuiltinNull,
		asn1.BuiltinBitString,
		asn1.BuiltinOID,
		asn1.BuiltinRelativeOID,
		asn1.BuiltinUTF8String,
		asn1.BuiltinNumericString,
		asn1.BuiltinPrintableString,
		asn1.BuiltinTeletexString,
		asn1.BuiltinVideotexString,
		asn1.BuiltinIA5String,
		asn1.BuiltinGraphicString,
		asn1.BuiltinVisibleString,
		asn1.BuiltinGeneralString,
		asn1.BuiltinUniversalString,
		asn1.BuiltinBMPString,
		asn1.BuiltinTime,
		asn1.BuiltinUTCTime,
		asn1.BuiltinGeneralizedTime,
		asn1.BuiltinDate,
		asn1.BuiltinTimeOfDay,
		asn1.BuiltinDateTime,
		asn1.BuiltinDuration:
		return true
	default:
		return false
	}
}

// newBoolBinding creates a [Binding] for the Go type t and ASN.1 BOOLEAN type.
func (*Cache[C]) newBoolBinding(t reflect.Type) (Binding[C], error) {
	if t.Kind() != reflect.Bool {
		return Binding[C]{}, errCannotBind
	}
	return Binding[C]{
		Kind: KindBool,
		Get: func(v reflect.Value) (Value, error) {
			return BoolValue(v.Bool()), nil
		},
		Set: func(v reflect.Value, x Value) error {
			if x.Kind() != KindBool {
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			v.SetBool(x.Bool())
			return nil
		},
	}, nil
}

// newIntBinding creates a [Binding] for the Go type t and ASN.1 INTEGER or
// ENUMERATED type.
func (*Cache[C]) newIntBinding(t reflect.Type) (Binding[C], error) {
	if t == reflect.TypeFor[big.Int]() {
		return Binding[C]{
			Kind: KindBigInt,
			Get: func(v reflect.Value) (Value, error) {
				return BigIntValue(pointerTo[big.Int](v)), nil
			},
			Set: func(v reflect.Value, x Value) error {
				dst := settablePointerTo[big.Int](v)
				switch x.Kind() {
				case KindBigInt:
					src := x.BigInt()
					dst.SetBits(src.Bits())
					if src.Sign() < 0 {
						dst.Neg(dst)
					}
				case KindInt64:
					dst.SetInt64(x.Int64())
				case KindUint64:
					dst.SetUint64(x.Uint64())
				default:
					return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
				}
				return nil
			},
		}, nil
	}

	needAddr, validate := implements[validator](t)
	switch t.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return Binding[C]{
			Kind: KindInt64,
			Get: func(v reflect.Value) (Value, error) {
				if validate && !receiver(v, needAddr).(validator).IsValid() {
					return Value{}, fmt.Errorf("invalid value for type %s", t)
				}
				return Int64Value(v.Int()), nil
			},
			Set: func(v reflect.Value, x Value) error {
				var n int64
				switch x.Kind() {
				case KindInt64:
					n = x.Int64()
				case KindUint64:
					u := x.Uint64()
					if u > math.MaxInt64 {
						return fmt.Errorf("integer too large for %s", t)
					}
					n = int64(u)
				case KindBigInt:
					bi := x.BigInt()
					if !bi.IsInt64() {
						return fmt.Errorf("integer too large for %s", t)
					}
					n = bi.Int64()
				default:
					return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
				}
				if v.OverflowInt(n) {
					return fmt.Errorf("integer too large for %s", t)
				}
				v.SetInt(n)
				if validate && !receiver(v, needAddr).(validator).IsValid() {
					return fmt.Errorf("invalid value for type %s", t)
				}
				return nil
			},
		}, nil

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return Binding[C]{
			Kind: KindUint64,
			Get: func(v reflect.Value) (Value, error) {
				if validate && !receiver(v, needAddr).(validator).IsValid() {
					return Value{}, fmt.Errorf("invalid value for type %s", t)
				}
				return Uint64Value(v.Uint()), nil
			},
			Set: func(v reflect.Value, x Value) error {
				var u uint64
				switch x.Kind() {
				case KindUint64:
					u = x.Uint64()
				case KindInt64:
					n := x.Int64()
					if n < 0 {
						return fmt.Errorf("negative integer for unsigned type %s", t)
					}
					u = uint64(n)
				case KindBigInt:
					bi := x.BigInt()
					if bi.Sign() < 0 {
						return fmt.Errorf("negative integer for unsigned type %s", t)
					}
					if !bi.IsUint64() {
						return fmt.Errorf("integer too large for %s", t)
					}
					u = bi.Uint64()
				default:
					return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
				}
				if v.OverflowUint(u) {
					return fmt.Errorf("integer too large for %s", t)
				}
				v.SetUint(u)
				if validate && !receiver(v, needAddr).(validator).IsValid() {
					return fmt.Errorf("invalid value for type %s", t)
				}
				return nil
			},
		}, nil
	}
	return Binding[C]{}, errCannotBind
}

// newRealBinding creates a [Binding] for the Go type t and ASN.1 REAL type.
func (*Cache[C]) newRealBinding(t reflect.Type) (Binding[C], error) {
	if t == reflect.TypeFor[big.Float]() {
		return Binding[C]{
			Kind: KindBigFloat,
			Get: func(v reflect.Value) (Value, error) {
				return BigFloatValue(pointerTo[big.Float](v)), nil
			},
			Set: func(v reflect.Value, x Value) error {
				dst := settablePointerTo[big.Float](v)
				switch x.Kind() {
				case KindBigFloat:
					dst.Copy(x.BigFloat())
				case KindFloat64:
					f := x.Float64()
					if math.IsNaN(f) {
						return errors.New("big.Float cannot represent NaN")
					}
					dst.SetFloat64(f)
				default:
					return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
				}
				return nil
			},
		}, nil
	}

	if t.Kind() != reflect.Float32 && t.Kind() != reflect.Float64 {
		return Binding[C]{}, errCannotBind
	}
	return Binding[C]{
		Kind: KindFloat64,
		Get: func(v reflect.Value) (Value, error) {
			return Float64Value(v.Float()), nil
		},
		Set: func(v reflect.Value, x Value) error {
			var f float64
			switch x.Kind() {
			case KindFloat64:
				f = x.Float64()
			case KindBigFloat:
				bf := x.BigFloat()
				f, _ = bf.Float64()
				if !bf.IsInf() && math.IsInf(f, 0) {
					return fmt.Errorf("REAL value out of range for %s", t)
				}
			default:
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			if v.OverflowFloat(f) {
				return fmt.Errorf("REAL value out of range for %s", t)
			}
			v.SetFloat(f)
			return nil
		},
	}, nil
}

// newOctetStringBinding creates a [Binding] for the Go type t and ASN.1 OCTET
// STRING type.
func (*Cache[C]) newOctetStringBinding(t reflect.Type) (Binding[C], error) {
	isByteSlice := t.Kind() == reflect.Slice && t.Elem() == reflect.TypeFor[byte]()
	isByteArray := t.Kind() == reflect.Array && t.Elem() == reflect.TypeFor[byte]()
	isString := t.Kind() == reflect.String
	needAddrA, hasBinA := implements[encoding.BinaryAppender](t)
	needAddrM, hasBinM := implements[encoding.BinaryMarshaler](t)
	needAddrU, hasBinU := implements[encoding.BinaryUnmarshaler](t)
	if !isByteSlice && !isByteArray && !isString && !hasBinA && !hasBinM && !hasBinU {
		return Binding[C]{}, errCannotBind
	}

	b := Binding[C]{Kind: KindBytes}
	switch {
	case isByteSlice:
		b.Get = func(v reflect.Value) (Value, error) {
			return BytesValue(v.Bytes()), nil
		}
		b.Set = func(v reflect.Value, x Value) error {
			switch x.Kind() {
			case KindBytes:
				bs := x.Bytes()
				if v.IsNil() {
					if bs == nil {
						bs = emptyBytes
					}
					v.SetBytes(bs)
				} else {
					v.SetBytes(append(v.Bytes()[:0], bs...))
				}
			case KindString:
				s := x.Str()
				switch {
				case !v.IsNil():
					v.SetBytes(append(v.Bytes()[:0], s...))
				case s == "":
					v.SetBytes(emptyBytes)
				default:
					v.SetBytes([]byte(s))
				}
			default:
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			return nil
		}
	case isByteArray:
		b.Get = func(v reflect.Value) (Value, error) {
			if v.CanAddr() {
				return BytesValue(v.Bytes()), nil
			}
			bs := make([]byte, v.Len())
			for i := range bs {
				bs[i] = byte(v.Index(i).Uint())
			}
			return BytesValue(bs), nil
		}
		b.Set = func(v reflect.Value, x Value) error {
			var n int
			switch x.Kind() {
			case KindBytes:
				n = len(x.Bytes())
			case KindString:
				n = len(x.Str())
			default:
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			switch {
			case n > v.Len():
				return fmt.Errorf("too many bytes for %s: got %d, want %d", t, n, v.Len())
			case n < v.Len():
				return fmt.Errorf("not enough bytes for %s: got %d, want %d", t, n, v.Len())
			case x.Kind() == KindString:
				copy(v.Bytes(), x.Str())
			default:
				copy(v.Bytes(), x.Bytes())
			}
			return nil
		}
	case isString:
		b.Kind = KindString
		b.Get = func(v reflect.Value) (Value, error) {
			return StringValue(v.String()), nil
		}
		b.Set = func(v reflect.Value, x Value) error {
			switch x.Kind() {
			case KindString:
				v.SetString(x.Str())
			case KindBytes:
				v.SetString(string(x.Bytes()))
			default:
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			return nil
		}
	}

	switch {
	case hasBinA:
		b.Kind = KindBytes
		appendBytes := func(v reflect.Value, dst []byte) ([]byte, error) {
			bs, err := receiver(v, needAddrA).(encoding.BinaryAppender).AppendBinary(dst)
			if err != nil {
				return nil, fmt.Errorf("append binary: %w", err)
			}
			return bs, nil
		}
		b.AppendBytes = appendBytes
		b.Get = func(v reflect.Value) (Value, error) {
			bs, err := appendBytes(v, nil)
			if err != nil {
				return Value{}, err
			}
			return BytesValue(bs), nil
		}
	case hasBinM:
		b.Kind = KindBytes
		b.Get = func(v reflect.Value) (Value, error) {
			bs, err := receiver(v, needAddrM).(encoding.BinaryMarshaler).MarshalBinary()
			if err != nil {
				return Value{}, fmt.Errorf("marshal binary: %w", err)
			}
			return BytesValue(bs), nil
		}
	}
	if hasBinU {
		b.Kind = KindBytes
		b.Set = func(v reflect.Value, x Value) error {
			var bs []byte
			switch x.Kind() {
			case KindBytes:
				bs = x.Bytes()
			case KindString:
				bs = []byte(x.Str())
			default:
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			return settableReceiver(v, needAddrU).(encoding.BinaryUnmarshaler).UnmarshalBinary(bs)
		}
	}
	return b, nil
}

// newNullBinding creates a [Binding] for the Go type t and ASN.1 NULL type.
func (*Cache[C]) newNullBinding(t reflect.Type) (Binding[C], error) {
	if t.Kind() != reflect.Struct || t.NumField() != 0 {
		return Binding[C]{}, errCannotBind
	}
	return Binding[C]{
		Kind: KindNull,
		Get: func(reflect.Value) (Value, error) {
			return NullValue(), nil
		},
		Set: func(_ reflect.Value, x Value) error {
			if x.Kind() != KindNull {
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			return nil
		},
	}, nil
}

// newBitStringBinding creates a [Binding] for the Go type t and ASN.1 BIT
// STRING type.
func (*Cache[C]) newBitStringBinding(t reflect.Type) (Binding[C], error) {
	switch t.Kind() {
	case reflect.Struct:
		if !t.ConvertibleTo(reflect.TypeFor[asn1.BitString]()) {
			return Binding[C]{}, errCannotBind
		}
		return Binding[C]{
			Kind: KindBitString,
			Get: func(v reflect.Value) (Value, error) {
				bs := valueOf[asn1.BitString](v)
				if !bs.IsValid() {
					return Value{}, errors.New("invalid BitString")
				}
				return BitStringValue(bs), nil
			},
			Set: func(v reflect.Value, x Value) error {
				if x.Kind() != KindBitString {
					return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
				}
				bs := x.BitString()
				if !bs.IsValid() {
					return errors.New("invalid BitString")
				}
				*settablePointerTo[asn1.BitString](v) = bs
				return nil
			},
		}, nil

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		bitWidth := t.Bits()
		return Binding[C]{
			Kind: KindBitString,
			Get: func(v reflect.Value) (Value, error) {
				return BitStringUintValue(v.Uint(), bitWidth), nil
			},
			Set: func(v reflect.Value, x Value) error {
				if x.Kind() != KindBitString {
					return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
				}
				u, _, ok := x.BitStringUint()
				if !ok || bits.Len64(u) > bitWidth {
					return fmt.Errorf("bit string does not fit in %s", t)
				}
				v.SetUint(u)
				return nil
			},
		}, nil

	default:
		return Binding[C]{}, errCannotBind
	}
}

// newOIDBinding creates a [Binding] for the Go type t and ASN.1 OBJECT
// IDENTIFIER or RELATIVE-OID type.
func (*Cache[C]) newOIDBinding(b asn1.Builtin, t reflect.Type) (Binding[C], error) {
	if t.Kind() != reflect.Slice || !t.ConvertibleTo(reflect.TypeFor[[]uint]()) {
		return Binding[C]{}, errCannotBind
	}
	if b == asn1.BuiltinOID {
		return Binding[C]{
			Kind: KindOID,
			Get: func(v reflect.Value) (Value, error) {
				oid := valueOf[asn1.ObjectIdentifier](v)
				if !oid.IsValid() {
					return Value{}, errors.New("invalid ObjectIdentifier")
				}
				return OIDValue(oid), nil
			},
			Set: func(v reflect.Value, x Value) error {
				if x.Kind() != KindOID {
					return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
				}
				oid := x.OID()
				if !oid.IsValid() {
					return errors.New("invalid ObjectIdentifier")
				}
				*settablePointerTo[asn1.ObjectIdentifier](v) = oid
				return nil
			},
		}, nil
	}
	return Binding[C]{
		Kind: KindRelativeOID,
		Get: func(v reflect.Value) (Value, error) {
			oid := valueOf[asn1.RelativeOID](v)
			if !oid.IsValid() {
				return Value{}, errors.New("invalid RelativeOID")
			}
			return RelativeOIDValue(oid), nil
		},
		Set: func(v reflect.Value, x Value) error {
			if x.Kind() != KindRelativeOID {
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			oid := x.RelativeOID()
			if !oid.IsValid() {
				return errors.New("invalid RelativeOID")
			}
			*settablePointerTo[asn1.RelativeOID](v) = oid
			return nil
		},
	}, nil
}

// newStringBinding creates a [Binding] for the Go type t and ASN.1 string type
// b.
func (*Cache[C]) newStringBinding(b asn1.Builtin, t reflect.Type) (Binding[C], error) {
	if t.Kind() != reflect.String {
		return Binding[C]{}, errCannotBind
	}
	var validate func(string) bool
	switch b {
	case asn1.BuiltinUTF8String:
		validate = func(s string) bool { return asn1.UTF8String(s).IsValid() }
	case asn1.BuiltinNumericString:
		validate = func(s string) bool { return asn1.NumericString(s).IsValid() }
	case asn1.BuiltinPrintableString:
		validate = func(s string) bool { return asn1.PrintableString(s).IsValid() }
	case asn1.BuiltinIA5String:
		validate = func(s string) bool { return asn1.IA5String(s).IsValid() }
	case asn1.BuiltinVisibleString:
		validate = func(s string) bool { return asn1.VisibleString(s).IsValid() }
	case asn1.BuiltinUniversalString:
		validate = func(s string) bool { return asn1.UniversalString(s).IsValid() }
	case asn1.BuiltinBMPString:
		validate = func(s string) bool { return asn1.BMPString(s).IsValid() }
	}
	return Binding[C]{
		Kind: KindString,
		Get: func(v reflect.Value) (Value, error) {
			s := v.String()
			if validate != nil && !validate(s) {
				return Value{}, fmt.Errorf("invalid %s", b)
			}
			return StringValue(s), nil
		},
		Set: func(v reflect.Value, x Value) error {
			if x.Kind() != KindString {
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			s := x.Str()
			if validate != nil && !validate(s) {
				return fmt.Errorf("invalid %s", b)
			}
			v.SetString(s)
			return nil
		},
	}, nil
}

// newTimeBinding creates a [Binding] for the Go type t and ASN.1 TIME type.
func (*Cache[C]) newTimeBinding(b asn1.Builtin, t reflect.Type) (Binding[C], error) {
	if !t.ConvertibleTo(reflect.TypeFor[time.Time]()) {
		return Binding[C]{}, errCannotBind
	}
	var validate func(time.Time) bool
	switch b {
	case asn1.BuiltinTime:
		validate = func(tm time.Time) bool { return asn1.Time(tm).IsValid() }
	case asn1.BuiltinUTCTime:
		validate = func(tm time.Time) bool { return asn1.UTCTime(tm).IsValid() }
	case asn1.BuiltinGeneralizedTime:
		validate = func(tm time.Time) bool { return asn1.GeneralizedTime(tm).IsValid() }
	case asn1.BuiltinDate:
		validate = func(tm time.Time) bool { return asn1.Date(tm).IsValid() }
	case asn1.BuiltinTimeOfDay:
		validate = func(tm time.Time) bool { return asn1.TimeOfDay(tm).IsValid() }
	case asn1.BuiltinDateTime:
		validate = func(tm time.Time) bool { return asn1.DateTime(tm).IsValid() }
	}
	return Binding[C]{
		Kind: KindTime,
		Get: func(v reflect.Value) (Value, error) {
			tm := valueOf[time.Time](v)
			if validate != nil && !validate(tm) {
				return Value{}, fmt.Errorf("invalid %s", b)
			}
			return TimeValue(tm), nil
		},
		Set: func(v reflect.Value, x Value) error {
			if x.Kind() != KindTime {
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			tm := x.Time()
			if validate != nil && !validate(tm) {
				return fmt.Errorf("invalid %s", b)
			}
			*settablePointerTo[time.Time](v) = tm
			return nil
		},
	}, nil
}

// newDurationBinding creates a [Binding] for the Go type t and ASN.1 DURATION
// type.
func (*Cache[C]) newDurationBinding(t reflect.Type) (Binding[C], error) {
	if t.Kind() != reflect.Int64 {
		return Binding[C]{}, errCannotBind
	}
	return Binding[C]{
		Kind: KindDuration,
		Get: func(v reflect.Value) (Value, error) {
			d := time.Duration(v.Int())
			if !asn1.Duration(d).IsValid() {
				return Value{}, errors.New("invalid DURATION")
			}
			return DurationValue(d), nil
		},
		Set: func(v reflect.Value, x Value) error {
			if x.Kind() != KindDuration {
				return fmt.Errorf("cannot assign %s to %s", x.Kind(), t)
			}
			d := x.Duration()
			if !asn1.Duration(d).IsValid() {
				return errors.New("invalid DURATION")
			}
			v.SetInt(int64(d))
			return nil
		},
	}, nil
}
