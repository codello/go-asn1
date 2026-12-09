// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import "reflect"

// UnsupportedTypeError indicates that a value cannot be encoded to ASN.1
// because its Go type is unsupported or does not match the ASN.1 schema.
type UnsupportedTypeError struct {
	Type reflect.Type
	Err  error
}

func (e *UnsupportedTypeError) Error() string {
	if e.Err != nil {
		return "asn1: " + e.Err.Error()
	}
	if e.Type == nil {
		return "asn1: cannot encode or marshal nil value"
	}
	return "asn1: cannot encode value of type " + e.Type.String() + ": unsupported Go type"
}

func (e *UnsupportedTypeError) Unwrap() error {
	return e.Err
}

// InvalidDecodeError indicates that an invalid value was passed to an Unmarshal
// or Decode function. The invalid value might be nested within the passed
// value.
type InvalidDecodeError struct {
	Value reflect.Value
	Err   error
}

func (e *InvalidDecodeError) Error() string {
	if e.Err != nil {
		return "asn1: " + e.Err.Error()
	}
	if !e.Value.IsValid() {
		return "asn1: cannot decode into nil value"
	}
	switch {
	case e.Value.Kind() == reflect.Interface && e.Value.IsNil():
		return "asn1: cannot decode into nil interface of type " + e.Value.Type().String()
	case e.Value.Kind() == reflect.Pointer && e.Value.IsNil():
		return "asn1: cannot decode into nil pointer of type " + e.Value.Type().String()
	case !e.Value.CanAddr():
		return "asn1: cannot decode into non-pointer type " + e.Value.Type().String()
	}
	return "asn1: unsupported Go type: " + e.Value.Type().String()
}

func (e *InvalidDecodeError) Unwrap() error {
	return e.Err
}
