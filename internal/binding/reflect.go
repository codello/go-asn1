// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package binding

import (
	"errors"
	"fmt"
	"reflect"
)

// startDetectingCyclesAfter is the number of pointer/interface indirections
// followed before allocating a visited set for cycle detection.
const startDetectingCyclesAfter = 8

// Deref dereferences any pointer and interface indirections in v, returning the
// concrete non-pointer, non-interface value. It returns an error if v contains
// a nil pointer, a nil interface, or a pointer cycle.
func Deref(v reflect.Value) (reflect.Value, error) {
	if k := v.Kind(); k != reflect.Pointer && k != reflect.Interface && k != reflect.Invalid {
		return v, nil
	}
	return derefSlow(v)
}

// derefSlow handles invalid, pointer, and interface values for [Deref].
func derefSlow(v reflect.Value) (reflect.Value, error) {
	if !v.IsValid() {
		return reflect.Value{}, errors.New("invalid value")
	}
	var seen map[uintptr]struct{}
	for steps := 0; ; steps++ {
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() {
				return reflect.Value{}, errors.New("nil pointer")
			}
			if steps >= startDetectingCyclesAfter && detectCycle(&seen, v) {
				return reflect.Value{}, errors.New("cyclic pointer")
			}
			v = v.Elem()
		case reflect.Interface:
			if v.IsNil() {
				return reflect.Value{}, errors.New("nil interface")
			}
			v = v.Elem()
		default:
			return v, nil
		}
	}
}

// Alloc follows pointers and interface values in v, allocating nil pointers on
// the way. It returns a settable concrete value, or a settable interface value.
// An interface value may be nil or hold a non-pointer concrete value.
func Alloc(v reflect.Value) (reflect.Value, error) {
	if k := v.Kind(); k != reflect.Pointer && k != reflect.Interface && v.CanSet() {
		return v, nil
	}
	return allocSlow(v)
}

// allocSlow handles pointer, interface, and unsettable values for [Alloc].
func allocSlow(v reflect.Value) (reflect.Value, error) {
	if !v.IsValid() {
		return reflect.Value{}, errors.New("invalid value")
	}
	var seen map[uintptr]struct{}
	var lastIface reflect.Value
loop:
	for steps := 0; ; steps++ {
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() {
				if !v.CanSet() {
					return reflect.Value{}, fmt.Errorf("cannot allocate unsettable pointer %s", v.Type())
				}
				v.Set(reflect.New(v.Type().Elem()))
				v = v.Elem()
				continue
			}
			if steps >= startDetectingCyclesAfter && detectCycle(&seen, v) {
				if !lastIface.IsValid() {
					return reflect.Value{}, errors.New("cyclic pointer")
				}
				if !lastIface.CanSet() {
					return reflect.Value{}, fmt.Errorf("cannot clear cyclic unsettable interface %s", lastIface.Type())
				}
				lastIface.SetZero()
				return lastIface, nil
			}
			v = v.Elem()
		case reflect.Interface:
			if v.IsNil() || v.Elem().Kind() != reflect.Pointer {
				break loop
			}
			e := v.Elem()
			if e.IsNil() {
				if !v.CanSet() {
					return reflect.Value{}, fmt.Errorf("cannot allocate unsettable interface %s", v.Type())
				}
				p := reflect.New(e.Type().Elem())
				v.Set(p)
				v = p.Elem()
				continue
			}
			lastIface = v
			v = e
		default:
			break loop
		}
	}
	if !v.CanSet() {
		return reflect.Value{}, fmt.Errorf("value of type %s is not settable", v.Type())
	}
	return v, nil
}

// DynamicType inspects v without modifying it and returns the dereferenced
// concrete type held inside v, or nil if v is nil, holds a nil interface, or
// exceeds the indirection limit.
func DynamicType(v reflect.Value) reflect.Type {
	for range startDetectingCyclesAfter {
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() {
				return nil
			}
			v = v.Elem()
		case reflect.Interface:
			if v.IsNil() {
				return nil
			}
			v = v.Elem()
			if v.Kind() == reflect.Pointer && v.IsNil() {
				// Non-nil interface holding a typed nil pointer (e.g. any((*int)(nil))).
				t := v.Type()
				for t.Kind() == reflect.Pointer {
					t = t.Elem()
				}
				if t.Kind() == reflect.Interface {
					return nil
				}
				return t
			}
		default:
			return v.Type()
		}
	}
	return nil
}

// detectCycle records v's pointer address in *seen and reports whether it was
// already visited (indicating a pointer cycle).
func detectCycle(seen *map[uintptr]struct{}, v reflect.Value) bool {
	ptr := v.Pointer()
	if *seen == nil {
		*seen = map[uintptr]struct{}{ptr: {}}
		return false
	}
	if _, ok := (*seen)[ptr]; ok {
		return true
	}
	(*seen)[ptr] = struct{}{}
	return false
}

// derefType returns the type that the pointer type t points to. Only a type
// that points to itself stays a pointer type.
func derefType(t reflect.Type) reflect.Type {
	slow := t
	for step := 0; t.Kind() == reflect.Pointer; step++ {
		t = t.Elem()
		if t == slow {
			return t
		}
		if step%2 == 1 {
			slow = slow.Elem()
		}
	}
	return t
}

// implements reports whether t or *t implements the interface I. needAddr
// reports whether only *t implements I.
func implements[I any](t reflect.Type) (needAddr, ok bool) {
	iface := reflect.TypeFor[I]()
	switch {
	case t.Implements(iface):
		return false, true
	case reflect.PointerTo(t).Implements(iface):
		return true, true
	}
	return false, false
}

// receiver returns the receiver for a method call on v. If v is an addressable
// concrete value, it returns a pointer to v to avoid boxing a copy onto the
// heap. If needAddr is true and v is not addressable, it returns a pointer to a
// copy of v.
func receiver(v reflect.Value, needAddr bool) any {
	if v.CanAddr() && v.Kind() != reflect.Interface && v.Kind() != reflect.Pointer {
		return v.Addr().Interface()
	}
	if needAddr {
		return addressable(v).Addr().Interface()
	}
	return v.Interface()
}

// settableReceiver returns the receiver for a mutating method call on v. If
// needAddr is true, v must be addressable and settable; otherwise
// settableReceiver panics.
func settableReceiver(v reflect.Value, needAddr bool) any {
	if needAddr {
		return v.Addr().Interface()
	}
	return v.Interface()
}

// addressable returns v if it is addressable, or an addressable copy of v.
func addressable(v reflect.Value) reflect.Value {
	if v.CanAddr() {
		return v
	}
	c := reflect.New(v.Type()).Elem()
	c.Set(v)
	return c
}

// valueOf returns the value of v as a T. The underlying type of v must be the
// underlying type of T. This avoids an allocation when v is addressable.
func valueOf[T any](v reflect.Value) T {
	if v.CanAddr() {
		return *(*T)(v.Addr().UnsafePointer())
	}
	if x, ok := reflect.TypeAssert[T](v); ok {
		return x
	}
	return *pointerTo[T](v)
}

// pointerTo returns a pointer to the value of v as a T. If v is not
// addressable, the pointer points to a copy. The underlying type of v must be
// the underlying type of T.
func pointerTo[T any](v reflect.Value) *T {
	return (*T)(addressable(v).Addr().UnsafePointer())
}

// settablePointerTo returns a pointer to the settable value v as a T. It panics
// if v is not settable. The underlying type of v must be the underlying type of
// T.
func settablePointerTo[T any](v reflect.Value) *T {
	if !v.CanSet() {
		panic("binding: value is not settable")
	}
	return (*T)(v.Addr().UnsafePointer())
}

// isNilable reports whether values of kind k can be nil.
func isNilable(k reflect.Kind) bool {
	return k == reflect.Pointer || k == reflect.Slice || k == reflect.Interface || k == reflect.Func || k == reflect.Map
}
