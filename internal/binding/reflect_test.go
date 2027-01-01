package binding_test

import (
	"reflect"
	"testing"

	"codello.dev/asn1/internal/binding"
)

func TestDeref(t *testing.T) {
	t.Parallel()
	p := new(77)
	var iface any = &p
	var nilIface, cycle any
	cycle = &cycle

	tests := map[string]struct {
		v       reflect.Value
		wantErr bool
	}{
		"Value":        {v: reflect.ValueOf(77)},
		"Pointers":     {v: reflect.ValueOf(&p)},
		"Interface":    {v: reflect.ValueOf(&iface)},
		"NilPointer":   {v: reflect.ValueOf(new(*int)), wantErr: true},
		"NilInterface": {v: reflect.ValueOf(&nilIface), wantErr: true},
		"Cycle":        {v: reflect.ValueOf(&cycle), wantErr: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := binding.Deref(tt.v)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Deref() error = %v, wantErr %t", err, tt.wantErr)
			}
			if !tt.wantErr && (got.Kind() != reflect.Int || got.Int() != 77) {
				t.Errorf("Deref() = %v, want 77", got)
			}
		})
	}
}

func TestAlloc(t *testing.T) {
	t.Parallel()
	var p **int
	v, err := binding.Alloc(reflect.ValueOf(&p))
	if err != nil {
		t.Fatalf("Alloc(***int) error = %v", err)
	}
	v.SetInt(77)
	if **p != 77 {
		t.Errorf("value after Alloc(***int) = %d, want 77", **p)
	}

	// Alloc does not follow the value of an interface.
	var iface any = new(5)
	if v, err := binding.Alloc(reflect.ValueOf(&iface)); err != nil || v.Kind() != reflect.Interface {
		t.Errorf("Alloc(*any) = (%v, %v), want interface", v, err)
	}

	type selfPointer *selfPointer
	var cycle selfPointer
	cycle = &cycle
	for name, v := range map[string]reflect.Value{
		"Value":      reflect.ValueOf(5),
		"NilPointer": reflect.ValueOf((*int)(nil)),
		"Cycle":      reflect.ValueOf(&cycle),
	} {
		t.Run("Error/"+name, func(t *testing.T) {
			t.Parallel()
			if _, err := binding.Alloc(v); err == nil {
				t.Error("Alloc() error = nil, want error")
			}
		})
	}
}
