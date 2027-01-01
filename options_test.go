package asn1_test

import (
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/tlv"
)

func TestGetOption(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		opts   []asn1.Option
		want   bool
		wantOK bool
	}{
		"Unset":    {nil, false, false},
		"True":     {[]asn1.Option{asn1.SkipValidation(true)}, true, true},
		"False":    {[]asn1.Option{asn1.SkipValidation(false)}, false, true},
		"Override": {[]asn1.Option{asn1.SkipValidation(true), asn1.SkipValidation(false)}, false, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if v, ok := asn1.GetOption(asn1.JoinOptions(tt.opts...), asn1.SkipValidation); v != tt.want || ok != tt.wantOK {
				t.Errorf("GetOption() = (%t, %t), want (%t, %t)", v, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestJoinOptions(t *testing.T) {
	t.Parallel()

	base := asn1.JoinOptions(
		tlv.RequireDefiniteLength(true),
		tlv.RequireMinimalLength(true),
	)
	got := asn1.JoinOptions(
		nil,
		base,
		asn1.Implicit(asn1.ClassContextSpecific|0),
		tlv.RequireMinimalLength(false),
	)

	if v, ok := asn1.GetOption(got, tlv.RequireDefiniteLength); !ok || !v {
		t.Errorf("GetOption(RequireDefiniteLength) = %t, %t, want true, true", v, ok)
	}
	if v, ok := asn1.GetOption(got, tlv.RequireMinimalLength); !ok || v {
		t.Errorf("GetOption(RequireMinimalLength) = %t, %t, want false, true", v, ok)
	}
	if empty := asn1.JoinOptions(nil, asn1.Implicit(asn1.ClassContextSpecific|1)); empty != (asn1.Options{}) {
		t.Errorf("JoinOptions(nil, TypeOption) = %+v, want zero Options", empty)
	}
}

func TestWithConstraints(t *testing.T) {
	t.Parallel()
	c1 := asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 255}}
	c2 := asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 10}, Extensible: true}
	c3 := asn1.Constraints{Value: asn1.Bounds{Lower: 2, Upper: 50}}
	want := asn1.Constraints{Value: asn1.Bounds{Lower: 2, Upper: 10}}
	disjoint := asn1.Constraints{Value: asn1.Bounds{Lower: 300, Upper: 400}}
	intS := &asn1.Schema{Builtin: asn1.BuiltinInteger}
	octets := &asn1.Schema{Builtin: asn1.BuiltinOctetString}

	tests := map[string]struct {
		got  *asn1.Constraints
		want asn1.Constraints
	}{
		"Arguments":           {intS.With(asn1.WithConstraints(c1, c2, c3)).Constraints, want},
		"Options":             {intS.With(asn1.WithConstraints(c1), asn1.WithConstraints(c2), asn1.WithConstraints(c3)).Constraints, want},
		"Component":           {asn1.Component{Schema: intS}.With(asn1.WithConstraints(c1, c2), asn1.WithConstraints(c3)).Constraints, want},
		"UnresolvedComponent": {asn1.Component{Schema: asn1.ComponentSchema[int]()}.With(asn1.WithConstraints(c1)).Constraints, c1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.got == nil || describe(*tt.got) != describe(tt.want) {
				t.Errorf("Constraints = %+v, want %+v", tt.got, tt.want)
			}
		})
	}
	if intS.Constraints != nil {
		t.Errorf("With() modified its receiver: %+v", intS.Constraints)
	}

	testPanics(t, map[string]func(){
		"Invalid":          func() { asn1.WithConstraints(asn1.Constraints{Base: 3}) },
		"Empty":            func() { asn1.WithConstraints(c1, disjoint) },
		"SchemaBuiltin":    func() { octets.With(asn1.WithConstraints(c1)) },
		"SchemaEmpty":      func() { intS.With(asn1.WithConstraints(c1), asn1.WithConstraints(disjoint)) },
		"ComponentBuiltin": func() { asn1.Component{Schema: octets}.With(asn1.WithConstraints(c1)) },
		"ComponentEmpty":   func() { asn1.Component{Schema: intS}.With(asn1.WithConstraints(c1), asn1.WithConstraints(disjoint)) },
	})
}

func TestOptions_Panic(t *testing.T) {
	t.Parallel()
	testPanics(t, map[string]func(){
		"ImplicitReserved": func() { asn1.Implicit(asn1.TagReserved) },
		"ExplicitReserved": func() { asn1.Explicit(asn1.TagReserved) },
		"WithSchemaNil":    func() { asn1.WithSchema(nil) },
		"GetOptionInvalid": func() { asn1.GetOption(asn1.Options{}, func(bool) asn1.Option { return nil }) },
	})
}
