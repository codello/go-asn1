package binding_test

import (
	"bytes"
	"errors"
	"io"
	"iter"
	"math/big"
	"reflect"
	"slices"
	"sync"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
)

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
	mutualA struct {
		B *mutualB `asn1:"optional"`
	}
	mutualB struct {
		A *mutualA `asn1:"optional"`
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
		// The previous value does not select the Go type.
		for _, v := range []any{nil, int16(0)} {
			inner, target, err := bAnyInt.AllocDeferred(reflect.ValueOf(&v).Elem())
			if err != nil {
				t.Fatalf("AllocDeferred(%T) error = %v", v, err)
			}
			if err := inner.Set(target.Value, binding.Int64Value(42)); err != nil {
				t.Fatalf("Set() error = %v", err)
			}
			target.Commit()
			if v != 42 {
				t.Errorf("value after Commit() = %#v, want 42", v)
			}
		}

		var v any
		if _, _, err := bOpen.AllocDeferred(reflect.ValueOf(&v).Elem()); err == nil {
			t.Error("AllocDeferred(open type) error = nil, want error")
		}
	})

	t.Run("AllocOpen", func(t *testing.T) {
		t.Parallel()
		var v any
		inner, target, err := bOpen.AllocOpen(reflect.ValueOf(&v).Elem(), reflect.TypeFor[string](), nil)
		if err != nil {
			t.Fatalf("AllocOpen() error = %v", err)
		}
		if err := inner.Set(target.Value, binding.StringValue("test")); err != nil {
			t.Fatalf("Set() error = %v", err)
		}
		target.Commit()
		if v != "test" {
			t.Errorf("value after Commit() = %#v, want %q", v, "test")
		}
	})

	t.Run("NonEmptyInterface", func(t *testing.T) {
		t.Parallel()
		b := mustBind[io.Reader](t, &cache, intSchema)
		var r io.Reader
		if _, _, err := b.AllocDeferred(reflect.ValueOf(&r).Elem()); err == nil {
			t.Error("AllocDeferred(io.Reader) error = nil, want error")
		}
		if _, _, err := b.AllocOpen(reflect.ValueOf(&r).Elem(), reflect.TypeFor[string](), nil); err == nil {
			t.Error("AllocOpen(io.Reader) error = nil, want error")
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
			return inner.Set(tdv, binding.Int64Value(123))
		})
		if err != nil || dst["v"] != 123 {
			t.Fatalf("InvokeValueSetter = (%v, %v)", dst, err)
		}
	})

	// The concrete type supplies the tags for an open type.
	t.Run("OpenValueSetter", func(t *testing.T) {
		t.Parallel()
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

	t.Run("Optional", func(t *testing.T) {
		t.Parallel()
		type S struct {
			A *string
			B []byte
			C int
		}
		schema := &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{
				{Name: "a", Schema: &asn1.Schema{Builtin: asn1.BuiltinIA5String}, Optional: true},
				{Name: "b", Schema: &asn1.Schema{Builtin: asn1.BuiltinOctetString}, Optional: true},
				{Name: "c", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Optional: true},
			},
		}
		b := mustBind[S](t, &cache, schema)
		tests := map[string]struct {
			comp int
			val  S
			want bool
		}{
			"NilPtr":           {0, S{}, false},
			"NonNilPtr":        {0, S{A: new("x")}, true},
			"NilSlice":         {1, S{}, false},
			"EmptyNonNilSlice": {1, S{B: []byte{}}, true},
			"NonNilable":       {2, S{}, true},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if got, err := b.Components[tt.comp].Present(reflect.ValueOf(tt.val)); err != nil || got != tt.want {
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

func TestComponent_SetDefault(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	type S struct {
		Num    uint16
		Ptr    *int
		Custom valuerSetterMap
		Bytes  []byte
		Any    any
		Enum   any
	}
	defaultBytes := []byte{1, 2, 3}
	b := mustBind[S](t, &cache, &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "num", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 42},
			{Name: "ptr", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: int64(7)},
			{Name: "custom", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: 9},
			{Name: "bytes", Schema: &asn1.Schema{Builtin: asn1.BuiltinOctetString}, Default: defaultBytes},
			{Name: "any", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: uint8(5)},
			{Name: "enum", Schema: &asn1.Schema{Builtin: asn1.BuiltinEnumerated}, Default: int64(2)},
		},
	})
	setDefaults := func(dst *S) {
		t.Helper()
		for _, c := range b.Components {
			if err := c.SetDefault(reflect.ValueOf(dst).Elem()); err != nil {
				t.Errorf("SetDefault(%s) error = %v", c.Schema.Name, err)
			}
		}
	}

	got := S{Any: new("old")}
	setDefaults(&got)
	want := S{Num: 42, Ptr: new(7), Custom: valuerSetterMap{"v": 9}, Bytes: []byte{1, 2, 3}, Any: 5, Enum: asn1.Enumerated(2)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("value after SetDefault() = %+v, want %+v", got, want)
	}

	// The values do not share memory with each other or the schema.
	clear(got.Bytes)
	if !bytes.Equal(defaultBytes, []byte{1, 2, 3}) {
		t.Errorf("default value = %v, want [1 2 3]", defaultBytes)
	}
	var second S
	setDefaults(&second)
	if !bytes.Equal(second.Bytes, []byte{1, 2, 3}) {
		t.Errorf("second value = %v, want [1 2 3]", second.Bytes)
	}
}

func TestComponent_SetDefault_Errors(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	type S struct {
		Int    any
		Reader io.Reader
	}
	b := mustBind[S](t, &cache, &asn1.Schema{
		Builtin: asn1.BuiltinSequence,
		Components: []asn1.Component{
			{Name: "overflow", Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}, Default: new(big.Int).Lsh(big.NewInt(1), 80)},
			{Name: "interface", Schema: &asn1.Schema{Builtin: asn1.BuiltinUTF8String}, Default: "x"},
		},
	})
	for _, c := range b.Components {
		if err := c.SetDefault(reflect.ValueOf(new(S)).Elem()); err == nil {
			t.Errorf("SetDefault(%s) error = nil, want error", c.Schema.Name)
		}
	}
}

func TestLists(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]

	t.Run("Slice", func(t *testing.T) {
		t.Parallel()
		b := mustBind[asn1.SetOf[int]](t, &cache, nil)
		var s asn1.SetOf[int]
		v := reflect.ValueOf(&s).Elem()
		b.Reset(v)
		for i := range 10 {
			elem, err := b.Append(v, i)
			if err != nil {
				t.Fatalf("Append(%d) error = %v", i, err)
			}
			elem.SetInt(int64(i))
		}
		if err := b.Finalize(v, 10); err != nil || !slices.Equal(s, asn1.SetOf[int]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}) {
			t.Errorf("decoded slice = (%v, %v), want [0 1 2 3 4 5 6 7 8 9]", s, err)
		}
		if n, last := b.Len(v), b.Index(v, 9); n != 10 || last.Int() != 9 {
			t.Errorf("(Len(), Index(9)) = (%d, %v), want (10, 9)", n, last)
		}

		// A second value reuses the array, but not the elements.
		first := &s[0]
		s[0] = 42
		b.Reset(v)
		if elem, err := b.Append(v, 0); err != nil || elem.Int() != 0 || len(s) != 1 || &s[0] != first {
			t.Errorf("slice after Reset() and Append() = (%v, %v), want [0] in the same array", s, err)
		}

		// A nil slice is an absent OPTIONAL component.
		var empty asn1.SetOf[int]
		v = reflect.ValueOf(&empty).Elem()
		b.Reset(v)
		if err := b.Finalize(v, 0); err != nil || empty == nil || len(empty) != 0 {
			t.Errorf("empty slice = (%#v, %v), want non-nil empty slice", empty, err)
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
		seq := slices.Values([]int{1, 2, 3})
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
		if b.Index == nil || b.Elem.Kind != binding.KindUint64 {
			t.Errorf("[]byte as SEQUENCE OF INTEGER: Elem.Kind = %v, want %v", b.Elem.Kind, binding.KindUint64)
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

func TestCache_Recursive(t *testing.T) {
	t.Parallel()
	type node struct {
		Next     *node `asn1:"optional"`
		Children []node
	}
	var cache binding.Cache[struct{}]
	b := mustBind[node](t, &cache, nil)
	for depth := range 3 {
		if b.Type != reflect.TypeFor[node]() || len(b.Components) != 2 {
			t.Fatalf("binding at depth %d = %v with %d components, want node with 2 components", depth, b.Type, len(b.Components))
		}
		b = b.Components[0].Components[1].Elem
	}
}

func TestCache_Concurrent(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	types := []reflect.Type{reflect.TypeFor[mutualA](), reflect.TypeFor[mutualB]()}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			typ := types[i%2]
			b, err := cache.BindType(typ, nil)
			if err != nil {
				t.Errorf("BindType(%s) error = %v", typ, err)
				return
			}
			if got := b.Components[0].Components[0]; got.Type != typ || len(got.Components) != 1 {
				t.Errorf("nested binding = %v with %d components, want %v with 1 component", got.Type, len(got.Components), typ)
			}
		})
	}
	wg.Wait()
}

// The schema name is part of the binding unless IgnoreName is set. IgnoreName
// has no effect on schemas that differ in more than the name.
func TestCache_IgnoreName(t *testing.T) {
	t.Parallel()
	bare := &asn1.Schema{Builtin: asn1.BuiltinOctetString}
	named := &asn1.Schema{Name: "Named", Builtin: asn1.BuiltinOctetString}
	tagged := named.With(asn1.Implicit(asn1.ClassContextSpecific | 0))

	var cache binding.Cache[struct{}]
	mustBind[string](t, &cache, bare)
	if b := mustBind[string](t, &cache, named); b.Schema.Name != "Named" {
		t.Errorf("Schema.Name = %q, want %q", b.Schema.Name, "Named")
	}

	ignoreName := binding.Cache[struct{}]{IgnoreName: true}
	mustBind[string](t, &ignoreName, named)
	if b := mustBind[string](t, &ignoreName, tagged); b.ValueTag != asn1.ClassContextSpecific|0 {
		t.Errorf("ValueTag = %v, want %v", b.ValueTag, asn1.ClassContextSpecific|0)
	}
}

func TestCache_Codec(t *testing.T) {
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
	for i, want := range []string{"raw", "flag", "custom-int"} {
		if got := bEnv.Components[i].Codec; got != want {
			t.Errorf("Components[%d].Codec = %q, want %q", i, got, want)
		}
	}
	// Decode-only custom codec still binds standard Get hook.
	if v, err := bEnv.Components[2].Get(reflect.ValueOf(customDecodeInt(7))); err != nil || v.Int64() != 7 {
		t.Errorf("customDecodeInt Get = (%v, %v), want 7", v, err)
	}
	if b, err := custom.Bind[*fakeRaw](nil); err != nil || b.Codec != "raw" {
		t.Errorf("Bind[*fakeRaw] = (Codec %q, %v), want %q", b.Codec, err, "raw")
	}
}

func TestBindType_Pointer(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	if b := mustBind[**int](t, &cache, nil); b.Type != reflect.TypeFor[int]() || b.ValueTag != asn1.TagInteger {
		t.Errorf("Bind[**int] = (type %v, tag %v), want (int, %v)", b.Type, b.ValueTag, asn1.TagInteger)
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
		"DefaultOutOfBounds": {reflect.TypeFor[struct{ A int }](), &asn1.Schema{
			Builtin: asn1.BuiltinSequence,
			Components: []asn1.Component{{
				Name:        "a",
				Schema:      &asn1.Schema{Builtin: asn1.BuiltinInteger, Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 0, Upper: 100}}},
				Constraints: &asn1.Constraints{Value: asn1.Bounds{Lower: 10, Upper: 20}},
				Default:     5,
			}},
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

func TestChoice_Struct(t *testing.T) {
	t.Parallel()
	type choice struct {
		asn1.Choice
		A *int   `asn1:"tag:0"`
		B []byte `asn1:"tag:1"`
		asn1.Extensible
		C *string `asn1:"tag:2"`
	}
	var cache binding.Cache[struct{}]
	b := mustBind[choice](t, &cache, nil)
	if b.IsDeferred() || len(b.Components) != 2 || len(b.Extensions) != 1 {
		t.Fatalf("(deferred, components, extensions) = (%t, %d, %d), want (false, 2, 1)", b.IsDeferred(), len(b.Components), len(b.Extensions))
	}

	n, str := new(5), new("x")
	tests := map[string]struct {
		v        choice
		wantName string // or empty for an error
		want     any
	}{
		"Root":      {v: choice{A: n}, wantName: "A", want: n},
		"Extension": {v: choice{C: str}, wantName: "C", want: str},
		"None":      {v: choice{}},
		"Multiple":  {v: choice{A: n, B: []byte{}}},
	}
	for name, tt := range tests {
		t.Run("GetChoice/"+name, func(t *testing.T) {
			t.Parallel()
			comp, v, err := b.GetChoice(reflect.ValueOf(tt.v))
			if tt.wantName == "" {
				if err == nil {
					t.Error("GetChoice() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("GetChoice() error = %v", err)
			}
			if comp.Schema.Name != tt.wantName || v.Interface() != tt.want {
				t.Errorf("GetChoice() = (%s, %v), want (%s, %v)", comp.Schema.Name, v, tt.wantName, tt.want)
			}
		})
	}

	t.Run("AllocChoice", func(t *testing.T) {
		t.Parallel()
		c := choice{A: new(7)}
		target, err := b.AllocChoice(reflect.ValueOf(&c).Elem(), &b.Components[1])
		if err != nil {
			t.Fatalf("AllocChoice() error = %v", err)
		}
		if err := b.Components[1].Set(target.Value, binding.BytesValue(nil)); err != nil {
			t.Fatalf("Set() error = %v", err)
		}
		target.Commit()
		// A nil slice is not a selected alternative.
		if c.A != nil || c.B == nil {
			t.Errorf("value after Commit() = %+v, want only B", c)
		}
	})
}

type (
	choiceValAlt  string
	choicePtrAlt  struct{ N int }
	choiceExtAlt  int
	choiceBadAlt  int
	choiceTestAlt struct {
		asn1.Choice
		Val *choiceValAlt `asn1:"tag:0"`
		Ptr *choicePtrAlt `asn1:"tag:1"`
		asn1.Extensible
		Ext *choiceExtAlt `asn1:"tag:2"`
	}
	choiceIface interface {
		isChoiceIface(_ asn1.ChoiceOf[choiceTestAlt])
	}
)

func (choiceValAlt) isChoiceIface(asn1.ChoiceOf[choiceTestAlt])  {}
func (*choicePtrAlt) isChoiceIface(asn1.ChoiceOf[choiceTestAlt]) {}
func (choiceExtAlt) isChoiceIface(asn1.ChoiceOf[choiceTestAlt])  {}
func (choiceBadAlt) isChoiceIface(asn1.ChoiceOf[choiceTestAlt])  {}

func TestChoice_Interface(t *testing.T) {
	t.Parallel()
	var cache binding.Cache[struct{}]
	b := mustBind[choiceIface](t, &cache, nil)
	if b.IsDeferred() {
		t.Fatal("IsDeferred() = true, want false")
	}

	tests := map[string]struct {
		v        choiceIface
		wantName string // or empty for an error
		want     any
	}{
		"Value":           {v: choiceValAlt("x"), wantName: "Val", want: choiceValAlt("x")},
		"PointerToValue":  {v: new(choiceValAlt("x")), wantName: "Val", want: choiceValAlt("x")},
		"PointerReceiver": {v: &choicePtrAlt{N: 9}, wantName: "Ptr", want: choicePtrAlt{N: 9}},
		"Extension":       {v: choiceExtAlt(4), wantName: "Ext", want: choiceExtAlt(4)},
		"Nil":             {v: nil},
		"NilPointer":      {v: (*choicePtrAlt)(nil)},
		"Unlisted":        {v: choiceBadAlt(1)},
	}
	for name, tt := range tests {
		t.Run("GetChoice/"+name, func(t *testing.T) {
			t.Parallel()
			comp, v, err := b.GetChoice(reflect.ValueOf(&tt.v).Elem())
			if tt.wantName == "" {
				if err == nil {
					t.Error("GetChoice() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("GetChoice() error = %v", err)
			}
			if comp.Schema.Name != tt.wantName || v.Interface() != tt.want {
				t.Errorf("GetChoice() = (%s, %v), want (%s, %v)", comp.Schema.Name, v, tt.wantName, tt.want)
			}
		})
	}

	// The type that implements the interface determines if the new value is a
	// pointer.
	t.Run("AllocChoice", func(t *testing.T) {
		t.Parallel()
		var v choiceIface = &choicePtrAlt{N: 1}
		target, err := b.AllocChoice(reflect.ValueOf(&v).Elem(), &b.Components[0])
		if err != nil {
			t.Fatalf("AllocChoice(Val) error = %v", err)
		}
		target.Value.SetString("x")
		target.Commit()
		if v != choiceValAlt("x") {
			t.Errorf("value after Commit() = %#v, want choiceValAlt(x)", v)
		}

		target, err = b.AllocChoice(reflect.ValueOf(&v).Elem(), &b.Components[1])
		if err != nil {
			t.Fatalf("AllocChoice(Ptr) error = %v", err)
		}
		target.Value.Field(0).SetInt(42)
		target.Commit()
		if got, ok := v.(*choicePtrAlt); !ok || got.N != 42 {
			t.Errorf("value after Commit() = %#v, want &choicePtrAlt{N: 42}", v)
		}
	})
}

func TestBinding_OuterTags(t *testing.T) {
	t.Parallel()
	type inner struct {
		asn1.Choice
		A *int `asn1:"tag:5"`
		asn1.Extensible
		B *int `asn1:"tag:1"`
	}
	type outer struct {
		asn1.Choice
		Inner *inner
		C     *string `asn1:"tag:6"`
	}
	ctx := func(n asn1.Tag) asn1.Tag { return asn1.ClassContextSpecific | n }
	var cache binding.Cache[struct{}]

	tests := map[string]struct {
		b           binding.Binding[struct{}]
		match       []asn1.Tag
		noMatch     []asn1.Tag
		wantMin     asn1.Tag
		wantMinRoot asn1.Tag // without CHOICE extension alternatives
	}{
		"Integer": {
			b:       mustBind[int](t, &cache, nil),
			match:   []asn1.Tag{asn1.TagInteger},
			noMatch: []asn1.Tag{asn1.TagBoolean},
			wantMin: asn1.TagInteger, wantMinRoot: asn1.TagInteger,
		},
		"Open": {
			b:     mustBind[any](t, &cache, nil),
			match: []asn1.Tag{asn1.TagBoolean, ctx(9)},
		},
		"Choice": {
			b:       mustBind[outer](t, &cache, nil),
			match:   []asn1.Tag{ctx(1), ctx(5), ctx(6)},
			noMatch: []asn1.Tag{ctx(0), asn1.TagInteger},
			wantMin: ctx(1), wantMinRoot: ctx(5),
		},
		// The Go type does not have the alternatives of the schema.
		"ValuerChoice": {
			b: mustBind[valuerSetterMap](t, &cache, &asn1.Schema{
				Builtin: asn1.BuiltinChoice,
				Components: []asn1.Component{
					{Name: "a", Taggings: []asn1.Tagging{{Tag: ctx(0)}}, Schema: &asn1.Schema{Builtin: asn1.BuiltinInteger}},
				},
			}),
			match:   []asn1.Tag{ctx(0)},
			noMatch: []asn1.Tag{asn1.TagInteger},
			wantMin: ctx(0), wantMinRoot: ctx(0),
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, tag := range tt.match {
				if !tt.b.MatchesTag(tag) {
					t.Errorf("MatchesTag(%s) = false, want true", tag)
				}
			}
			for _, tag := range tt.noMatch {
				if tt.b.MatchesTag(tag) {
					t.Errorf("MatchesTag(%s) = true, want false", tag)
				}
			}
			if got := tt.b.MinOuterTag(true); got != tt.wantMin {
				t.Errorf("MinOuterTag(true) = %s, want %s", got, tt.wantMin)
			}
			if got := tt.b.MinOuterTag(false); got != tt.wantMinRoot {
				t.Errorf("MinOuterTag(false) = %s, want %s", got, tt.wantMinRoot)
			}
		})
	}
}

func TestComponentOrder(t *testing.T) {
	t.Parallel()
	type choice struct {
		asn1.Choice
		Root *int `asn1:"tag:5"`
		asn1.Extensible
		Ext *string `asn1:"tag:1"`
	}
	type set struct {
		asn1.Set
		C choice
		B int `asn1:"tag:3"`
		asn1.Extensible
		E *int `asn1:"tag:0"`
		_ asn1.Extensible
		A bool `asn1:"tag:2"`
	}
	type setOneMarker struct {
		asn1.Set
		C choice
		B int `asn1:"tag:3"`
		asn1.Extensible
		E *int `asn1:"tag:0"`
	}
	type sequence struct {
		C choice
		B int `asn1:"tag:3"`
		asn1.Extensible
		E *int `asn1:"tag:0"`
		_ asn1.Extensible
		A bool `asn1:"tag:2"`
	}
	var empty, warm binding.Cache[struct{}]
	mustBind[choice](t, &warm, nil)

	tests := map[string]struct {
		b           binding.Binding[struct{}]
		components  []string
		components2 []string
	}{
		"Sequence":     {b: mustBind[sequence](t, &empty, nil), components: []string{"C", "B"}, components2: []string{"A"}},
		"Set":          {b: mustBind[set](t, &empty, nil), components: []string{"A", "B", "C"}},
		"SetOneMarker": {b: mustBind[setOneMarker](t, &empty, nil), components: []string{"B", "C"}},
		// A CHOICE that is already in the cache does not change the order.
		"SetCachedChoice": {b: mustBind[set](t, &warm, nil), components: []string{"A", "B", "C"}},
	}
	names := func(components []binding.Component[struct{}]) []string {
		var names []string
		for _, c := range components {
			names = append(names, c.Schema.Name)
		}
		return names
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := names(tt.b.Components); !slices.Equal(got, tt.components) {
				t.Errorf("Components = %v, want %v", got, tt.components)
			}
			if got := names(tt.b.Extensions); !slices.Equal(got, []string{"E"}) {
				t.Errorf("Extensions = %v, want [E]", got)
			}
			if got := names(tt.b.Components2); !slices.Equal(got, tt.components2) {
				t.Errorf("Components2 = %v, want %v", got, tt.components2)
			}
		})
	}
}
