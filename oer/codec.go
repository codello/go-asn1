package oer

import (
	"fmt"
	"iter"
	"reflect"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
)

// oerCodec holds OER-specific encode/decode hooks for [RawValue].
type oerCodec struct {
	marshal   func(e *encodeState, b binding.Binding[*oerCodec], v reflect.Value) error
	unmarshal func(d *decodeState, b binding.Binding[*oerCodec], v reflect.Value) error
}

// bindings caches [binding.Binding] graphs for OER encoding and decoding.
var bindings = binding.Cache[*oerCodec]{
	Codec:      makeCustomCodec,
	IgnoreName: true,
}

// makeCustomCodec is the [binding.Cache.Codec] hook for OER. It detects
// [RawValue] on the dereferenced type t.
func makeCustomCodec(t reflect.Type) (codec *oerCodec, encode, decode bool) {
	if t == reflect.TypeFor[RawValue]() {
		return rawValueCodec, true, true
	}
	return nil, false, false
}

// rawValueCodec is the [oerCodec] for [RawValue].
var rawValueCodec = &oerCodec{
	marshal: func(e *encodeState, b binding.Binding[*oerCodec], v reflect.Value) error {
		if b.Schema.Builtin != asn1.BuiltinOpen {
			return &asn1.UnsupportedTypeError{
				Type: b.Type,
				Err:  fmt.Errorf("RawValue requires open type schema, not %s", b.Schema.Builtin),
			}
		}
		rv := binding.ValueOf[RawValue](v)
		e.writeLengthDeterminant(len(rv))
		e.writeBytes(rv)
		return nil
	},
	unmarshal: func(d *decodeState, b binding.Binding[*oerCodec], v reflect.Value) error {
		if b.Schema.Builtin != asn1.BuiltinOpen {
			return &asn1.InvalidDecodeError{
				Value: v,
				Err:   fmt.Errorf("RawValue requires open type schema, not %s", b.Schema.Builtin),
			}
		}
		n, err := d.readLengthDeterminant()
		if err != nil {
			return err
		}
		rv := binding.PointerTo[RawValue](v)
		bs, err := d.r.Next(n)
		if err != nil {
			return err
		}
		bs = append((*rv)[:0], bs...)
		if bs == nil {
			bs = []byte{}
		}
		*rv = RawValue(bs)
		return nil
	},
}

// extensionAdditions returns an iterator over the extension additions in exts.
// Each element contains either a single component or all components of an
// extension addition group.
func extensionAdditions(exts []binding.Component[*oerCodec]) iter.Seq[[]binding.Component[*oerCodec]] {
	return func(yield func([]binding.Component[*oerCodec]) bool) {
		for len(exts) > 0 {
			n := 1
			if group := exts[0].Schema.ExtensionGroup; group > 0 {
				for n < len(exts) && exts[n].Schema.ExtensionGroup == group {
					n++
				}
			}
			if !yield(exts[:n]) {
				return
			}
			exts = exts[n:]
		}
	}
}
