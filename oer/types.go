package oer

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
)

// encodeScalar encodes a scalar value dv under binding b into e.buf.
func (e *encodeState) encodeScalar(b binding.Binding[*oerCodec], dv reflect.Value) error {
	if b.Schema.Builtin == asn1.BuiltinOctetString && b.AppendBytes != nil {
		return e.encodeOctetStringAppender(b, dv)
	}
	val, err := b.Get(dv)
	if err != nil {
		return &EncodeError{dv, err}
	}
	if err := b.ValidateValue(val); err != nil {
		return &EncodeError{dv, err}
	}
	switch b.Schema.Builtin {
	case asn1.BuiltinBoolean:
		e.encodeBool(val.Bool())
	case asn1.BuiltinNull:
		// NULL encodes to zero octets (Rec. ITU-T X.696, clause 15).
	case asn1.BuiltinOctetString:
		e.encodeOctetString(b, val)
	default:
		return &asn1.UnsupportedTypeError{
			Type: b.Type,
			Err:  fmt.Errorf("oer: %s not implemented yet", b.Schema.Builtin),
		}
	}
	return nil
}

// decodeScalar decodes a scalar OER value from d into dv under binding b.
func (d *decodeState) decodeScalar(b binding.Binding[*oerCodec], dv reflect.Value) error {
	off := d.r.Offset()
	var val binding.Value
	var err error
	switch b.Schema.Builtin {
	case asn1.BuiltinBoolean:
		val, err = d.decodeBool()
	case asn1.BuiltinNull:
		val = binding.NullValue()
	case asn1.BuiltinOctetString:
		val, err = d.decodeOctetString(b, dv)
	default:
		return &asn1.InvalidDecodeError{
			Value: dv,
			Err:   fmt.Errorf("oer: %s not implemented yet", b.Schema.Builtin),
		}
	}
	if err != nil {
		return err
	}
	if err := b.ValidateValue(val); err != nil {
		return &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
	}
	if err := b.Set(dv, val); err != nil {
		return &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
	}
	return nil
}

//region BOOLEAN

// encodeBool encodes a BOOLEAN value into e.buf (Rec. ITU-T X.696, clause 9 and
// section 31.3).
func (e *encodeState) encodeBool(v bool) {
	if !v {
		e.writeByte(0x00)
		return
	}
	e.writeByte(cmp.Or(options.TrueByte(e.opts), 0xFF))
}

// decodeBool decodes a BOOLEAN value from d (Rec. ITU-T X.696, clause 9 and
// section 31.3).
func (d *decodeState) decodeBool() (binding.Value, error) {
	off := d.r.Offset()
	bt, err := d.r.ReadByte()
	if err != nil {
		return binding.Value{}, err
	}
	if tb := options.TrueByte(d.opts); tb != 0 && bt != 0 && bt != tb {
		return binding.Value{}, &SyntaxError{ByteOffset: off, Err: errors.New("invalid boolean")}
	}
	return binding.BoolValue(bt != 0), nil
}

//endregion

//region OCTET STRING

// encodeOctetStringAppender encodes an OCTET STRING implementing
// [encoding.BinaryAppender] directly into e.buf without intermediate copies.
func (e *encodeState) encodeOctetStringAppender(b binding.Binding[*oerCodec], dv reflect.Value) error {
	appendAndValidate := func(e *encodeState) error {
		start := len(e.buf)
		bs, err := b.AppendBytes(dv, e.buf)
		if err != nil {
			return &EncodeError{dv, err}
		}
		e.buf = bs
		if err := b.ValidateSize(len(e.buf) - start); err != nil {
			return &EncodeError{dv, err}
		}
		return nil
	}
	if _, fixed := b.FixedSize(); fixed {
		return appendAndValidate(e)
	}
	return e.withLengthDeterminant(appendAndValidate)
}

// encodeOctetString encodes an OCTET STRING value into e.buf (Rec. ITU-T X.696,
// clause 14).
func (e *encodeState) encodeOctetString(b binding.Binding[*oerCodec], val binding.Value) {
	_, fixed := b.FixedSize()
	if val.Kind() == binding.KindString {
		s := val.Str()
		if !fixed {
			e.writeLengthDeterminant(len(s))
		}
		e.writeString(s)
		return
	}
	bs := val.Bytes()
	if !fixed {
		e.writeLengthDeterminant(len(bs))
	}
	e.writeBytes(bs)
}

// decodeOctetString decodes an OCTET STRING value from d (Rec. ITU-T X.696,
// clause 14). Returned bytes are isolated from the input buffer and pooled
// state whenever b.Set may retain them.
func (d *decodeState) decodeOctetString(b binding.Binding[*oerCodec], dv reflect.Value) (binding.Value, error) {
	off := d.r.Offset()
	n, fixed := b.FixedSize()
	if !fixed {
		var err error
		n, err = d.readLengthDeterminant()
		if err != nil {
			return binding.Value{}, err
		}
		if err := b.ValidateSize(n); err != nil {
			return binding.Value{}, &StructuralError{Type: b.Type, ByteOffset: off, Err: err}
		}
	}

	// b.Set retains the bytes only if dv is a nil slice.
	if dv.Kind() == reflect.Slice && dv.IsNil() {
		bs, err := d.r.AppendTo(nil, n)
		if err != nil {
			return binding.Value{}, err
		}
		return binding.BytesValue(bs), nil
	}
	bs, err := d.readScratch(n)
	if err != nil {
		return binding.Value{}, err
	}
	return binding.BytesValue(bs), nil
}

//endregion
