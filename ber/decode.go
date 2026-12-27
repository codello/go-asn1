// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/binding"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/internal/tlvinternal"
	"codello.dev/asn1/tlv"
)

// Unmarshaler is the interface implemented by types that can decode themselves
// from BER.
//
// UnmarshalBER decodes exactly one data value from d, including its header. It
// must not reject the data value because of its tag (the data value can use an
// IMPLICIT tag). If the data value does not fit the type, UnmarshalBER returns
// an error, usually a [SyntaxError] or a [StructuralError]. UnmarshalBER must
// not retain d after it returns.
type Unmarshaler interface {
	UnmarshalBER(d *tlv.Decoder) error
}

var (
	// errConstructed indicates the constructed encoding of a type that only
	// supports the primitive encoding.
	errConstructed = errors.New("constructed encoding")

	// errPrimitive indicates the primitive encoding of a type that only supports
	// the constructed encoding.
	errPrimitive = errors.New("primitive encoding")

	// errNotNormalized indicates a REAL value that [RequireNormalizedReals] does
	// not permit.
	errNotNormalized = errors.New("REAL value is not normalized")
)

//region error types

// A SyntaxError indicates that the contents of a data value are not a valid
// encoding of its ASN.1 type, for example an INTEGER that is not minimally
// encoded. Errors in the TLV structure are reported as [tlv.SyntaxError].
//
// [Unmarshaler] implementations can return a SyntaxError. If Tag or ByteOffset
// is zero, the decoding functions of this package set it to the tag or offset
// of the data value that UnmarshalBER was called for.
//
// For data that is valid but does not fit the Go type, see [StructuralError].
type SyntaxError struct {
	Tag        asn1.Tag // tag of the data value
	ByteOffset int64    // absolute input offset of the error
	Err        error    // underlying error
}

func (e *SyntaxError) Error() string {
	var s strings.Builder
	s.WriteString("ber: syntax error")
	if e.Tag != 0 {
		s.WriteString(" decoding ")
		s.WriteString(e.Tag.String())
	}
	if e.ByteOffset > 0 {
		s.WriteString(" at offset ")
		s.WriteString(strconv.FormatInt(e.ByteOffset, 10))
	}
	if e.Err != nil {
		s.WriteString(": ")
		s.WriteString(e.Err.Error())
	}
	return s.String()
}

func (e *SyntaxError) Unwrap() error {
	return e.Err
}

// A StructuralError suggests that the ASN.1 data is valid, but the Go type
// which is receiving it doesn't match or can't fit the data.
//
// See also [SyntaxError].
type StructuralError struct {
	Tag        asn1.Tag     // tag of the data value
	Type       reflect.Type // Go type that receives the data value
	ByteOffset int64        // absolute input offset of the error
	Err        error        // underlying error
}

func (e *StructuralError) Error() string {
	var s strings.Builder
	s.WriteString("ber: structural error")
	if e.Tag != 0 || e.Type != nil {
		s.WriteString(" decoding")
		if e.Tag != 0 {
			s.WriteByte(' ')
			s.WriteString(e.Tag.String())
		}
		if e.Type != nil {
			s.WriteString(" into ")
			s.WriteString(e.Type.String())
		}
	}
	if e.ByteOffset > 0 {
		s.WriteString(" at offset ")
		s.WriteString(strconv.FormatInt(e.ByteOffset, 10))
	}
	if e.Err != nil {
		s.WriteString(": ")
		s.WriteString(e.Err.Error())
	}
	return s.String()
}

func (e *StructuralError) Unwrap() error {
	return e.Err
}

//endregion

//region decoding of data values

// decodeValue decodes the next data value of d into v under binding b.
func decodeValue(d *tlv.Decoder, b binding.Binding[*berCodec], v reflect.Value) error {
	h, err := d.PeekHeader()
	if err != nil {
		return err
	}
	if h.Tag == tlv.TagEndOfContents {
		return &SyntaxError{Tag: b.OuterTag(), ByteOffset: d.InputOffset(), Err: errors.New("missing data value")}
	}
	return decodeValueWithHeader(d, b, v, h)
}

// decodeValueWithHeader decodes the next data value of d (whose already-peeked,
// non-EOC header is h) into v under binding b.
func decodeValueWithHeader(d *tlv.Decoder, b binding.Binding[*berCodec], v reflect.Value, h tlv.Header) error {
	if d.StackDepth() >= maxDepth {
		return &SyntaxError{ByteOffset: d.InputOffset(), Err: errors.New("data value nested too deeply")}
	}
	if len(b.ExplicitTags) > 0 {
		if h.Tag != b.ExplicitTags[0] {
			return &StructuralError{Tag: h.Tag, Type: v.Type(), ByteOffset: d.InputOffset(),
				Err: fmt.Errorf("expected %s", b.ExplicitTags[0])}
		}
		return decodeExplicit(d, b, v, h, b.ExplicitTags)
	}
	return decodeUnwrapped(d, b, v, h)
}

// decodeExplicit unwraps the outer EXPLICIT tags in explicitTags (whose
// outermost already-peeked header is h) and decodes the inner value into v
// under binding b.
func decodeExplicit(d *tlv.Decoder, b binding.Binding[*berCodec], v reflect.Value, h tlv.Header, explicitTags []asn1.Tag) error {
	if d.StackDepth() >= maxDepth {
		return &SyntaxError{ByteOffset: d.InputOffset(), Err: errors.New("data value nested too deeply")}
	}
	offset := d.InputOffset()
	if !h.Constructed {
		return &SyntaxError{Tag: h.Tag, ByteOffset: offset, Err: errors.New("primitive encoding of EXPLICIT tag")}
	}
	if _, _, err := d.ReadHeader(); err != nil {
		return err
	}
	inner, err := d.PeekHeader()
	if err != nil {
		return err
	}
	switch {
	case inner.Tag == tlv.TagEndOfContents:
		// An empty innermost EXPLICIT data value can only be decoded into a Flag.
		if len(explicitTags) != 1 || b.Codec == nil || !b.Codec.isFlag {
			return &StructuralError{Tag: h.Tag, Type: v.Type(), ByteOffset: offset, Err: errors.New("empty EXPLICIT tag")}
		}
		dv, err := binding.Alloc(v)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: v, Err: err}
		}
		dv.SetBool(true)
	case len(explicitTags) > 1:
		if inner.Tag != explicitTags[1] {
			return &StructuralError{Tag: inner.Tag, Type: v.Type(), ByteOffset: d.InputOffset(),
				Err: fmt.Errorf("expected %s", explicitTags[1])}
		}
		if err = decodeExplicit(d, b, v, inner, explicitTags[1:]); err != nil {
			return err
		}
	default:
		if err = decodeUnwrapped(d, b, v, inner); err != nil {
			return err
		}
	}
	end, _, err := d.ReadHeader()
	if err != nil {
		return err
	}
	if end.Tag != tlv.TagEndOfContents {
		return &SyntaxError{Tag: h.Tag, ByteOffset: offset, Err: errors.New("EXPLICIT tag with multiple data values")}
	}
	return nil
}

// decodeUnwrapped decodes the innermost data value (after all EXPLICIT tags
// have been unwrapped, with already-peeked non-EOC header h) into v under
// binding b.
func decodeUnwrapped(d *tlv.Decoder, b binding.Binding[*berCodec], v reflect.Value, h tlv.Header) error {
	if b.ValueTag != 0 && h.Tag != b.ValueTag {
		return &StructuralError{Tag: h.Tag, Type: v.Type(), ByteOffset: d.InputOffset(),
			Err: fmt.Errorf("expected %s", b.ValueTag)}
	}
	offset := d.InputOffset()
	var err error
	if b.IsDeferred() {
		err = decodeDeferred(d, b, v, h)
	} else {
		err = decodeConcrete(d, b, v, h)
	}
	if err == nil {
		err = tlvinternal.FinishPrimitive(d)
	}
	if err != nil {
		if se, ok := errors.AsType[*SyntaxError](err); ok {
			se.Tag, se.ByteOffset = cmp.Or(se.Tag, h.Tag), cmp.Or(se.ByteOffset, offset)
		}
		if ste, ok := errors.AsType[*StructuralError](err); ok {
			ste.Tag, ste.ByteOffset = cmp.Or(ste.Tag, h.Tag), cmp.Or(ste.ByteOffset, offset)
		}
	}
	return err
}

// decodeDeferred resolves a deferred interface target v and decodes the next
// data value of d (whose already-peeked header is h) into it.
func decodeDeferred(d *tlv.Decoder, b binding.Binding[*berCodec], v reflect.Value, h tlv.Header) error {
	inner, target, err := b.AllocDeferred(v)
	if err != nil {
		return err
	}
	if inner.IsZero() {
		return decodeOpenAny(d, target.Value, h)
	}
	if err := decodeValueWithHeader(d, inner, target.Value, h); err != nil {
		return err
	}
	target.Commit()
	return nil
}

// decodeConcrete decodes the next data value of d into v under non-deferred
// binding b. h is the next header of d.
func decodeConcrete(d *tlv.Decoder, b binding.Binding[*berCodec], v reflect.Value, h tlv.Header) error {
	var dv reflect.Value
	var skipped bool
	var err error
	hasCustom := (b.Codec != nil && b.Codec.unmarshal != nil) || b.ValueSetter != nil
	if !hasCustom && b.Schema.Builtin == asn1.BuiltinChoice {
		skipped, err = decodeChoice(d, b, v, h)
		dv = v
	} else {
		dv, err = binding.Alloc(v)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: v, Err: err}
		}
		switch {
		case b.Codec != nil && b.Codec.unmarshal != nil:
			err = b.Codec.unmarshal(d, dv)
		case b.ValueSetter != nil:
			err = decodeValueSetter(d, b, dv)
		case b.Schema.Builtin == asn1.BuiltinSequence:
			err = decodeSequence(d, b, dv)
		case b.Schema.Builtin == asn1.BuiltinSet:
			err = decodeSet(d, b, dv)
		case b.Schema.Builtin == asn1.BuiltinSequenceOf, b.Schema.Builtin == asn1.BuiltinSetOf:
			err = decodeList(d, b, dv)
		case b.Set != nil:
			err = decodeScalar(d, b, dv)
		default:
			return &asn1.InvalidDecodeError{Value: dv}
		}
	}
	if err != nil {
		return err
	}
	if skipped {
		return nil
	}
	if err := b.Validate(dv, d.Options()); err != nil {
		return &StructuralError{Type: b.Type, Err: err}
	}
	return nil
}

// decodeValueSetter invokes b.ValueSetter on dv and wraps value-level errors
// returned by SetASN1Value in [*StructuralError].
func decodeValueSetter(d *tlv.Decoder, b binding.Binding[*berCodec], dv reflect.Value) error {
	var decodeErr error
	err := b.InvokeValueSetter(dv, func(inner binding.Binding[*berCodec], tdv reflect.Value) error {
		decodeErr = decodeValue(d, inner, tdv)
		return decodeErr
	})
	if err == nil || (decodeErr != nil && errors.Is(err, decodeErr)) {
		return err
	}
	if _, ok := errors.AsType[*asn1.InvalidDecodeError](err); ok {
		return err
	}
	if _, ok := errors.AsType[*SyntaxError](err); ok {
		return err
	}
	if _, ok := errors.AsType[*StructuralError](err); ok {
		return err
	}
	return &StructuralError{Type: b.Type, Err: err}
}

// universalType maps a UNIVERSAL tag to the default Go type and schema used
// when decoding an open type into a nil any.
type universalType struct {
	typ    reflect.Type
	schema *asn1.Schema
}

// universalTypes maps UNIVERSAL tags to the Go types and schemas used when
// decoding into an empty interface. Other data values decode as [RawValue].
var universalTypes = map[asn1.Tag]universalType{
	asn1.TagBoolean:         {reflect.TypeFor[bool](), &asn1.Schema{Builtin: asn1.BuiltinBoolean}},
	asn1.TagInteger:         {reflect.TypeFor[int](), &asn1.Schema{Builtin: asn1.BuiltinInteger}},
	asn1.TagBitString:       {reflect.TypeFor[asn1.BitString](), &asn1.Schema{Builtin: asn1.BuiltinBitString}},
	asn1.TagOctetString:     {reflect.TypeFor[[]byte](), &asn1.Schema{Builtin: asn1.BuiltinOctetString}},
	asn1.TagNull:            {reflect.TypeFor[asn1.Null](), &asn1.Schema{Builtin: asn1.BuiltinNull}},
	asn1.TagOID:             {reflect.TypeFor[asn1.ObjectIdentifier](), &asn1.Schema{Builtin: asn1.BuiltinOID}},
	asn1.TagReal:            {reflect.TypeFor[float64](), &asn1.Schema{Builtin: asn1.BuiltinReal}},
	asn1.TagEnumerated:      {reflect.TypeFor[asn1.Enumerated](), &asn1.Schema{Builtin: asn1.BuiltinEnumerated}},
	asn1.TagUTF8String:      {reflect.TypeFor[string](), &asn1.Schema{Builtin: asn1.BuiltinUTF8String}},
	asn1.TagRelativeOID:     {reflect.TypeFor[asn1.RelativeOID](), &asn1.Schema{Builtin: asn1.BuiltinRelativeOID}},
	asn1.TagTime:            {reflect.TypeFor[time.Time](), &asn1.Schema{Builtin: asn1.BuiltinTime}},
	asn1.TagNumericString:   {reflect.TypeFor[string](), &asn1.Schema{Builtin: asn1.BuiltinNumericString}},
	asn1.TagPrintableString: {reflect.TypeFor[string](), &asn1.Schema{Builtin: asn1.BuiltinPrintableString}},
	asn1.TagIA5String:       {reflect.TypeFor[string](), &asn1.Schema{Builtin: asn1.BuiltinIA5String}},
	asn1.TagVisibleString:   {reflect.TypeFor[string](), &asn1.Schema{Builtin: asn1.BuiltinVisibleString}},
	asn1.TagUTCTime:         {reflect.TypeFor[time.Time](), &asn1.Schema{Builtin: asn1.BuiltinUTCTime}},
	asn1.TagGeneralizedTime: {reflect.TypeFor[time.Time](), &asn1.Schema{Builtin: asn1.BuiltinGeneralizedTime}},
	asn1.TagUniversalString: {reflect.TypeFor[string](), &asn1.Schema{Builtin: asn1.BuiltinUniversalString}},
	asn1.TagBMPString:       {reflect.TypeFor[string](), &asn1.Schema{Builtin: asn1.BuiltinBMPString}},
	asn1.TagDate:            {reflect.TypeFor[time.Time](), &asn1.Schema{Builtin: asn1.BuiltinDate}},
	asn1.TagTimeOfDay:       {reflect.TypeFor[time.Time](), &asn1.Schema{Builtin: asn1.BuiltinTimeOfDay}},
	asn1.TagDateTime:        {reflect.TypeFor[time.Time](), &asn1.Schema{Builtin: asn1.BuiltinDateTime}},
	asn1.TagDuration:        {reflect.TypeFor[time.Duration](), &asn1.Schema{Builtin: asn1.BuiltinDuration}},
}

// decodeOpenAny decodes the next data value of d into the any value v,
// choosing the Go type from the wire tag h.Tag.
func decodeOpenAny(d *tlv.Decoder, v reflect.Value, h tlv.Header) error {
	ut, ok := universalTypes[h.Tag]
	if !ok {
		ut = universalType{reflect.TypeFor[RawValue](), &asn1.Schema{Builtin: asn1.BuiltinOpen}}
	}
	cb, err := bindings.BindType(ut.typ, ut.schema)
	if err != nil {
		return &asn1.InvalidDecodeError{Value: v, Err: err}
	}
	x := reflect.New(ut.typ).Elem()
	if err = decodeConcrete(d, cb, x, h); err != nil {
		return err
	}
	v.Set(x)
	return nil
}

// decodeSequence decodes a BER SEQUENCE into the struct value dv.
func decodeSequence(d *tlv.Decoder, b binding.Binding[*berCodec], dv reflect.Value) error {
	h, _, err := d.ReadHeader()
	if err != nil {
		return err
	}
	if !h.Constructed {
		return &SyntaxError{Err: errPrimitive}
	}

	if err = decodeComponents(d, b.Type, dv, b.Components, false); err != nil {
		return err
	}
	if b.Schema.Extensible {
		if err = decodeComponents(d, b.Type, dv, b.Extensions, true); err != nil {
			return err
		}
		if err = skipExtensions(d, b.Components2); err != nil {
			return err
		}
		if err = decodeComponents(d, b.Type, dv, b.Components2, false); err != nil {
			return err
		}
	}
	next, err := d.PeekHeader()
	if err != nil {
		return err
	}
	if next.Tag != tlv.TagEndOfContents {
		return &StructuralError{Type: b.Type, Err: errors.New("too many values")}
	}
	_, _, err = d.ReadHeader() // end-of-contents
	return err
}

// decodeComponents decodes a sequence of Schema components into the struct
// value dv. If extension is true, components are decoded as optional schema
// extensions.
func decodeComponents(d *tlv.Decoder, typ reflect.Type, dv reflect.Value, comps []binding.Component[*berCodec], extension bool) error {
	for i := 0; i < len(comps); {
		comp := &comps[i]
		if extension && comp.Schema.ExtensionGroup > 0 {
			group := comp.Schema.ExtensionGroup
			end := i + 1
			for end < len(comps) && comps[end].Schema.ExtensionGroup == group {
				end++
			}
			if err := decodeGroup(d, dv, comps[i:end]); err != nil {
				return err
			}
			i = end
			continue
		}

		optional := extension || comp.Schema.Optional || comp.Schema.Default != nil
		next, err := d.PeekHeader()
		if err != nil {
			return err
		}
		if next.Tag == tlv.TagEndOfContents || (optional && !comp.MatchesTag(next.Tag)) {
			if !optional {
				return &StructuralError{Type: typ, Err: errors.New("not enough values")}
			}
			if comp.SetDefault != nil {
				if err = comp.SetDefault(dv); err != nil {
					return &StructuralError{Type: typ, Err: err}
				}
			}
			i++
			continue
		}

		fv, err := comp.AllocField(dv)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: dv, Err: err}
		}
		if err = decodeValueWithHeader(d, comp.Binding, fv, next); err != nil {
			return err
		}
		i++
	}
	return nil
}

// decodeGroup decodes the extension addition group components into the struct
// value dv. If any component of the group is present, all mandatory components
// in the group must be present (Rec. ITU-T X.680, section 25.13). Absent
// components with DEFAULT receive their default value. If no component is
// present, the group pointer is left unmodified.
func decodeGroup(d *tlv.Decoder, dv reflect.Value, group []binding.Component[*berCodec]) error {
	present, missing := false, false
	decoded := make([]bool, len(group))
	for i := range group {
		comp := &group[i]
		sc := comp.Schema
		optional := sc.Optional || sc.Default != nil
		h, err := d.PeekHeader()
		if err != nil {
			return err
		}
		if h.Tag == tlv.TagEndOfContents || !comp.MatchesTag(h.Tag) {
			missing = missing || !optional
			continue
		}
		// Match found: allocate the group pointer on demand and decode.
		fv, err := comp.AllocField(dv)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: dv, Err: err}
		}
		if err = decodeValueWithHeader(d, comp.Binding, fv, h); err != nil {
			return err
		}
		present = true
		decoded[i] = true
	}
	if !present {
		return nil
	}
	if missing {
		return &StructuralError{Type: dv.Type(), Err: errors.New("incomplete extension addition group")}
	}
	for i := range group {
		if !decoded[i] && group[i].SetDefault != nil {
			if err := group[i].SetDefault(dv); err != nil {
				return &StructuralError{Type: dv.Type(), Err: err}
			}
		}
	}
	return nil
}

// decodeSet decodes a BER, DER, or CER SET into the struct value dv.
func decodeSet(d *tlv.Decoder, b binding.Binding[*berCodec], dv reflect.Value) error {
	h, _, err := d.ReadHeader()
	if err != nil {
		return err
	}
	if !h.Constructed {
		return &SyntaxError{Err: errPrimitive}
	}

	order := options.SetOrder[SetOrder](d.Options())
	seen := make([]bool, len(b.Components)+len(b.Extensions)+len(b.Components2))
	var seenUnknown map[asn1.Tag]bool

	var prevTag asn1.Tag
	for {
		next, err := d.PeekHeader()
		if err != nil {
			return err
		}
		if next.Tag == tlv.TagEndOfContents {
			break
		}
		comp, idx := findSetComponent(b, next.Tag)
		switch {
		case comp == nil && !b.Schema.Extensible:
			return &StructuralError{Tag: next.Tag, Type: b.Type, ByteOffset: d.InputOffset(), Err: errors.New("unexpected tag for SET")}
		case comp == nil && seenUnknown[next.Tag],
			comp != nil && seen[idx]:
			return &SyntaxError{Tag: next.Tag, ByteOffset: d.InputOffset(), Err: errors.New("duplicate SET component")}
		}
		var key asn1.Tag
		switch order {
		case SetOrderDER:
			key = next.Tag
		case SetOrderCER:
			if comp != nil {
				key = comp.MinAcceptedTag()
			}
		}
		if key != 0 && key <= prevTag {
			return &SyntaxError{Tag: next.Tag, ByteOffset: d.InputOffset(), Err: errors.New("SET components not in canonical tag order")}
		}
		prevTag = max(prevTag, key)
		if comp == nil {
			if order != SetOrderDER && seenUnknown == nil {
				seenUnknown = make(map[asn1.Tag]bool)
			}
			if seenUnknown != nil {
				seenUnknown[next.Tag] = true
			}
			if _, _, err = d.ReadHeader(); err != nil {
				return err
			}
			if err = d.Skip(); err != nil {
				return err
			}
			continue
		}
		seen[idx] = true
		fv, err := comp.AllocField(dv)
		if err != nil {
			return &asn1.InvalidDecodeError{Value: dv, Err: err}
		}
		if err = decodeValueWithHeader(d, comp.Binding, fv, next); err != nil {
			return err
		}
	}
	if _, _, err = d.ReadHeader(); err != nil { // end-of-contents
		return err
	}
	return finalizeSet(b, dv, seen)
}

// findSetComponent returns the SET component binding that matches tag. The
// second return value is the component index across Components, Extensions, and
// Components2, or (nil, -1) if none match.
func findSetComponent(b binding.Binding[*berCodec], tag asn1.Tag) (*binding.Component[*berCodec], int) {
	idx := 0
	for _, list := range [3][]binding.Component[*berCodec]{b.Components, b.Extensions, b.Components2} {
		for i := range list {
			if list[i].MatchesTag(tag) {
				return &list[i], idx + i
			}
		}
		idx += len(list)
	}
	return nil, -1
}

// finalizeSet verifies mandatory SET components and extension addition groups
// and assigns DEFAULT values to absent components.
func finalizeSet(b binding.Binding[*berCodec], dv reflect.Value, seen []bool) error {
	extOff := len(b.Components)
	root2Off := extOff + len(b.Extensions)

	// Finalize required root components and assign DEFAULT values
	for _, root := range [2]struct {
		comps []binding.Component[*berCodec]
		seen  []bool
	}{
		{b.Components, seen[:extOff]},
		{b.Components2, seen[root2Off:]},
	} {
		for i := range root.comps {
			if root.seen[i] {
				continue
			}
			comp := &root.comps[i]
			if comp.SetDefault != nil {
				if err := comp.SetDefault(dv); err != nil {
					return &StructuralError{Type: b.Type, Err: err}
				}
				continue
			}
			if !comp.Schema.Optional {
				return &StructuralError{Type: b.Type, Err: errors.New("not enough values")}
			}
		}
	}

	// Finalize extension additions
	exts, extSeen := b.Extensions, seen[extOff:root2Off]
	for i := 0; i < len(exts); {
		group := exts[i].Schema.ExtensionGroup
		if group == 0 {
			if !extSeen[i] && exts[i].SetDefault != nil {
				if err := exts[i].SetDefault(dv); err != nil {
					return &StructuralError{Type: b.Type, Err: err}
				}
			}
			i++
			continue
		}
		end := i + 1
		for end < len(exts) && exts[end].Schema.ExtensionGroup == group {
			end++
		}
		present, missing := false, false
		for j := i; j < end; j++ {
			if extSeen[j] {
				present = true
			} else if !exts[j].Schema.Optional && exts[j].Schema.Default == nil {
				missing = true
			}
		}
		if present {
			if missing {
				return &StructuralError{Type: b.Type, Err: errors.New("incomplete extension addition group")}
			}
			for j := i; j < end; j++ {
				if !extSeen[j] && exts[j].SetDefault != nil {
					if err := exts[j].SetDefault(dv); err != nil {
						return &StructuralError{Type: b.Type, Err: err}
					}
				}
			}
		}
		i = end
	}
	return nil
}

// decodeChoice decodes a BER CHOICE data value into v using binding b. h is the
// header of the CHOICE data value peeked from d. It reports unknown == true
// when an unknown extension alternative was skipped.
func decodeChoice(d *tlv.Decoder, b binding.Binding[*berCodec], v reflect.Value, h tlv.Header) (unknown bool, err error) {
	if b.AllocChoice == nil {
		return false, &asn1.InvalidDecodeError{Value: v}
	}
	for _, list := range [2][]binding.Component[*berCodec]{b.Components, b.Extensions} {
		for i := range list {
			comp := &list[i]
			if comp.MatchesTag(h.Tag) {
				target, err := b.AllocChoice(v, comp)
				if err != nil {
					return false, err
				}
				if err = decodeValueWithHeader(d, comp.Binding, target.Value, h); err != nil {
					return false, err
				}
				target.Commit()
				return false, nil
			}
		}
	}
	if !b.Schema.Extensible {
		return false, &StructuralError{Tag: h.Tag, Type: b.Type, ByteOffset: d.InputOffset(),
			Err: errors.New("unexpected tag for CHOICE")}
	}
	// h is an unknown extension alternative. Skip it.
	dv, err := binding.Alloc(v)
	if err != nil {
		return false, &asn1.InvalidDecodeError{Value: v, Err: err}
	}
	dv.SetZero()
	if _, _, err = d.ReadHeader(); err != nil {
		return false, err
	}
	return true, d.Skip()
}

// skipExtensions skips unknown extension additions at the extension insertion
// point, stopping at end-of-contents or when a tag matches a component in
// remaining up to and including the first mandatory component (Rec. ITU-T
// X.680, section 25.7).
func skipExtensions(d *tlv.Decoder, remaining []binding.Component[*berCodec]) error {
	for {
		h, err := d.PeekHeader()
		if err != nil || h.Tag == tlv.TagEndOfContents {
			return err
		}
		for i := range remaining {
			comp := &remaining[i]
			if comp.MatchesTag(h.Tag) {
				return nil
			}
			sc := comp.Schema
			if !sc.Optional && sc.Default == nil {
				break
			}
		}
		// h didn't match anything. Skip it.
		if _, _, err = d.ReadHeader(); err != nil {
			return err
		}
		if err = d.Skip(); err != nil {
			return err
		}
	}
}

// decodeList decodes a BER SEQUENCE OF or SET OF into the slice or array dv.
func decodeList(d *tlv.Decoder, b binding.Binding[*berCodec], dv reflect.Value) error {
	if b.Append == nil {
		return &asn1.InvalidDecodeError{Value: dv}
	}
	h, _, err := d.ReadHeader()
	if err != nil {
		return err
	}
	if !h.Constructed {
		return &SyntaxError{Err: errPrimitive}
	}
	return decodeElements(d, b, dv)
}

// decodeElements decodes the remaining data values of the current constructed
// data value of d into the slice or array dv using list binding b.
// decodeElements also reads the end-of-contents. At the top level of d,
// decodeElements reads until io.EOF.
func decodeElements(d *tlv.Decoder, b binding.Binding[*berCodec], dv reflect.Value) error {
	if b.Reset != nil {
		b.Reset(dv)
	}
	count := 0
	for ; ; count++ {
		h, err := d.PeekHeader()
		if err == io.EOF && d.StackDepth() == 0 {
			break
		} else if err != nil {
			return err
		}
		if h.Tag == tlv.TagEndOfContents {
			if _, _, err = d.ReadHeader(); err != nil {
				return err
			}
			break
		}
		if err := b.ValidateMaxSize(count + 1); err != nil {
			return &StructuralError{Type: b.Type, Err: err}
		}
		slot, err := b.Append(dv, count)
		if err != nil {
			return &StructuralError{Type: b.Type, Err: err}
		}
		if err = decodeValueWithHeader(d, b.Elem, slot, h); err != nil {
			return err
		}
	}
	if err := b.ValidateSize(count); err != nil {
		return &StructuralError{Type: b.Type, Err: err}
	}
	if b.Finalize != nil {
		if err := b.Finalize(dv, count); err != nil {
			return &StructuralError{Type: b.Type, Err: err}
		}
	}
	return nil
}

//endregion

//region type decodeState

// decodeState holds the decoder of one call of Unmarshal or UnmarshalRead. It
// is reused through a [sync.Pool] to save allocations.
type decodeState struct {
	dec tlv.Decoder
	r   bytes.Reader // used by Unmarshal
}

var decodeStatePool = sync.Pool{New: func() any { return new(decodeState) }}

// newDecodeState returns a decodeState from the pool. Call
// [decodeState.release] when it is no longer used.
func newDecodeState() *decodeState {
	return decodeStatePool.Get().(*decodeState)
}

// release returns s to the pool. s keeps no reference to the input.
func (s *decodeState) release() {
	s.dec.Reset(nil)
	s.r.Reset(nil)
	decodeStatePool.Put(s)
}

//endregion

//region decoding functions

// Unmarshal decodes the BER-encoded data value in b into the value pointed to
// by v. If b contains more data after the data value, an error is returned.
//
// See [codello.dev/asn1] for how ASN.1 schemas and Go values map to each other.
// If v is nil, not a pointer, or incompatible with its schema, Unmarshal
// returns an [asn1.InvalidDecodeError]. Invalid encodings return a
// [tlv.SyntaxError], [SyntaxError], or [StructuralError].
func Unmarshal(b []byte, v any, opts ...asn1.Option) error {
	s := newDecodeState()
	defer s.release()
	s.r.Reset(b)
	s.dec.Reset(&s.r)
	return unmarshalRead(&s.dec, v, opts...)
}

// UnmarshalRead decodes the BER-encoded data value from r into the value
// pointed to by v. UnmarshalRead reads r until io.EOF. If r contains more data
// after the data value, an error is returned. See [Unmarshal] for details.
func UnmarshalRead(r io.Reader, v any, opts ...asn1.Option) error {
	s := newDecodeState()
	defer s.release()
	s.dec.Reset(r)
	return unmarshalRead(&s.dec, v, opts...)
}

// unmarshalRead implements [UnmarshalRead] with the decoder d.
func unmarshalRead(d *tlv.Decoder, v any, opts ...asn1.Option) error {
	err := UnmarshalDecode(d, v, opts...)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	} else if err != nil {
		return err
	}
	// Any data after the data value is an error, whether it is valid or not.
	_, err = d.PeekHeader()
	if err == io.EOF {
		return nil
	}
	if _, syntax := errors.AsType[*tlv.SyntaxError](err); err == nil || err == io.ErrUnexpectedEOF || syntax {
		return errors.New("ber: extra data after data value")
	}
	return err
}

// UnmarshalDecode decodes the next data value from d into the value pointed to
// by v. See [Unmarshal] for details. If d is at the end of its input,
// [UnmarshalDecode] returns io.EOF. opts are merged with existing options on d,
// with opts taking precedence.
func UnmarshalDecode(d *tlv.Decoder, v any, opts ...asn1.Option) error {
	b, target, err := bindings.BindDecode(reflect.ValueOf(v), options.NewTypeOptions(opts...))
	if err != nil {
		return err
	}
	if o := options.New(opts...); o != (asn1.Options{}) {
		prev := tlvinternal.SetOptions(d, options.New(d.Options(), o))
		defer tlvinternal.SetOptions(d, prev)
	}
	return decodeValue(d, b, target)
}

// UnmarshalDecodeAll decodes the remaining data values of the current
// constructed data value of d into the slice or array pointed to by v. opts are
// merged with existing options on d, with opts taking precedence. Options apply
// to each top-level data value. UnmarshalDecodeAll reads until the end of the
// current data value of d (or the end of input at the top level).
func UnmarshalDecodeAll(d *tlv.Decoder, v any, opts ...asn1.Option) error {
	b, target, err := bindings.BindDecodeAll(reflect.ValueOf(v), options.NewTypeOptions(opts...))
	if err != nil {
		return err
	}
	if o := options.New(opts...); o != (asn1.Options{}) {
		prev := tlvinternal.SetOptions(d, options.New(d.Options(), o))
		defer tlvinternal.SetOptions(d, prev)
	}
	return decodeElements(d, b, target)
}

//endregion
