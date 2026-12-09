// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ber

import (
	"bytes"
	"math"
	"math/big"
	"reflect"
	"slices"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/options"
	"codello.dev/asn1/tlv"
)

// octetString returns the primitive encoding of an OCTET STRING with n bytes.
func octetString(n int) []byte {
	b, err := Marshal(bytes.Repeat([]byte{'a'}, n))
	if err != nil {
		panic(err)
	}
	return b
}

func TestWithTrueByte(t *testing.T) {
	t.Parallel()
	marshal := map[string]struct {
		opts []asn1.Option
		want byte
	}{
		"Default": {nil, 0xFF},
		"0x01":    {[]asn1.Option{WithTrueByte(0x01)}, 0x01},
		"Reset":   {[]asn1.Option{WithTrueByte(0x01), WithTrueByte(0)}, 0xFF},
	}
	for name, tt := range marshal {
		t.Run("Marshal/"+name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(true, tt.opts...)
			if err != nil {
				t.Fatalf("Marshal() error = %v, want nil", err)
			}
			if want := []byte{0x01, 0x01, tt.want}; !bytes.Equal(got, want) {
				t.Errorf("Marshal() = % X, want % X", got, want)
			}
		})
	}

	unmarshal := map[string]struct {
		b       byte
		opts    []asn1.Option
		want    bool
		wantErr bool
	}{
		"Default":     {0x05, nil, true, false},
		"FalseStrict": {0x00, []asn1.Option{WithTrueByte(0xFF)}, false, false},
		"TrueStrict":  {0xFF, []asn1.Option{WithTrueByte(0xFF)}, true, false},
		"Invalid":     {0x01, []asn1.Option{WithTrueByte(0xFF)}, false, true},
	}
	for name, tt := range unmarshal {
		t.Run("Unmarshal/"+name, func(t *testing.T) {
			t.Parallel()
			var got bool
			err := Unmarshal([]byte{0x01, 0x01, tt.b}, &got, tt.opts...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Unmarshal() error = %v, want error %t", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("Unmarshal() = %t, want %t", got, tt.want)
			}
		})
	}

	t.Run("GetOption", func(t *testing.T) {
		t.Parallel()
		if b, ok := asn1.GetOption(options.New(WithTrueByte(0xFF)), WithTrueByte); b != 0xFF || !ok {
			t.Errorf("GetOption() = %#x, %t, want 0xFF, true", b, ok)
		}
		if b, ok := asn1.GetOption(asn1.Options{}, WithTrueByte); b != 0 || ok {
			t.Errorf("GetOption() = %#x, %t, want 0, false", b, ok)
		}
	})
}

func TestRequirePrimitiveStrings(t *testing.T) {
	t.Parallel()
	constructed := []byte{0x24, 0x80, 0x04, 0x01, 'a', 0x00, 0x00}
	var got []byte
	if err := Unmarshal(constructed, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v, want nil", err)
	}
	if err := Unmarshal(constructed, &got, RequirePrimitiveStrings(true)); err == nil {
		t.Error("Unmarshal(RequirePrimitiveStrings) error = nil, want error")
	}
	if err := Unmarshal(constructed, &got, RequirePrimitiveStrings(true), WithSegmentSize(1000)); err == nil {
		t.Error("Unmarshal(WithSegmentSize) error = nil, want error")
	}
	if err := Unmarshal(octetString(2000), &got, RequirePrimitiveStrings(true)); err != nil {
		t.Errorf("Unmarshal(RequirePrimitiveStrings) error = %v, want nil", err)
	}
}

func TestWithSegmentSize_Unmarshal(t *testing.T) {
	t.Parallel()
	begin, end := []byte{0x24, 0x80}, []byte{0x00, 0x00}
	tests := map[string]struct {
		b       []byte
		wantErr bool
	}{
		"Primitive":             {octetString(1000), false},
		"PrimitiveLong":         {octetString(1001), true},
		"Segments":              {slices.Concat(begin, octetString(1000), octetString(1), end), false},
		"FullSegments":          {slices.Concat(begin, octetString(1000), octetString(1000), end), false},
		"SingleSegment":         {slices.Concat(begin, octetString(1000), end), true},
		"NoSegment":             {slices.Concat(begin, end), true},
		"ShortSegment":          {slices.Concat(begin, octetString(999), octetString(2), end), true},
		"EmptySegment":          {slices.Concat(begin, octetString(1000), octetString(0), end), true},
		"LongSegment":           {slices.Concat(begin, octetString(1001), octetString(1), end), true},
		"NestedSegments":        {slices.Concat(begin, begin, octetString(1000), octetString(1), end, end), true},
		"DefiniteSegments":      {slices.Concat([]byte{0x24, 0x82, 0x03, 0xEF}, octetString(1000), octetString(1)), false},
		"DefiniteSingleSegment": {slices.Concat([]byte{0x24, 0x82, 0x03, 0xEC}, octetString(1000)), true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []byte
			err := Unmarshal(tt.b, &got, WithSegmentSize(1000))
			if (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal() error = %v, want error %t", err, tt.wantErr)
			}
		})
	}
}

func TestWithSegmentSize_Marshal(t *testing.T) {
	t.Parallel()
	bs := asn1.BitString{Bytes: bytes.Repeat([]byte{0xFF}, 2000), BitLength: 2000*8 - 3}
	wantBits := slices.Concat(
		[]byte{0x23, 0x80},
		[]byte{0x03, 0x82, 0x03, 0xE8, 0x00}, bytes.Repeat([]byte{0xFF}, 999),
		[]byte{0x03, 0x82, 0x03, 0xE8, 0x00}, bytes.Repeat([]byte{0xFF}, 999),
		[]byte{0x03, 0x03, 0x03, 0xFF, 0xF8},
		[]byte{0x00, 0x00},
	)
	tests := map[string]struct {
		val  any
		want []byte
	}{
		"OctetString": {
			bytes.Repeat([]byte{'a'}, 2001),
			slices.Concat([]byte{0x24, 0x80}, octetString(1000), octetString(1000), octetString(1), []byte{0x00, 0x00}),
		},
		"Short": {bytes.Repeat([]byte{'a'}, 1000), octetString(1000)},
		"UTF8String": {
			string(bytes.Repeat([]byte{'a'}, 1500)),
			slices.Concat([]byte{0x2C, 0x80}, octetString(1000), octetString(500), []byte{0x00, 0x00}),
		},
		"BitString": {bs, wantBits},
	}
	opts := []asn1.Option{WithSegmentSize(1000), tlv.RequireIndefiniteLength(true)}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(tt.val, opts...)
			if err != nil {
				t.Fatalf("Marshal() error = %v, want nil", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Marshal() = % X, want % X", got, tt.want)
			}
			// The decoder accepts the encoding with the same options.
			v := reflectNew(tt.val)
			if err := Unmarshal(got, v, opts...); err != nil {
				t.Errorf("Unmarshal() error = %v, want nil", err)
			}
		})
	}
}

func TestRequireCanonicalTimes(t *testing.T) {
	t.Parallel()
	tm := time.Date(2024, 1, 2, 3, 4, 5, 500_000_000, time.FixedZone("", 3600))
	marshal := map[string]struct {
		val  any
		opts []asn1.Option
		want string
	}{
		"GeneralizedTime":    {asn1.GeneralizedTime(tm), nil, "20240102030405.5+0100"},
		"GeneralizedTimeUTC": {asn1.GeneralizedTime(tm), []asn1.Option{RequireCanonicalTimes(true)}, "20240102020405.5Z"},
		"UTCTime":            {asn1.UTCTime(tm.Truncate(time.Second)), nil, "240102030405+0100"},
		"UTCTimeUTC":         {asn1.UTCTime(tm.Truncate(time.Second)), []asn1.Option{RequireCanonicalTimes(true)}, "240102020405Z"},
		"Time":               {asn1.Time(tm), nil, "2024-01-02T03:04:05.5+01"},
	}
	for name, tt := range marshal {
		t.Run("Marshal/"+name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(tt.val, tt.opts...)
			if err != nil {
				t.Fatalf("Marshal() error = %v, want nil", err)
			}
			if string(got[2:]) != tt.want {
				t.Errorf("Marshal() = %q, want %q", got[2:], tt.want)
			}
		})
	}
	t.Run("Marshal/Local", func(t *testing.T) {
		t.Parallel()
		local := asn1.GeneralizedTime(time.Date(2024, 1, 2, 3, 4, 5, 0, asn1.LocalTime))
		if _, err := Marshal(local, RequireCanonicalTimes(true)); err == nil {
			t.Error("Marshal() error = nil, want error")
		}
	})

	unmarshal := map[string]struct {
		tag     asn1.Tag
		s       string
		wantErr bool
	}{
		"GeneralizedTime":              {asn1.TagGeneralizedTime, "20240102020405Z", false},
		"GeneralizedTimeFraction":      {asn1.TagGeneralizedTime, "20240102020405.5Z", false},
		"GeneralizedTimeOffset":        {asn1.TagGeneralizedTime, "20240102030405+0100", true},
		"GeneralizedTimeLocal":         {asn1.TagGeneralizedTime, "20240102030405", true},
		"GeneralizedTimeMinutes":       {asn1.TagGeneralizedTime, "202401020204Z", true},
		"TrailingZero":                 {asn1.TagGeneralizedTime, "20240102020405.50Z", true},
		"Comma":                        {asn1.TagGeneralizedTime, "20240102020405,5Z", true},
		"UTCTime":                      {asn1.TagUTCTime, "240102020405Z", false},
		"UTCTimeOffset":                {asn1.TagUTCTime, "240102030405+0100", true},
		"UTCTimeMinutes":               {asn1.TagUTCTime, "2401020204Z", true},
		"Time":                         {asn1.TagTime, "2024-01-02T03:04:05.5+01", false},
		"TimeMinutesOffset":            {asn1.TagTime, "2024-01-02T03:04:05+01:30", false},
		"TimeWholeHourMinutes":         {asn1.TagTime, "2024-01-02T03:04:05+01:00", true},
		"TimeComma":                    {asn1.TagTime, "2024-01-02T03:04:05,5Z", true},
		"TimeLocal":                    {asn1.TagTime, "2024-01-02T03:04:05", false},
		"TimeUTC":                      {asn1.TagTime, "2024-01-02T03:04:05Z", false},
		"TimeNegativeWholeHourMinutes": {asn1.TagTime, "2024-01-02T03:04:05-05:00", true},
		"GeneralizedTimeZeroFraction":  {asn1.TagGeneralizedTime, "20240102020405.0Z", true},
		"Date":                         {asn1.TagDate, "20240102", false},
		"TimeOfDay":                    {asn1.TagTimeOfDay, "030405", false},
		"DateTime":                     {asn1.TagDateTime, "20240102030405", false},
		"Duration":                     {asn1.TagDuration, "T1.5S", false},
		"DurationComma":                {asn1.TagDuration, "T1,5S", true},
		"DurationZero":                 {asn1.TagDuration, "T0S", false},
		"DurationZeroHours":            {asn1.TagDuration, "T0H", false},
		"DurationZeroLeading":          {asn1.TagDuration, "T0H5M", true},
		"DurationZeroMiddle":           {asn1.TagDuration, "T1H0M5S", true},
		"DurationZeroLast":             {asn1.TagDuration, "T1H0M", false},
		"DurationZeroLastFraction":     {asn1.TagDuration, "T1H0.0S", false},
		"DurationAll":                  {asn1.TagDuration, "T1H2M3.5S", false},
	}
	for name, tt := range unmarshal {
		t.Run("Unmarshal/"+name, func(t *testing.T) {
			t.Parallel()
			b := []byte{byte(tt.tag.Number())}
			if tt.tag.Number() >= 31 {
				b = []byte{0x1F, byte(tt.tag.Number())}
			}
			b = append(append(b, byte(len(tt.s))), tt.s...)
			var got any
			switch tt.tag {
			case asn1.TagUTCTime:
				got = new(asn1.UTCTime)
			case asn1.TagGeneralizedTime:
				got = new(asn1.GeneralizedTime)
			case asn1.TagTime:
				got = new(asn1.Time)
			case asn1.TagDate:
				got = new(asn1.Date)
			case asn1.TagTimeOfDay:
				got = new(asn1.TimeOfDay)
			case asn1.TagDateTime:
				got = new(asn1.DateTime)
			default:
				got = new(asn1.Duration)
			}
			if err := Unmarshal(b, got); err != nil {
				t.Fatalf("Unmarshal() error = %v, want nil", err)
			}
			err := Unmarshal(b, got, RequireCanonicalTimes(true))
			if (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal(RequireCanonicalTimes) error = %v, want error %t", err, tt.wantErr)
			}
		})
	}
}

func TestRequireSortedSetOf(t *testing.T) {
	t.Parallel()
	set := asn1.SetOf[string]{"b", "aa", "c"}
	got, err := Marshal(set, RequireSortedSetOf(true))
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	// The order of the encodings is not the order of the values.
	want := []byte{0x31, 0x0A, 0x0C, 0x01, 'b', 0x0C, 0x01, 'c', 0x0C, 0x02, 'a', 'a'}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	// The encoder does not change the value.
	if !slices.Equal(set, asn1.SetOf[string]{"b", "aa", "c"}) {
		t.Errorf("Marshal() changed the value to %q", set)
	}
}

// optionsMarshaler records the options of MarshalBER and UnmarshalBER.
type optionsMarshaler struct {
	opts asn1.Options
}

func (*optionsMarshaler) ASN1Schema() *asn1.Schema {
	return &asn1.Schema{Builtin: asn1.BuiltinNull}
}

func (m *optionsMarshaler) MarshalBER(opts asn1.Options) (tlv.Header, DataValue, error) {
	m.opts = opts
	return tlv.Header{Tag: asn1.TagNull}, DataValueFunc(func(e *tlv.Encoder, h tlv.Header) error {
		_, err := e.WriteHeader(h)
		return err
	}), nil
}

func (m *optionsMarshaler) UnmarshalBER(d *tlv.Decoder) error {
	m.opts = d.Options()
	_, _, err := d.ReadHeader()
	return err
}

func TestMarshaler_Options(t *testing.T) {
	t.Parallel()
	var m optionsMarshaler
	opts := []asn1.Option{RequireCanonicalTimes(true), asn1.Implicit(asn1.ClassContextSpecific | 1)}
	b, err := Marshal(&m, opts...)
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	if v, _ := asn1.GetOption(m.opts, RequireCanonicalTimes); !v {
		t.Error("MarshalBER() got RequireCanonicalTimes = false, want true")
	}

	m = optionsMarshaler{}
	if err = Unmarshal(b, &m, opts...); err != nil {
		t.Fatalf("Unmarshal() error = %v, want nil", err)
	}
	if v, _ := asn1.GetOption(m.opts, RequireCanonicalTimes); !v {
		t.Error("UnmarshalBER() got RequireCanonicalTimes = false, want true")
	}
}

func TestMarshal_TLVOptions(t *testing.T) {
	t.Parallel()
	got, err := Marshal(struct{ A int }{5}, tlv.RequireIndefiniteLength(true))
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	if want := []byte{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00}; !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	var v struct{ A int }
	if err = Unmarshal(got, &v, tlv.RequireDefiniteLength(true)); err == nil {
		t.Error("Unmarshal() error = nil, want error")
	}
}

func TestMarshalEncode_Options(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	e := tlv.NewEncoder(&buf, tlv.RequireMinimalLength(true))
	if err := MarshalEncode(e, struct{ A bool }{true}, tlv.RequireIndefiniteLength(true), WithTrueByte(0x01)); err != nil {
		t.Fatalf("MarshalEncode() error = %v, want nil", err)
	}
	if err := MarshalEncode(e, struct{ A bool }{true}); err != nil {
		t.Fatalf("MarshalEncode() error = %v, want nil", err)
	}
	want := []byte{0x30, 0x80, 0x01, 0x01, 0x01, 0x00, 0x00, 0x30, 0x03, 0x01, 0x01, 0xFF}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("MarshalEncode() wrote % X, want % X", buf.Bytes(), want)
	}
	// The options of e do not change.
	if v, ok := asn1.GetOption(e.Options(), tlv.RequireMinimalLength); !v || !ok {
		t.Errorf("GetOption(RequireMinimalLength) = %t, %t, want true, true", v, ok)
	}
	if _, ok := asn1.GetOption(e.Options(), tlv.RequireIndefiniteLength); ok {
		t.Error("GetOption(RequireIndefiniteLength) is set, want not set")
	}
}

func TestUnmarshalDecode_Options(t *testing.T) {
	t.Parallel()
	d := tlv.NewDecoder(bytes.NewReader([]byte{0x01, 0x01, 0x05, 0x01, 0x01, 0x05}))
	var v bool
	if err := UnmarshalDecode(d, &v, WithTrueByte(0xFF)); err == nil {
		t.Error("UnmarshalDecode(WithTrueByte) error = nil, want error")
	}
	if _, ok := asn1.GetOption(d.Options(), WithTrueByte); ok {
		t.Error("GetOption(WithTrueByte) is set, want not set")
	}
	if err := UnmarshalDecode(d, &v); err != nil || !v {
		t.Errorf("UnmarshalDecode() = %t, %v, want true, nil", v, err)
	}
}

// reflectNew returns a pointer to a new zero value of the type of v.
func reflectNew(v any) any {
	return reflect.New(reflect.TypeOf(v)).Interface()
}

func TestWithSegmentSize(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		opts         []asn1.Option
		size         int
		sizeOK       bool
		primitive    bool
		primitiveSet bool
	}{
		"Default":                 {nil, 0, false, false, false},
		"Size":                    {[]asn1.Option{WithSegmentSize(1000)}, 1000, true, false, true},
		"Primitive":               {[]asn1.Option{RequirePrimitiveStrings(true)}, 0, false, true, true},
		"PrimitiveReplaces":       {[]asn1.Option{WithSegmentSize(1000), RequirePrimitiveStrings(true)}, 0, false, true, true},
		"SizeReplaces":            {[]asn1.Option{RequirePrimitiveStrings(true), WithSegmentSize(1000)}, 1000, true, false, true},
		"PrimitiveFalse":          {[]asn1.Option{RequirePrimitiveStrings(true), RequirePrimitiveStrings(false)}, 0, false, false, false},
		"PrimitiveFalseKeepsSize": {[]asn1.Option{WithSegmentSize(1000), RequirePrimitiveStrings(false)}, 1000, true, false, true},
		"Zero":                    {[]asn1.Option{WithSegmentSize(1000), WithSegmentSize(0)}, 0, false, false, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := options.New(tt.opts...)
			if size, ok := asn1.GetOption(o, WithSegmentSize); size != tt.size || ok != tt.sizeOK {
				t.Errorf("GetOption(WithSegmentSize) = %d, %t, want %d, %t", size, ok, tt.size, tt.sizeOK)
			}
			if v, ok := asn1.GetOption(o, RequirePrimitiveStrings); v != tt.primitive || ok != tt.primitiveSet {
				t.Errorf("GetOption(RequirePrimitiveStrings) = %t, %t, want %t, %t", v, ok, tt.primitive, tt.primitiveSet)
			}
		})
	}

	for _, n := range []int{-1, 1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("WithSegmentSize(%d) did not panic", n)
				}
			}()
			WithSegmentSize(n)
		}()
	}
}

func TestWithSegmentSize_Small(t *testing.T) {
	t.Parallel()
	opts := []asn1.Option{WithSegmentSize(2)}
	bs := asn1.BitString{Bytes: []byte{0xAB, 0xC0}, BitLength: 10}
	got, err := Marshal(bs, opts...)
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	want := []byte{0x23, 0x08, 0x03, 0x02, 0x00, 0xAB, 0x03, 0x02, 0x06, 0xC0}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	var v asn1.BitString
	if err = Unmarshal(got, &v, opts...); err != nil {
		t.Fatalf("Unmarshal() error = %v, want nil", err)
	}
	if v.BitLength != bs.BitLength || !bytes.Equal(v.Bytes, bs.Bytes) {
		t.Errorf("Unmarshal() = %v, want %v", v, bs)
	}
}

func TestRequireCanonicalTimes_RoundTrip(t *testing.T) {
	t.Parallel()
	tm := time.Date(2024, 1, 2, 3, 4, 5, 500_000_000, time.FixedZone("", -5*3600))
	tests := map[string]any{
		"UTCTime":         asn1.UTCTime(tm.Truncate(time.Second)),
		"GeneralizedTime": asn1.GeneralizedTime(tm),
		"Time":            asn1.Time(tm),
		"Date":            asn1.Date(time.Date(2024, 1, 2, 0, 0, 0, 0, asn1.LocalTime)),
		"TimeOfDay":       asn1.TimeOfDay(time.Date(1, 1, 1, 3, 4, 5, 0, asn1.LocalTime)),
		"DateTime":        asn1.DateTime(time.Date(2024, 1, 2, 3, 4, 5, 0, asn1.LocalTime)),
		"Duration":        asn1.Duration(time.Hour + 1500*time.Millisecond),
	}
	opts := []asn1.Option{RequireCanonicalTimes(true)}
	for name, v := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, err := Marshal(v, opts...)
			if err != nil {
				t.Fatalf("Marshal() error = %v, want nil", err)
			}
			if err = Unmarshal(b, reflectNew(v), opts...); err != nil {
				t.Errorf("Unmarshal(% X) error = %v, want nil", b, err)
			}
		})
	}
}

func TestWithSegmentSize_Implicit(t *testing.T) {
	t.Parallel()
	// The IMPLICIT tag replaces only the tag of the string, not the tags of the
	// segments.
	opts := []asn1.Option{WithSegmentSize(2), asn1.Implicit(asn1.ClassContextSpecific | 1)}
	bs := asn1.BitString{Bytes: []byte{0xAB, 0xC0}, BitLength: 10}
	got, err := Marshal(bs, opts...)
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	want := []byte{0xA1, 0x08, 0x03, 0x02, 0x00, 0xAB, 0x03, 0x02, 0x06, 0xC0}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	var v asn1.BitString
	if err = Unmarshal(got, &v, opts...); err != nil {
		t.Fatalf("Unmarshal() error = %v, want nil", err)
	}

	got, err = Marshal([]byte("abc"), opts...)
	if err != nil {
		t.Fatalf("Marshal() error = %v, want nil", err)
	}
	want = []byte{0xA1, 0x07, 0x04, 0x02, 'a', 'b', 0x04, 0x01, 'c'}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
}

func TestRequireZeroUnusedBits(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		b       []byte
		want    asn1.BitString
		wantErr bool
	}{
		"Zero":        {[]byte{0x03, 0x02, 0x04, 0xF0}, asn1.BitString{Bytes: []byte{0xF0}, BitLength: 4}, false},
		"NoUnused":    {[]byte{0x03, 0x02, 0x00, 0xFF}, asn1.BitString{Bytes: []byte{0xFF}, BitLength: 8}, false},
		"NonZero":     {[]byte{0x03, 0x02, 0x04, 0xF1}, asn1.BitString{}, true},
		"Constructed": {[]byte{0x23, 0x80, 0x03, 0x02, 0x00, 0xFF, 0x03, 0x02, 0x04, 0xF8, 0x00, 0x00}, asn1.BitString{}, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Without the option, the decoder clears the unused bits.
			var got asn1.BitString
			if err := Unmarshal(tt.b, &got); err != nil {
				t.Fatalf("Unmarshal() error = %v, want nil", err)
			}
			if b := got.Bytes[len(got.Bytes)-1]; b&(1<<((8-got.BitLength%8)%8)-1) != 0 {
				t.Errorf("Unmarshal() = % X, want zero unused bits", got.Bytes)
			}
			got = asn1.BitString{}
			err := Unmarshal(tt.b, &got, RequireZeroUnusedBits(true))
			if (err != nil) != tt.wantErr {
				t.Fatalf("Unmarshal(RequireZeroUnusedBits) error = %v, want error %t", err, tt.wantErr)
			}
			if !tt.wantErr && (got.BitLength != tt.want.BitLength || !bytes.Equal(got.Bytes, tt.want.Bytes)) {
				t.Errorf("Unmarshal(RequireZeroUnusedBits) = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRequireNormalizedReals(t *testing.T) {
	t.Parallel()
	decimal := func(s string) []byte { return append([]byte{0x09, byte(1 + len(s)), 0x03}, s...) }
	tests := map[string]struct {
		b       []byte
		wantErr bool
	}{
		"Binary":            {[]byte{0x09, 0x03, 0x80, 0x00, 0x01}, false},
		"Base8":             {[]byte{0x09, 0x03, 0x90, 0x00, 0x01}, true},
		"Base16":            {[]byte{0x09, 0x03, 0xA0, 0x00, 0x01}, true},
		"ScalingFactor":     {[]byte{0x09, 0x03, 0x84, 0xFF, 0x01}, true},
		"EvenMantissa":      {[]byte{0x09, 0x03, 0x80, 0xFF, 0x02}, true},
		"LeadingZero":       {[]byte{0x09, 0x04, 0x80, 0x00, 0x00, 0x01}, true},
		"LongExponentForm":  {[]byte{0x09, 0x04, 0x83, 0x01, 0x00, 0x01}, false},
		"Decimal":           {decimal("15.E-1"), false},
		"DecimalNegative":   {decimal("-15.E-1"), false},
		"DecimalZeroExp":    {decimal("1.E+0"), false},
		"NR1":               {append([]byte{0x09, 0x02, 0x01}, '1'), true},
		"NR2":               {append([]byte{0x09, 0x04, 0x02}, "1.5"...), true},
		"FractionDigits":    {decimal("1.5E+0"), true},
		"TrailingZero":      {decimal("10.E-1"), true},
		"LeadingZeroDigit":  {decimal("01.E+0"), true},
		"PlusSign":          {decimal("+1.E+0"), true},
		"PlusExponent":      {decimal("1.E+1"), true},
		"ExponentZeroDigit": {decimal("1.E01"), true},
		"Space":             {decimal(" 1.E+0"), true},
		"Comma":             {decimal("1,E+0"), true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var f float64
			if err := Unmarshal(tt.b, &f); err != nil {
				t.Fatalf("Unmarshal() error = %v, want nil", err)
			}
			err := Unmarshal(tt.b, &f, RequireNormalizedReals(true))
			if (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal(float64) error = %v, want error %t", err, tt.wantErr)
			}
			var x *big.Float
			err = Unmarshal(tt.b, &x, RequireNormalizedReals(true))
			if (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal(*big.Float) error = %v, want error %t", err, tt.wantErr)
			}
		})
	}
}

func TestRequireNormalizedReals_RoundTrip(t *testing.T) {
	t.Parallel()
	opts := []asn1.Option{RequireNormalizedReals(true)}
	for _, f := range []float64{1, 1.5, -0.1, 1e300, 5e-324, math.Inf(1), math.Copysign(0, -1), 0} {
		b, err := Marshal(f)
		if err != nil {
			t.Fatalf("Marshal(%v) error = %v, want nil", f, err)
		}
		var got float64
		if err = Unmarshal(b, &got, opts...); err != nil {
			t.Errorf("Unmarshal(% X) error = %v, want nil", b, err)
		}
		x := new(big.Float).SetFloat64(f)
		if math.IsInf(f, 0) {
			x.SetInf(false)
		}
		if b, err = Marshal(x); err != nil {
			t.Fatalf("Marshal(%v) error = %v, want nil", x, err)
		}
		var gotX *big.Float
		if err = Unmarshal(b, &gotX, opts...); err != nil {
			t.Errorf("Unmarshal(% X) error = %v, want nil", b, err)
		}
	}
}

func TestUnmarshal_RealExponentOctets(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		b                      []byte
		wantErr, wantErrStrict bool
	}{
		// A 2-octet exponent with the value 1: BER permits it, DER and CER do not.
		"NonMinimalShortForm": {[]byte{0x09, 0x04, 0x81, 0x00, 0x01, 0x01}, false, true},
		// The long form requires the fewest octets also in BER.
		"NonMinimalLongForm": {[]byte{0x09, 0x05, 0x83, 0x02, 0x00, 0x01, 0x01}, true, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var f float64
			if err := Unmarshal(tt.b, &f); (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal() error = %v, want error %t", err, tt.wantErr)
			}
			if err := Unmarshal(tt.b, &f, RequireNormalizedReals(true)); (err != nil) != tt.wantErrStrict {
				t.Errorf("Unmarshal(RequireNormalizedReals) error = %v, want error %t", err, tt.wantErrStrict)
			}
		})
	}
}

func TestRawValue_Options(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		raw              RawValue
		wantDER, wantCER bool // want an error
	}{
		"Minimal":          {RawValue{0x04, 0x01, 0xAA}, false, false},
		"NotMinimal":       {RawValue{0x04, 0x81, 0x01, 0xAA}, true, true},
		"Definite":         {RawValue{0x30, 0x02, 0x05, 0x00}, false, true},
		"Indefinite":       {RawValue{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}, true, false},
		"NestedIndefinite": {RawValue{0x30, 0x80, 0x30, 0x80, 0x00, 0x00, 0x00, 0x00}, true, false},
	}
	type value struct{ R RawValue }
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, d := range []struct {
				name    string
				opt     asn1.Option
				wantErr bool
			}{{"DER", DER, tt.wantDER}, {"CER", CER, tt.wantCER}} {
				_, err := Marshal(value{tt.raw}, d.opt)
				if (err != nil) != d.wantErr {
					t.Errorf("Marshal(%s) error = %v, want error %t", d.name, err, d.wantErr)
				}
				var got RawValue
				err = Unmarshal(tt.raw, &got, d.opt)
				if (err != nil) != d.wantErr {
					t.Errorf("Unmarshal(%s) error = %v, want error %t", d.name, err, d.wantErr)
				}
			}
		})
	}
}

func TestGetOption_Allocs(t *testing.T) { //nolint:paralleltest // Parallel tests change the allocation counts.
	o := options.New(WithSegmentSize(1000), WithTrueByte(0xFF), RequireSortedSetOf(true))
	var size int
	var tb byte
	var sorted bool
	n := testing.AllocsPerRun(100, func() {
		size, _ = asn1.GetOption(o, WithSegmentSize)
		tb, _ = asn1.GetOption(o, WithTrueByte)
		sorted, _ = asn1.GetOption(o, RequireSortedSetOf)
	})
	if n != 0 {
		t.Errorf("GetOption() allocations = %v, want 0", n)
	}
	if size != 1000 || tb != 0xFF || !sorted {
		t.Errorf("GetOption() = %d, %#x, %t, want 1000, 0xff, true", size, tb, sorted)
	}
}
