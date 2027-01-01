package ber_test

import (
	"bytes"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// Encodings that BER permits, but DER and CER do not. Each case needs one of the
// options of DER and CER.
func TestDER_CER(t *testing.T) {
	t.Parallel()
	named := asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinBitString, NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}}})
	for name, tc := range map[string]struct {
		data []byte
		dst  any
		opts []asn1.Option
	}{
		"Boolean":         {data: []byte{0x01, 0x01, 0x01}, dst: new(bool)},
		"Length":          {data: []byte{0x04, 0x81, 0x01, 0xAA}, dst: new([]byte)},
		"UnusedBits":      {data: []byte{0x03, 0x02, 0x04, 0xF1}, dst: new(asn1.BitString)},
		"NamedBits":       {data: []byte{0x03, 0x02, 0x06, 0x80}, dst: new(asn1.BitString), opts: []asn1.Option{named}},
		"Real":            {data: []byte{0x09, 0x03, 0x80, 0x00, 0x02}, dst: new(float64)},
		"GeneralizedTime": {data: timeData("20240102030405+0100", 0x18), dst: new(asn1.GeneralizedTime)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := ber.Unmarshal(tc.data, tc.dst, tc.opts...); err != nil {
				t.Errorf("Unmarshal() error = %v", err)
			}
			for name, opt := range map[string]asn1.Option{"DER": ber.DER, "CER": ber.CER} {
				if err := ber.Unmarshal(tc.data, tc.dst, append(slices.Clip(tc.opts), opt)...); err == nil {
					t.Errorf("Unmarshal(%s) succeeded, want error", name)
				}
			}
		})
	}
}

func TestWithTrueByte(t *testing.T) {
	t.Parallel()
	strict := []asn1.Option{ber.WithTrueByte(0x01)}
	testCodec(t, map[string]testCase[bool]{
		"True":  {val: true, data: []byte{0x01, 0x01, 0x01}, opts: strict},
		"False": {val: false, data: []byte{0x01, 0x01, 0x00}, opts: strict},
		"Reset": {val: true, data: []byte{0x01, 0x01, 0xFF}, opts: []asn1.Option{ber.WithTrueByte(0x01), ber.WithTrueByte(0)}},
	})
	testDecode(t, map[string]testCase[bool]{
		"Other": {data: []byte{0x01, 0x01, 0xFF}, opts: strict, wantErr: new(*ber.SyntaxError)},
	})
}

func TestRequirePrimitiveStrings(t *testing.T) {
	t.Parallel()
	primitive := []asn1.Option{ber.RequirePrimitiveStrings(true)}
	constructed := []byte{0x24, 0x80, 0x04, 0x01, 'a', 0x00, 0x00}
	testCodec(t, map[string]testCase[[]byte]{
		"Long":                {val: bytes.Repeat([]byte{'a'}, 2000), data: octetString(2000), opts: primitive},
		"ReplacesSegmentSize": {val: []byte("aaa"), data: octetString(3), opts: []asn1.Option{ber.WithSegmentSize(2), ber.RequirePrimitiveStrings(true)}},
	})
	testDecode(t, map[string]testCase[[]byte]{
		"Constructed": {data: constructed, opts: primitive, wantErr: new(*ber.SyntaxError)},
		"False":       {val: []byte("a"), data: constructed, opts: []asn1.Option{ber.RequirePrimitiveStrings(true), ber.RequirePrimitiveStrings(false)}},
	})
}

func TestWithSegmentSize(t *testing.T) {
	t.Parallel()
	begin, end := []byte{0x24, 0x80}, []byte{0x00, 0x00}
	for name, tt := range map[string]struct {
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
	} {
		t.Run("Unmarshal/"+name, func(t *testing.T) {
			t.Parallel()
			var got []byte
			if err := ber.Unmarshal(tt.b, &got, ber.WithSegmentSize(1000)); (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal() error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}

	bs := asn1.BitString{Bytes: append(bytes.Repeat([]byte{0xFF}, 1999), 0xF8), BitLength: 2000*8 - 3}
	longBits := slices.Concat(
		[]byte{0x23, 0x80},
		[]byte{0x03, 0x82, 0x03, 0xE8, 0x00}, bytes.Repeat([]byte{0xFF}, 999),
		[]byte{0x03, 0x82, 0x03, 0xE8, 0x00}, bytes.Repeat([]byte{0xFF}, 999),
		[]byte{0x03, 0x03, 0x03, 0xFF, 0xF8},
		[]byte{0x00, 0x00},
	)
	smallBS := asn1.BitString{Bytes: []byte{0xAB, 0xC0}, BitLength: 10}
	indef1000 := []asn1.Option{ber.WithSegmentSize(1000), tlv.RequireIndefiniteLength(true)}
	size2 := []asn1.Option{ber.WithSegmentSize(2)}
	implicit2 := []asn1.Option{ber.WithSegmentSize(2), asn1.Implicit(asn1.ClassContextSpecific | 1)}
	testCodec(t, map[string]testCase[any]{
		"Short":               {val: bytes.Repeat([]byte{'a'}, 1000), data: octetString(1000), opts: indef1000},
		"OctetString":         {val: bytes.Repeat([]byte{'a'}, 2001), data: slices.Concat(begin, octetString(1000), octetString(1000), octetString(1), end), opts: indef1000},
		"UTF8String":          {val: string(bytes.Repeat([]byte{'a'}, 1500)), data: slices.Concat([]byte{0x2C, 0x80}, octetString(1000), octetString(500), end), opts: indef1000},
		"BitString":           {val: bs, data: longBits, opts: indef1000},
		"Definite":            {val: smallBS, data: []byte{0x23, 0x08, 0x03, 0x02, 0x00, 0xAB, 0x03, 0x02, 0x06, 0xC0}, opts: size2},
		"ImplicitBitString":   {val: smallBS, data: []byte{0xA1, 0x08, 0x03, 0x02, 0x00, 0xAB, 0x03, 0x02, 0x06, 0xC0}, opts: implicit2},
		"ImplicitOctetString": {val: []byte("abc"), data: []byte{0xA1, 0x07, 0x04, 0x02, 'a', 'b', 0x04, 0x01, 'c'}, opts: implicit2},
		"ReplacesPrimitive":   {val: []byte("abc"), data: []byte{0x24, 0x07, 0x04, 0x02, 'a', 'b', 0x04, 0x01, 'c'}, opts: []asn1.Option{ber.RequirePrimitiveStrings(true), ber.WithSegmentSize(2)}},
		"Zero":                {val: []byte("aaa"), data: octetString(3), opts: []asn1.Option{ber.WithSegmentSize(2), ber.WithSegmentSize(0)}},
	})
}

func TestRequireCanonicalTimes(t *testing.T) {
	t.Parallel()
	opts := []asn1.Option{ber.RequireCanonicalTimes(true)}
	tm := time.Date(2024, 1, 2, 3, 4, 5, 500_000_000, time.FixedZone("", 3600))
	testEncode(t, map[string]testCase[any]{
		"GeneralizedTime": {val: asn1.GeneralizedTime(tm), data: timeData("20240102020405.5Z", 0x18), opts: opts},
		"UTCTime":         {val: asn1.UTCTime(tm.Truncate(time.Second)), data: timeData("240102020405Z", 0x17), opts: opts},
		"Time":            {val: asn1.Time(tm), data: timeData("2024-01-02T03:04:05.5+01", 0x0E), opts: opts},
		"LocalTime":       {val: asn1.GeneralizedTime(time.Date(2024, 1, 2, 3, 4, 5, 0, asn1.LocalTime)), opts: opts, wantErr: new(*ber.EncodeError)},
	})

	for name, tt := range map[string]struct {
		data    []byte
		dst     any
		wantErr bool
	}{
		"GeneralizedTime":              {timeData("20240102020405Z", 0x18), new(asn1.GeneralizedTime), false},
		"GeneralizedTimeFraction":      {timeData("20240102020405.5Z", 0x18), new(asn1.GeneralizedTime), false},
		"GeneralizedTimeOffset":        {timeData("20240102030405+0100", 0x18), new(asn1.GeneralizedTime), true},
		"GeneralizedTimeLocal":         {timeData("20240102030405", 0x18), new(asn1.GeneralizedTime), true},
		"GeneralizedTimeMinutes":       {timeData("202401020204Z", 0x18), new(asn1.GeneralizedTime), true},
		"GeneralizedTimeTrailingZero":  {timeData("20240102020405.50Z", 0x18), new(asn1.GeneralizedTime), true},
		"GeneralizedTimeZeroFraction":  {timeData("20240102020405.0Z", 0x18), new(asn1.GeneralizedTime), true},
		"GeneralizedTimeComma":         {timeData("20240102020405,5Z", 0x18), new(asn1.GeneralizedTime), true},
		"UTCTime":                      {timeData("240102020405Z", 0x17), new(asn1.UTCTime), false},
		"UTCTimeOffset":                {timeData("240102030405+0100", 0x17), new(asn1.UTCTime), true},
		"UTCTimeMinutes":               {timeData("2401020204Z", 0x17), new(asn1.UTCTime), true},
		"Time":                         {timeData("2024-01-02T03:04:05.5+01", 0x0E), new(asn1.Time), false},
		"TimeLocal":                    {timeData("2024-01-02T03:04:05", 0x0E), new(asn1.Time), false},
		"TimeOffsetMinutes":            {timeData("2024-01-02T03:04:05+01:30", 0x0E), new(asn1.Time), false},
		"TimeOffsetZeroMinutes":        {timeData("2024-01-02T03:04:05+01:00", 0x0E), new(asn1.Time), true},
		"TimeComma":                    {timeData("2024-01-02T03:04:05,5Z", 0x0E), new(asn1.Time), true},
		"Date":                         {timeData("20240102", 0x1F, 0x1F), new(asn1.Date), false},
		"Duration":                     {timeData("T1H2M3.5S", 0x1F, 0x22), new(asn1.Duration), false},
		"DurationComma":                {timeData("T1,5S", 0x1F, 0x22), new(asn1.Duration), true},
		"DurationZero":                 {timeData("T0S", 0x1F, 0x22), new(asn1.Duration), false},
		"DurationLeadingZeroComponent": {timeData("T0H5M", 0x1F, 0x22), new(asn1.Duration), true},
		"DurationMiddleZeroComponent":  {timeData("T1H0M5S", 0x1F, 0x22), new(asn1.Duration), true},
		"DurationLastZeroComponent":    {timeData("T1H0M", 0x1F, 0x22), new(asn1.Duration), false},
	} {
		t.Run("Decode/"+name, func(t *testing.T) {
			t.Parallel()
			if err := ber.Unmarshal(tt.data, tt.dst); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if err := ber.Unmarshal(tt.data, tt.dst, opts...); errors.As(err, new(*ber.SyntaxError)) != tt.wantErr {
				t.Errorf("Unmarshal(RequireCanonicalTimes) error = %v, want SyntaxError: %t", err, tt.wantErr)
			}
		})
	}
}

func TestRequireSortedSetOf(t *testing.T) {
	t.Parallel()
	set := asn1.SetOf[string]{"b", "aa", "c"}
	got, err := ber.Marshal(set, ber.RequireSortedSetOf(true))
	want := []byte{0x31, 0x0A, 0x0C, 0x01, 'b', 0x0C, 0x01, 'c', 0x0C, 0x02, 'a', 'a'}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Marshal() = (% X, %v), want % X", got, err, want)
	}
	if !slices.Equal(set, asn1.SetOf[string]{"b", "aa", "c"}) {
		t.Errorf("Marshal() mutated input to %q", set)
	}
}

func TestOptionsPropagation(t *testing.T) {
	t.Parallel()

	t.Run("CustomMarshalerAndUnmarshaler", func(t *testing.T) {
		t.Parallel()
		var gotMarshal, gotUnmarshal asn1.Options
		m := marshalerFunc(func(opts asn1.Options) (tlv.Header, ber.DataValue, error) {
			gotMarshal = opts
			return tlv.Header{Tag: asn1.TagNull}, ber.DataValueFunc(writeEmpty), nil
		})
		u := unmarshalerFunc(func(d *tlv.Decoder) error {
			gotUnmarshal = d.Options()
			_, _, err := d.ReadHeader()
			return err
		})
		opts := []asn1.Option{ber.RequireCanonicalTimes(true), asn1.WithSchema(&asn1.Schema{Builtin: asn1.BuiltinNull}), asn1.Implicit(asn1.ClassContextSpecific | 1)}
		b, err := ber.Marshal(m, opts...)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		if v, _ := asn1.GetOption(gotMarshal, ber.RequireCanonicalTimes); !v {
			t.Error("MarshalBER() did not receive RequireCanonicalTimes")
		}
		if err = ber.Unmarshal(b, &u, opts...); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if v, _ := asn1.GetOption(gotUnmarshal, ber.RequireCanonicalTimes); !v {
			t.Error("UnmarshalBER() did not receive RequireCanonicalTimes")
		}
	})

	t.Run("TLVOptions", func(t *testing.T) {
		t.Parallel()
		got, err := ber.Marshal(struct{ A int }{5}, tlv.RequireIndefiniteLength(true))
		if want := []byte{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00}; err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want % X", got, err, want)
		}
		if err = ber.Unmarshal(got, new(struct{ A int }), tlv.RequireDefiniteLength(true)); err == nil {
			t.Error("Unmarshal(RequireDefiniteLength) succeeded, want error")
		}
	})

	t.Run("MarshalEncodeScoped", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		e := tlv.NewEncoder(&buf, tlv.RequireMinimalLength(true))
		if err := ber.MarshalEncode(e, struct{ A bool }{true}, tlv.RequireIndefiniteLength(true), ber.WithTrueByte(0x01)); err != nil {
			t.Fatal(err)
		}
		if err := ber.MarshalEncode(e, struct{ A bool }{true}); err != nil {
			t.Fatal(err)
		}
		want := []byte{0x30, 0x80, 0x01, 0x01, 0x01, 0x00, 0x00, 0x30, 0x03, 0x01, 0x01, 0xFF}
		if !bytes.Equal(buf.Bytes(), want) {
			t.Errorf("MarshalEncode() wrote % X, want % X", buf.Bytes(), want)
		}
		if v, ok := asn1.GetOption(e.Options(), tlv.RequireMinimalLength); !v || !ok {
			t.Errorf("RequireMinimalLength = (%t, %t), want (true, true)", v, ok)
		}
		if _, ok := asn1.GetOption(e.Options(), tlv.RequireIndefiniteLength); ok {
			t.Error("RequireIndefiniteLength leaked onto encoder")
		}
	})

	t.Run("UnmarshalDecodeScoped", func(t *testing.T) {
		t.Parallel()
		d := tlv.NewDecoder(bytes.NewReader([]byte{0x01, 0x01, 0x05, 0x01, 0x01, 0x05}))
		var v bool
		if err := ber.UnmarshalDecode(d, &v, ber.WithTrueByte(0xFF)); err == nil {
			t.Error("UnmarshalDecode(WithTrueByte) succeeded, want error")
		}
		if _, ok := asn1.GetOption(d.Options(), ber.WithTrueByte); ok {
			t.Error("WithTrueByte leaked onto decoder")
		}
		if err := ber.UnmarshalDecode(d, &v); err != nil || !v {
			t.Errorf("second UnmarshalDecode() = (%t, %v), want (true, nil)", v, err)
		}
	})
}

func TestRequireCanonicalBitStrings(t *testing.T) {
	t.Parallel()
	opts := []asn1.Option{ber.RequireCanonicalBitStrings(true)}
	testCodec(t, map[string]testCase[asn1.BitString]{
		"UnusedBits": {val: asn1.BitString{Bytes: []byte{0xF0}, BitLength: 4}, data: []byte{0x03, 0x02, 0x04, 0xF0}, opts: opts},
		// Trailing zero bits are significant without NamedNumbers.
		"TrailingZeros": {val: asn1.BitString{Bytes: []byte{0x80}, BitLength: 8}, data: []byte{0x03, 0x02, 0x00, 0x80}, opts: opts},
	})
	testDecode(t, map[string]testCase[asn1.BitString]{
		"NonZeroUnusedBits":            {data: []byte{0x03, 0x02, 0x04, 0xF1}, opts: opts, wantErr: new(*ber.SyntaxError)},
		"ConstructedNonZeroUnusedBits": {data: []byte{0x23, 0x80, 0x03, 0x02, 0x00, 0xFF, 0x03, 0x02, 0x04, 0xF8, 0x00, 0x00}, opts: opts, wantErr: new(*ber.SyntaxError)},
	})

	opts = append(opts, asn1.WithSchema(&asn1.Schema{
		Builtin:      asn1.BuiltinBitString,
		NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 1}, {Name: "c", Value: 2}},
	}))
	testCodec(t, map[string]testCase[any]{
		"Uint":      {val: uint16(0b101), data: []byte{0x03, 0x02, 0x05, 0xA0}, opts: opts},
		"UintEmpty": {val: uint16(0), data: []byte{0x03, 0x01, 0x00}, opts: opts},
	})
	testEncode(t, map[string]testCase[any]{
		"NamedBits":      {val: asn1.BitString{Bytes: []byte{0xA0, 0x00}, BitLength: 16}, data: []byte{0x03, 0x02, 0x05, 0xA0}, opts: opts},
		"NamedBitsEmpty": {val: asn1.BitString{Bytes: []byte{0x00}, BitLength: 8}, data: []byte{0x03, 0x01, 0x00}, opts: opts},
	})
	testDecode(t, map[string]testCase[any]{
		"NamedBits":             {val: asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3}, data: []byte{0x03, 0x02, 0x05, 0xA0}, opts: opts},
		"NamedBitsTrailingZero": {val: asn1.BitString{}, data: []byte{0x03, 0x02, 0x04, 0xA0}, opts: opts, wantErr: new(*ber.SyntaxError)},
		"NamedBitsOneZero":      {val: asn1.BitString{}, data: []byte{0x03, 0x02, 0x07, 0x00}, opts: opts, wantErr: new(*ber.SyntaxError)},
		"UintTrailingZero":      {val: uint16(0), data: []byte{0x03, 0x02, 0x04, 0xA0}, opts: opts, wantErr: new(*ber.SyntaxError)},
		"UintNonZeroUnusedBits": {val: uint16(0), data: []byte{0x03, 0x02, 0x05, 0xA1}, opts: opts, wantErr: new(*ber.SyntaxError)},
	})
}

func TestRequireNormalizedReals(t *testing.T) {
	t.Parallel()
	decimal := func(s string) []byte { return append([]byte{0x09, byte(1 + len(s)), 0x03}, s...) }
	for name, tt := range map[string]struct {
		b       []byte
		wantErr bool
	}{
		"Binary":             {[]byte{0x09, 0x03, 0x80, 0x00, 0x01}, false},
		"Base8":              {[]byte{0x09, 0x03, 0x90, 0x00, 0x01}, true},
		"Base16":             {[]byte{0x09, 0x03, 0xA0, 0x00, 0x01}, true},
		"ScalingFactor":      {[]byte{0x09, 0x03, 0x84, 0xFF, 0x01}, true},
		"EvenMantissa":       {[]byte{0x09, 0x03, 0x80, 0xFF, 0x02}, true},
		"LeadingZero":        {[]byte{0x09, 0x04, 0x80, 0x00, 0x00, 0x01}, true},
		"LongExponentForm":   {[]byte{0x09, 0x04, 0x83, 0x01, 0x00, 0x01}, false},
		"NonMinimalShortExp": {[]byte{0x09, 0x04, 0x81, 0x00, 0x01, 0x01}, true},
		"Decimal":            {decimal("15.E-1"), false},
		"DecimalNegative":    {decimal("-15.E-1"), false},
		"DecimalZeroExp":     {decimal("1.E+0"), false},
		"NR1":                {append([]byte{0x09, 0x02, 0x01}, '1'), true},
		"NR2":                {append([]byte{0x09, 0x04, 0x02}, "1.5"...), true},
		"FractionDigits":     {decimal("1.5E+0"), true},
		"TrailingZero":       {decimal("10.E-1"), true},
		"LeadingZeroDigit":   {decimal("01.E+0"), true},
		"PlusSign":           {decimal("+1.E+0"), true},
		"PlusExponent":       {decimal("1.E+1"), true},
		"ExponentZeroDigit":  {decimal("1.E01"), true},
		"Space":              {decimal(" 1.E+0"), true},
		"Comma":              {decimal("1,E+0"), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, dst := range []any{new(float64), new(*big.Float)} {
				if err := ber.Unmarshal(tt.b, dst); err != nil {
					t.Fatalf("Unmarshal(%T) error = %v", dst, err)
				}
				if err := ber.Unmarshal(tt.b, dst, ber.RequireNormalizedReals(true)); errors.As(err, new(*ber.SyntaxError)) != tt.wantErr {
					t.Errorf("Unmarshal(%T, RequireNormalizedReals) error = %v, want SyntaxError: %t", dst, err, tt.wantErr)
				}
			}
		})
	}
}

func TestRawValue_Options(t *testing.T) {
	t.Parallel()
	type value struct{ R ber.RawValue }
	for name, tt := range map[string]struct {
		raw              ber.RawValue
		wantDER, wantCER bool
	}{
		"Minimal":          {ber.RawValue{0x04, 0x01, 0xAA}, false, false},
		"NotMinimal":       {ber.RawValue{0x04, 0x81, 0x01, 0xAA}, true, true},
		"Definite":         {ber.RawValue{0x30, 0x02, 0x05, 0x00}, false, true},
		"Indefinite":       {ber.RawValue{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}, true, false},
		"NestedIndefinite": {ber.RawValue{0x30, 0x80, 0x30, 0x80, 0x00, 0x00, 0x00, 0x00}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, d := range []struct {
				name    string
				opt     asn1.Option
				wantErr bool
			}{{"DER", ber.DER, tt.wantDER}, {"CER", ber.CER, tt.wantCER}} {
				if _, err := ber.Marshal(value{tt.raw}, d.opt); (err != nil) != d.wantErr {
					t.Errorf("Marshal(%s) error = %v, wantErr %t", d.name, err, d.wantErr)
				}
				var got ber.RawValue
				if err := ber.Unmarshal(tt.raw, &got, d.opt); (err != nil) != d.wantErr {
					t.Errorf("Unmarshal(%s) error = %v, wantErr %t", d.name, err, d.wantErr)
				}
			}
		})
	}
}

func TestWithSetOrder_Invalid(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("WithSetOrder(invalid) did not panic")
		}
	}()
	ber.WithSetOrder(ber.SetOrderCER + 1)
}
