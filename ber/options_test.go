package ber_test

import (
	"bytes"
	"io"
	"math"
	"math/big"
	"slices"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

func TestWithTrueByte(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		opts []asn1.Option
		want byte
	}{
		"Default": {nil, 0xFF},
		"0x01":    {[]asn1.Option{ber.WithTrueByte(0x01)}, 0x01},
		"Reset":   {[]asn1.Option{ber.WithTrueByte(0x01), ber.WithTrueByte(0)}, 0xFF},
	} {
		t.Run("Marshal/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := ber.Marshal(true, tt.opts...); err != nil || !bytes.Equal(got, []byte{0x01, 0x01, tt.want}) {
				t.Errorf("Marshal() = (% X, %v), want 01 01 %02X", got, err, tt.want)
			}
		})
	}

	for name, tt := range map[string]struct {
		b       byte
		opts    []asn1.Option
		want    bool
		wantErr bool
	}{
		"Default":     {0x05, nil, true, false},
		"FalseStrict": {0x00, []asn1.Option{ber.WithTrueByte(0xFF)}, false, false},
		"TrueStrict":  {0xFF, []asn1.Option{ber.WithTrueByte(0xFF)}, true, false},
		"Invalid":     {0x01, []asn1.Option{ber.WithTrueByte(0xFF)}, false, true},
	} {
		t.Run("Unmarshal/"+name, func(t *testing.T) {
			t.Parallel()
			var got bool
			err := ber.Unmarshal([]byte{0x01, 0x01, tt.b}, &got, tt.opts...)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("Unmarshal() = (%t, %v), want (%t, err=%t)", got, err, tt.want, tt.wantErr)
			}
		})
	}

	t.Run("GetOption", func(t *testing.T) {
		t.Parallel()
		o := tlv.NewEncoder(io.Discard, ber.WithTrueByte(0xFF)).Options()
		if b, ok := asn1.GetOption(o, ber.WithTrueByte); b != 0xFF || !ok {
			t.Errorf("GetOption() = (%#x, %t), want (0xFF, true)", b, ok)
		}
		if b, ok := asn1.GetOption(asn1.Options{}, ber.WithTrueByte); b != 0 || ok {
			t.Errorf("GetOption(zero) = (%#x, %t), want (0, false)", b, ok)
		}
	})
}

func TestRequirePrimitiveStrings(t *testing.T) {
	t.Parallel()
	constructed := []byte{0x24, 0x80, 0x04, 0x01, 'a', 0x00, 0x00}
	var got []byte
	if err := ber.Unmarshal(constructed, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if err := ber.Unmarshal(constructed, &got, ber.RequirePrimitiveStrings(true)); err == nil {
		t.Error("Unmarshal(RequirePrimitiveStrings) succeeded, want error")
	}
	if err := ber.Unmarshal(constructed, &got, ber.RequirePrimitiveStrings(true), ber.WithSegmentSize(1000)); err == nil {
		t.Error("Unmarshal(WithSegmentSize) succeeded, want error")
	}
	if err := ber.Unmarshal(octetString(2000), &got, ber.RequirePrimitiveStrings(true)); err != nil {
		t.Errorf("Unmarshal(primitive) error = %v", err)
	}
}

func TestWithSegmentSize(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		opts         []asn1.Option
		size         int
		sizeOK       bool
		primitive    bool
		primitiveSet bool
	}{
		"Default":                 {nil, 0, false, false, false},
		"Size":                    {[]asn1.Option{ber.WithSegmentSize(1000)}, 1000, true, false, true},
		"Primitive":               {[]asn1.Option{ber.RequirePrimitiveStrings(true)}, 0, false, true, true},
		"PrimitiveReplaces":       {[]asn1.Option{ber.WithSegmentSize(1000), ber.RequirePrimitiveStrings(true)}, 0, false, true, true},
		"SizeReplaces":            {[]asn1.Option{ber.RequirePrimitiveStrings(true), ber.WithSegmentSize(1000)}, 1000, true, false, true},
		"PrimitiveFalse":          {[]asn1.Option{ber.RequirePrimitiveStrings(true), ber.RequirePrimitiveStrings(false)}, 0, false, false, true},
		"PrimitiveFalseKeepsSize": {[]asn1.Option{ber.WithSegmentSize(1000), ber.RequirePrimitiveStrings(false)}, 1000, true, false, true},
		"Zero":                    {[]asn1.Option{ber.WithSegmentSize(1000), ber.WithSegmentSize(0)}, 0, true, false, true},
	} {
		t.Run("GetOption/"+name, func(t *testing.T) {
			t.Parallel()
			o := tlv.NewEncoder(io.Discard, tt.opts...).Options()
			if size, ok := asn1.GetOption(o, ber.WithSegmentSize); size != tt.size || ok != tt.sizeOK {
				t.Errorf("WithSegmentSize = (%d, %t), want (%d, %t)", size, ok, tt.size, tt.sizeOK)
			}
			if v, ok := asn1.GetOption(o, ber.RequirePrimitiveStrings); v != tt.primitive || ok != tt.primitiveSet {
				t.Errorf("RequirePrimitiveStrings = (%t, %t), want (%t, %t)", v, ok, tt.primitive, tt.primitiveSet)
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
			ber.WithSegmentSize(n)
		}()
	}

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

	bs := asn1.BitString{Bytes: bytes.Repeat([]byte{0xFF}, 2000), BitLength: 2000*8 - 3}
	wantBits := slices.Concat(
		[]byte{0x23, 0x80},
		[]byte{0x03, 0x82, 0x03, 0xE8, 0x00}, bytes.Repeat([]byte{0xFF}, 999),
		[]byte{0x03, 0x82, 0x03, 0xE8, 0x00}, bytes.Repeat([]byte{0xFF}, 999),
		[]byte{0x03, 0x03, 0x03, 0xFF, 0xF8},
		[]byte{0x00, 0x00},
	)
	smallBS := asn1.BitString{Bytes: []byte{0xAB, 0xC0}, BitLength: 10}
	indef1000 := []asn1.Option{ber.WithSegmentSize(1000), tlv.RequireIndefiniteLength(true)}
	implicit2 := []asn1.Option{ber.WithSegmentSize(2), asn1.Implicit(asn1.ClassContextSpecific | 1)}

	for name, tt := range map[string]struct {
		val  any
		opts []asn1.Option
		want []byte
	}{
		"OctetString":      {bytes.Repeat([]byte{'a'}, 2001), indef1000, slices.Concat([]byte{0x24, 0x80}, octetString(1000), octetString(1000), octetString(1), []byte{0x00, 0x00})},
		"Short":            {bytes.Repeat([]byte{'a'}, 1000), indef1000, octetString(1000)},
		"UTF8String":       {string(bytes.Repeat([]byte{'a'}, 1500)), indef1000, slices.Concat([]byte{0x2C, 0x80}, octetString(1000), octetString(500), []byte{0x00, 0x00})},
		"BitString":        {bs, indef1000, wantBits},
		"SmallBitString":   {smallBS, []asn1.Option{ber.WithSegmentSize(2)}, []byte{0x23, 0x08, 0x03, 0x02, 0x00, 0xAB, 0x03, 0x02, 0x06, 0xC0}},
		"ImplicitBitStr":   {smallBS, implicit2, []byte{0xA1, 0x08, 0x03, 0x02, 0x00, 0xAB, 0x03, 0x02, 0x06, 0xC0}},
		"ImplicitOctetStr": {[]byte("abc"), implicit2, []byte{0xA1, 0x07, 0x04, 0x02, 'a', 'b', 0x04, 0x01, 'c'}},
	} {
		t.Run("Marshal/"+name, func(t *testing.T) {
			t.Parallel()
			got, err := ber.Marshal(tt.val, tt.opts...)
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Fatalf("Marshal() = (% X, %v), want % X", got, err, tt.want)
			}
			if err := ber.Unmarshal(got, reflectNew(tt.val), tt.opts...); err != nil {
				t.Errorf("Unmarshal() error = %v", err)
			}
		})
	}
}

func TestRequireCanonicalTimes(t *testing.T) {
	t.Parallel()
	tm := time.Date(2024, 1, 2, 3, 4, 5, 500_000_000, time.FixedZone("", 3600))
	for name, tt := range map[string]struct {
		val  any
		opts []asn1.Option
		want string
	}{
		"GeneralizedTime":    {asn1.GeneralizedTime(tm), nil, "20240102030405.5+0100"},
		"GeneralizedTimeUTC": {asn1.GeneralizedTime(tm), []asn1.Option{ber.RequireCanonicalTimes(true)}, "20240102020405.5Z"},
		"UTCTime":            {asn1.UTCTime(tm.Truncate(time.Second)), nil, "240102030405+0100"},
		"UTCTimeUTC":         {asn1.UTCTime(tm.Truncate(time.Second)), []asn1.Option{ber.RequireCanonicalTimes(true)}, "240102020405Z"},
		"Time":               {asn1.Time(tm), nil, "2024-01-02T03:04:05.5+01"},
	} {
		t.Run("Marshal/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := ber.Marshal(tt.val, tt.opts...); err != nil || string(got[2:]) != tt.want {
				t.Errorf("Marshal() = (%q, %v), want %q", got[2:], err, tt.want)
			}
		})
	}
	t.Run("Marshal/LocalRejected", func(t *testing.T) {
		t.Parallel()
		local := asn1.GeneralizedTime(time.Date(2024, 1, 2, 3, 4, 5, 0, asn1.LocalTime))
		if _, err := ber.Marshal(local, ber.RequireCanonicalTimes(true)); err == nil {
			t.Error("Marshal(local) succeeded, want error")
		}
	})

	for name, tt := range map[string]struct {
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
		"GeneralizedTimeZeroFraction":  {asn1.TagGeneralizedTime, "20240102020405.0Z", true},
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
	} {
		t.Run("Unmarshal/"+name, func(t *testing.T) {
			t.Parallel()
			hdr := []byte{byte(tt.tag.Number())}
			if tt.tag.Number() >= 31 {
				hdr = []byte{0x1F, byte(tt.tag.Number())}
			}
			b := timeData(tt.s, hdr...)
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
			if err := ber.Unmarshal(b, got); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if err := ber.Unmarshal(b, got, ber.RequireCanonicalTimes(true)); (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal(RequireCanonicalTimes) error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}

	tmNeg := time.Date(2024, 1, 2, 3, 4, 5, 500_000_000, time.FixedZone("", -5*3600))
	for name, v := range map[string]any{
		"UTCTime":         asn1.UTCTime(tmNeg.Truncate(time.Second)),
		"GeneralizedTime": asn1.GeneralizedTime(tmNeg),
		"Time":            asn1.Time(tmNeg),
		"Date":            asn1.Date(time.Date(2024, 1, 2, 0, 0, 0, 0, asn1.LocalTime)),
		"TimeOfDay":       asn1.TimeOfDay(time.Date(1, 1, 1, 3, 4, 5, 0, asn1.LocalTime)),
		"DateTime":        asn1.DateTime(time.Date(2024, 1, 2, 3, 4, 5, 0, asn1.LocalTime)),
		"Duration":        asn1.Duration(time.Hour + 1500*time.Millisecond),
	} {
		t.Run("RoundTrip/"+name, func(t *testing.T) {
			t.Parallel()
			b, err := ber.Marshal(v, ber.RequireCanonicalTimes(true))
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if err = ber.Unmarshal(b, reflectNew(v), ber.RequireCanonicalTimes(true)); err != nil {
				t.Errorf("Unmarshal(% X) error = %v", b, err)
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
	for name, tt := range map[string]struct {
		b       []byte
		want    asn1.BitString
		wantErr bool
	}{
		"Zero":        {[]byte{0x03, 0x02, 0x04, 0xF0}, asn1.BitString{Bytes: []byte{0xF0}, BitLength: 4}, false},
		"NoUnused":    {[]byte{0x03, 0x02, 0x00, 0xFF}, asn1.BitString{Bytes: []byte{0xFF}, BitLength: 8}, false},
		"NonZero":     {[]byte{0x03, 0x02, 0x04, 0xF1}, asn1.BitString{}, true},
		"Constructed": {[]byte{0x23, 0x80, 0x03, 0x02, 0x00, 0xFF, 0x03, 0x02, 0x04, 0xF8, 0x00, 0x00}, asn1.BitString{}, true},
	} {
		t.Run("UnusedBits/"+name, func(t *testing.T) {
			t.Parallel()
			var got asn1.BitString
			if err := ber.Unmarshal(tt.b, &got); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if b := got.Bytes[len(got.Bytes)-1]; b&(1<<((8-got.BitLength%8)%8)-1) != 0 {
				t.Errorf("Unmarshal() left non-zero unused bits: % X", got.Bytes)
			}
			got = asn1.BitString{}
			err := ber.Unmarshal(tt.b, &got, ber.RequireCanonicalBitStrings(true))
			if (err != nil) != tt.wantErr {
				t.Fatalf("Unmarshal(RequireCanonicalBitStrings) error = %v, wantErr %t", err, tt.wantErr)
			}
			if !tt.wantErr && (got.BitLength != tt.want.BitLength || !bytes.Equal(got.Bytes, tt.want.Bytes)) {
				t.Errorf("got = %v, want %v", got, tt.want)
			}
		})
	}

	named := &asn1.Schema{
		Builtin:      asn1.BuiltinBitString,
		NamedNumbers: []asn1.NamedNumber{{Name: "a", Value: 0}, {Name: "b", Value: 1}, {Name: "c", Value: 2}},
	}
	namedOpt := asn1.WithSchema(named)

	for name, tt := range map[string]struct {
		val        any
		wantBER    []byte
		wantStrict []byte
	}{
		"BitString":      {asn1.BitString{Bytes: []byte{0xA0, 0x00}, BitLength: 16}, []byte{0x03, 0x03, 0x00, 0xA0, 0x00}, []byte{0x03, 0x02, 0x05, 0xA0}},
		"BitStringZeros": {asn1.BitString{Bytes: []byte{0x00}, BitLength: 8}, []byte{0x03, 0x02, 0x00, 0x00}, []byte{0x03, 0x01, 0x00}},
		"Uint16":         {uint16(0b101), []byte{0x03, 0x03, 0x00, 0xA0, 0x00}, []byte{0x03, 0x02, 0x05, 0xA0}},
		"Uint16Zero":     {uint16(0), []byte{0x03, 0x03, 0x00, 0x00, 0x00}, []byte{0x03, 0x01, 0x00}},
	} {
		t.Run("NamedBits/Marshal/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := ber.Marshal(tt.val, namedOpt); err != nil || !bytes.Equal(got, tt.wantBER) {
				t.Errorf("Marshal(BER) = (% X, %v), want % X", got, err, tt.wantBER)
			}
			if got, err := ber.Marshal(tt.val, namedOpt, ber.RequireCanonicalBitStrings(true)); err != nil || !bytes.Equal(got, tt.wantStrict) {
				t.Errorf("Marshal(canonical) = (% X, %v), want % X", got, err, tt.wantStrict)
			}
		})
	}

	// Trailing zero bits without NamedNumbers are kept even under RequireCanonicalBitStrings.
	t.Run("UnnamedBitsKept", func(t *testing.T) {
		t.Parallel()
		in := asn1.BitString{Bytes: []byte{0x80}, BitLength: 8}
		want := []byte{0x03, 0x02, 0x00, 0x80}
		if got, err := ber.Marshal(in, ber.RequireCanonicalBitStrings(true)); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Marshal() = (% X, %v), want % X", got, err, want)
		}
		var dst asn1.BitString
		if err := ber.Unmarshal(want, &dst, ber.RequireCanonicalBitStrings(true)); err != nil || dst.BitLength != 8 {
			t.Errorf("Unmarshal() = (%+v, %v), want BitLength 8", dst, err)
		}
	})

	for name, tt := range map[string]struct {
		b       []byte
		wantErr bool
	}{
		"Empty":        {[]byte{0x03, 0x01, 0x00}, false},
		"Canonical":    {[]byte{0x03, 0x02, 0x05, 0xA0}, false},
		"TrailingZero": {[]byte{0x03, 0x02, 0x04, 0xA0}, true},
		"AllZeroBit":   {[]byte{0x03, 0x02, 0x07, 0x00}, true},
		"NonZeroPad":   {[]byte{0x03, 0x02, 0x05, 0xA1}, true},
	} {
		t.Run("NamedBits/Unmarshal/"+name, func(t *testing.T) {
			t.Parallel()
			var bs asn1.BitString
			if err := ber.Unmarshal(tt.b, &bs, namedOpt); err != nil {
				t.Fatalf("Unmarshal(BER BitString) error = %v", err)
			}
			if err := ber.Unmarshal(tt.b, &bs, namedOpt, ber.RequireCanonicalBitStrings(true)); (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal(canonical BitString) error = %v, wantErr %t", err, tt.wantErr)
			}
			var u uint16
			if err := ber.Unmarshal(tt.b, &u, namedOpt); err != nil {
				t.Fatalf("Unmarshal(BER uint16) error = %v", err)
			}
			if err := ber.Unmarshal(tt.b, &u, namedOpt, ber.RequireCanonicalBitStrings(true)); (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal(canonical uint16) error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}

func TestRequireNormalizedReals(t *testing.T) {
	t.Parallel()
	decimal := func(s string) []byte { return append([]byte{0x09, byte(1 + len(s)), 0x03}, s...) }
	for name, tt := range map[string]struct {
		b             []byte
		wantBERErr    bool
		wantStrictErr bool
	}{
		"Binary":             {[]byte{0x09, 0x03, 0x80, 0x00, 0x01}, false, false},
		"Base8":              {[]byte{0x09, 0x03, 0x90, 0x00, 0x01}, false, true},
		"Base16":             {[]byte{0x09, 0x03, 0xA0, 0x00, 0x01}, false, true},
		"ScalingFactor":      {[]byte{0x09, 0x03, 0x84, 0xFF, 0x01}, false, true},
		"EvenMantissa":       {[]byte{0x09, 0x03, 0x80, 0xFF, 0x02}, false, true},
		"LeadingZero":        {[]byte{0x09, 0x04, 0x80, 0x00, 0x00, 0x01}, false, true},
		"LongExponentForm":   {[]byte{0x09, 0x04, 0x83, 0x01, 0x00, 0x01}, false, false},
		"NonMinimalShortExp": {[]byte{0x09, 0x04, 0x81, 0x00, 0x01, 0x01}, false, true},
		"NonMinimalLongExp":  {[]byte{0x09, 0x05, 0x83, 0x02, 0x00, 0x01, 0x01}, true, true},
		"Decimal":            {decimal("15.E-1"), false, false},
		"DecimalNegative":    {decimal("-15.E-1"), false, false},
		"DecimalZeroExp":     {decimal("1.E+0"), false, false},
		"NR1":                {append([]byte{0x09, 0x02, 0x01}, '1'), false, true},
		"NR2":                {append([]byte{0x09, 0x04, 0x02}, "1.5"...), false, true},
		"FractionDigits":     {decimal("1.5E+0"), false, true},
		"TrailingZero":       {decimal("10.E-1"), false, true},
		"LeadingZeroDigit":   {decimal("01.E+0"), false, true},
		"PlusSign":           {decimal("+1.E+0"), false, true},
		"PlusExponent":       {decimal("1.E+1"), false, true},
		"ExponentZeroDigit":  {decimal("1.E01"), false, true},
		"Space":              {decimal(" 1.E+0"), false, true},
		"Comma":              {decimal("1,E+0"), false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var f float64
			if err := ber.Unmarshal(tt.b, &f); (err != nil) != tt.wantBERErr {
				t.Fatalf("Unmarshal(BER) error = %v, wantErr %t", err, tt.wantBERErr)
			}
			if err := ber.Unmarshal(tt.b, &f, ber.RequireNormalizedReals(true)); (err != nil) != tt.wantStrictErr {
				t.Errorf("Unmarshal(float64, strict) error = %v, wantErr %t", err, tt.wantStrictErr)
			}
			var x *big.Float
			if err := ber.Unmarshal(tt.b, &x, ber.RequireNormalizedReals(true)); (err != nil) != tt.wantStrictErr {
				t.Errorf("Unmarshal(*big.Float, strict) error = %v, wantErr %t", err, tt.wantStrictErr)
			}
		})
	}

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		opts := []asn1.Option{ber.RequireNormalizedReals(true)}
		for _, f := range []float64{1, 1.5, -0.1, 1e300, 5e-324, math.Inf(1), math.Copysign(0, -1), 0} {
			b, err := ber.Marshal(f)
			if err != nil {
				t.Fatalf("Marshal(%v) error = %v", f, err)
			}
			if err = ber.Unmarshal(b, new(float64), opts...); err != nil {
				t.Errorf("Unmarshal(float64 %v) error = %v", f, err)
			}
			x := new(big.Float).SetFloat64(f)
			if math.IsInf(f, 0) {
				x.SetInf(false)
			}
			if b, err = ber.Marshal(x); err != nil {
				t.Fatalf("Marshal(%v) error = %v", x, err)
			}
			if err = ber.Unmarshal(b, new(*big.Float), opts...); err != nil {
				t.Errorf("Unmarshal(*big.Float %v) error = %v", f, err)
			}
		}
	})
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

func TestWithSetOrder(t *testing.T) {
	t.Parallel()
	if got, ok := asn1.GetOption(asn1.Options{}, ber.WithSetOrder); got != ber.SetOrderAny || ok {
		t.Errorf("GetOption(zero) = (%v, %t), want (SetOrderAny, false)", got, ok)
	}
	o := tlv.NewEncoder(io.Discard, ber.DER).Options()
	if got, ok := asn1.GetOption(o, ber.WithSetOrder); got != ber.SetOrderDER || !ok {
		t.Errorf("GetOption(DER) = (%v, %t), want (SetOrderDER, true)", got, ok)
	}
	o = tlv.NewEncoder(io.Discard, ber.CER).Options()
	if got, ok := asn1.GetOption(o, ber.WithSetOrder); got != ber.SetOrderCER || !ok {
		t.Errorf("GetOption(CER) = (%v, %t), want (SetOrderCER, true)", got, ok)
	}
	o = tlv.NewEncoder(io.Discard, ber.DER, ber.WithSetOrder(ber.SetOrderAny)).Options()
	if got, ok := asn1.GetOption(o, ber.WithSetOrder); got != ber.SetOrderAny || !ok {
		t.Errorf("GetOption(reset) = (%v, %t), want (SetOrderAny, true)", got, ok)
	}

	// Per-call WithSetOrder overrides DER on an existing encoder and decoder.
	var buf bytes.Buffer
	enc := tlv.NewEncoder(&buf, ber.DER)
	cerWant := []byte{
		0x31, 0x0B,
		0x85, 0x01, 0x03, // E.F.G: [5] 3 (min tag [0])
		0xA1, 0x03, 0x82, 0x01, 0x02, // B: [1] EXPLICIT [2] 2
		0x83, 0x01, 0x01, // A: [3] 1
	}
	v := x690ExampleSet{A: 1, B: x690ChoiceB{C: new(2)}, E: x690ChoiceE{F: &x690ChoiceF{G: new(3)}}}
	if err := ber.MarshalEncode(enc, v, ber.WithSetOrder(ber.SetOrderCER)); err != nil || !bytes.Equal(buf.Bytes(), cerWant) {
		t.Errorf("MarshalEncode(SetOrderCER on DER encoder) = (% X, %v), want % X", buf.Bytes(), err, cerWant)
	}
	type pair struct {
		asn1.Set
		B int `asn1:"tag:1"`
		A int `asn1:"tag:0"`
	}
	unsorted := []byte{0x31, 0x06, 0x81, 0x01, 0x02, 0x80, 0x01, 0x01}
	dec := tlv.NewDecoder(bytes.NewReader(unsorted), ber.DER)
	var got pair
	if err := ber.UnmarshalDecode(dec, &got, ber.WithSetOrder(ber.SetOrderAny)); err != nil || got != (pair{B: 2, A: 1}) {
		t.Errorf("UnmarshalDecode(SetOrderAny on DER decoder) = (%+v, %v), want {B:2 A:1}", got, err)
	}

	defer func() {
		if recover() == nil {
			t.Error("WithSetOrder(invalid) did not panic")
		}
	}()
	ber.WithSetOrder(ber.SetOrder(99))
}
