// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1_test

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"testing"
	"time"

	"codello.dev/asn1"
)

func TestTypes_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		v    fmt.Stringer
		want string
	}{
		"Time/UTC":           {asn1.Time(time.Date(1985, 11, 6, 21, 6, 21, 0, time.UTC)), "1985-11-06T21:06:21Z"},
		"Time/Nanos":         {asn1.Time(time.Date(1985, 11, 6, 21, 6, 21, 500000000, time.UTC)), "1985-11-06T21:06:21.5Z"},
		"Time/Local":         {asn1.Time(time.Date(1985, 11, 6, 21, 6, 21, 500000000, time.Local)), "1985-11-06T21:06:21.5"},
		"Time/ASN1Local":     {asn1.Time(time.Date(1985, 11, 6, 21, 6, 21, 500000000, asn1.LocalTime)), "1985-11-06T21:06:21.5"},
		"Time/WholeHour":     {asn1.Time(time.Date(2582, 11, 6, 21, 6, 21, 500000000, time.FixedZone("", 5*3600))), "2582-11-06T21:06:21.5+05"},
		"Time/MinutesOffset": {asn1.Time(time.Date(2582, 11, 6, 21, 6, 21, 0, time.FixedZone("", -(5*3600+30*60)))), "2582-11-06T21:06:21-05:30"},
		"Time/NegativeYear":  {asn1.Time(time.Date(-5, 1, 2, 3, 4, 5, 0, time.UTC)), "-0005-01-02T03:04:05Z"},
		"Time/LargeYear":     {asn1.Time(time.Date(12345, 1, 2, 3, 4, 5, 0, time.UTC)), "+12345-01-02T03:04:05Z"},

		"UTCTime/EarlyUTC":       {asn1.UTCTime(time.Date(1962, 7, 23, 16, 12, 3, 0, time.UTC)), "620723161203Z"},
		"UTCTime/LateUTC":        {asn1.UTCTime(time.Date(2048, 7, 23, 8, 12, 0, 0, time.UTC)), "480723081200Z"},
		"UTCTime/PositiveOffset": {asn1.UTCTime(time.Date(2048, 7, 23, 23, 12, 0, 0, time.FixedZone("", 3*3600))), "480723231200+0300"},
		"UTCTime/NegativeOffset": {asn1.UTCTime(time.Date(2048, 7, 23, 2, 12, 0, 0, time.FixedZone("", -(5*60+30)*60))), "480723021200-0530"},

		"GeneralizedTime/Local":         {asn1.GeneralizedTime(time.Date(1985, 11, 6, 21, 6, 27, 300000000, time.Local)), "19851106210627.3"},
		"GeneralizedTime/ASN1Local":     {asn1.GeneralizedTime(time.Date(1985, 11, 6, 21, 6, 27, 300000000, asn1.LocalTime)), "19851106210627.3"},
		"GeneralizedTime/UTC":           {asn1.GeneralizedTime(time.Date(1985, 11, 6, 21, 6, 27, 300000000, time.UTC)), "19851106210627.3Z"},
		"GeneralizedTime/Fractional":    {asn1.GeneralizedTime(time.Date(1985, 11, 6, 21, 6, 27, 30000000, time.UTC)), "19851106210627.03Z"},
		"GeneralizedTime/Offset":        {asn1.GeneralizedTime(time.Date(1985, 11, 6, 21, 6, 27, 300000000, time.FixedZone("", -5*3600))), "19851106210627.3-0500"},
		"GeneralizedTime/SecondsOffset": {asn1.GeneralizedTime(time.Date(1985, 11, 6, 21, 6, 27, 0, time.FixedZone("", 20))), "19851106210627+0000"},
		"GeneralizedTime/LargeYear":     {asn1.GeneralizedTime(time.Date(12345, 1, 2, 3, 4, 5, 0, time.UTC)), "123450102030405Z"},

		"Date/UTC":      {asn1.Date(time.Date(6352, 4, 23, 0, 0, 0, 0, time.UTC)), "6352-04-23"},
		"Date/WithTime": {asn1.Date(time.Date(6352, 4, 23, 18, 2, 4, 62, time.Local)), "6352-04-23"},

		"TimeOfDay/Simple":         {asn1.TimeOfDay(time.Date(0, 0, 0, 15, 12, 8, 0, time.Local)), "15:12:08"},
		"TimeOfDay/IgnoreDateZone": {asn1.TimeOfDay(time.Date(1985, 12, 5, 15, 12, 8, 0, time.UTC)), "15:12:08"},

		"DateTime/Local": {asn1.DateTime(time.Date(1985, 12, 5, 15, 12, 8, 0, time.Local)), "1985-12-05T15:12:08"},
		"DateTime/UTC":   {asn1.DateTime(time.Date(1985, 12, 5, 15, 12, 8, 0, time.UTC)), "1985-12-05T15:12:08"},

		"Duration/Zero":         {asn1.Duration(0), "PT0S"},
		"Duration/Hour":         {asn1.Duration(time.Hour), "PT1H"},
		"Duration/Minute":       {asn1.Duration(time.Minute), "PT1M"},
		"Duration/Second":       {asn1.Duration(time.Second), "PT1S"},
		"Duration/Mixed":        {asn1.Duration(2*time.Hour + 23*time.Minute + 15*time.Second), "PT2H23M15S"},
		"Duration/Fractional":   {asn1.Duration(15*time.Second + 13*time.Millisecond), "PT15.013S"},
		"Duration/OnlyFraction": {asn1.Duration(500 * time.Millisecond), "PT0.5S"},
		"Duration/HourFraction": {asn1.Duration(time.Hour + 500*time.Millisecond), "PT1H0.5S"},
		"Duration/MinuteNanos":  {asn1.Duration(time.Minute + time.Nanosecond), "PT1M0.000000001S"},
		"Duration/Min":          {asn1.Duration(math.MinInt64), "-PT2562047H47M16.854775808S"},
		"Duration/Negative":     {asn1.Duration(-2*time.Hour - 15*time.Minute - 4*time.Second), "-PT2H15M4S"},

		"OID/Empty":   {asn1.ObjectIdentifier{}, ""},
		"OID/Simple":  {asn1.ObjectIdentifier{1, 2, 840, 113549}, "1.2.840.113549"},
		"OID/MaxUint": {asn1.ObjectIdentifier{2, math.MaxUint}, "2." + strconv.FormatUint(math.MaxUint, 10)},

		"RelativeOID/Empty":   {asn1.RelativeOID{}, ""},
		"RelativeOID/Simple":  {asn1.RelativeOID{8571, 3, 2}, "8571.3.2"},
		"RelativeOID/MaxUint": {asn1.RelativeOID{math.MaxUint}, strconv.FormatUint(math.MaxUint, 10)},

		"BitString/Empty":         {asn1.BitString{}, "''B"},
		"BitString/LeadingZeros":  {asn1.BitString{Bytes: []byte{0x05}, BitLength: 8}, "'00000101'B"},
		"BitString/Padding":       {asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3}, "'101'B"},
		"BitString/MultipleBytes": {asn1.BitString{Bytes: []byte{0x0F, 0xF0, 0x80}, BitLength: 17}, "'00001111111100001'B"},
		"BitString/ExtraBytes":    {asn1.BitString{Bytes: []byte{0xFF, 0xFF}, BitLength: 4}, "'1111'B"},
		"BitString/ShortBytes":    {asn1.BitString{Bytes: []byte{0x80}, BitLength: 12}, "'10000000'B"},
		"BitString/NegativeLen":   {asn1.BitString{Bytes: []byte{0xFF}, BitLength: -1}, "''B"},

		"Null": {asn1.Null{}, "NULL"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.v.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTypes_IsValid(t *testing.T) {
	t.Parallel()
	secOffset := time.FixedZone("", 20)
	tests := map[string]struct {
		v    interface{ IsValid() bool }
		want bool
	}{
		"BitString/Empty":     {asn1.BitString{}, true},
		"BitString/Exact":     {asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}, true},
		"BitString/Negative":  {asn1.BitString{BitLength: -1}, false},
		"BitString/TooShort":  {asn1.BitString{Bytes: []byte{0x80}, BitLength: 9}, false},
		"OID/Arc0Max":         {asn1.ObjectIdentifier{0, 39}, true},
		"OID/Arc0Overflow":    {asn1.ObjectIdentifier{0, 40}, false},
		"OID/Arc2LargeSecond": {asn1.ObjectIdentifier{2, 999}, true},
		"OID/Arc3Invalid":     {asn1.ObjectIdentifier{3, 1}, false},
		"OID/TooShort":        {asn1.ObjectIdentifier{1}, false},
		"RelativeOID/Valid":   {asn1.RelativeOID{42}, true},
		"RelativeOID/Empty":   {asn1.RelativeOID{}, false},

		"UTF8/Valid":          {asn1.UTF8String("héllo"), true},
		"UTF8/Invalid":        {asn1.UTF8String("\xff"), false},
		"Numeric/Valid":       {asn1.NumericString("0123 456789"), true},
		"Numeric/Invalid":     {asn1.NumericString("12a"), false},
		"Printable/Valid":     {asn1.PrintableString("AZaz09 '()+,-./:=?"), true},
		"Printable/Asterisk":  {asn1.PrintableString("*.example.com"), false},
		"Printable/Ampersand": {asn1.PrintableString("A&B"), false},
		"IA5/Valid":           {asn1.IA5String("\x00abc\x7f"), true},
		"IA5/NonASCII":        {asn1.IA5String("\x80"), false},
		"Visible/Valid":       {asn1.VisibleString(" ~Az09"), true},
		"Visible/Control":     {asn1.VisibleString("\t"), false},
		"Visible/DEL":         {asn1.VisibleString("\x7f"), false},
		"Universal/Valid":     {asn1.UniversalString("😀"), true},
		"Universal/Invalid":   {asn1.UniversalString("\xff"), false},
		"BMP/ASCII":           {asn1.BMPString("abc"), true},
		"BMP/CJK":             {asn1.BMPString("退一"), true},
		"BMP/LastBMP":         {asn1.BMPString("\uFFFD"), true},
		"BMP/FFFE":            {asn1.BMPString("\uFFFE"), false},
		"BMP/FFFF":            {asn1.BMPString("\uFFFF"), false},
		"BMP/Supplementary":   {asn1.BMPString("\U0001F600"), false},
		"BMP/InvalidUTF8":     {asn1.BMPString("\xff"), false},

		"Time/UTC":                {asn1.Time(time.Date(2026, 11, 26, 10, 5, 7, 0, time.UTC)), true},
		"Time/Local":              {asn1.Time(time.Date(2026, 11, 26, 10, 5, 7, 0, time.Local)), true},
		"Time/ASN1Local":          {asn1.Time(time.Date(2026, 11, 26, 10, 5, 7, 0, asn1.LocalTime)), true},
		"Time/SecondsOffset":      {asn1.Time(time.Date(2026, 11, 26, 10, 5, 7, 0, secOffset)), false},
		"UTCTime/MinYear":         {asn1.UTCTime(time.Date(1950, 1, 1, 0, 0, 0, 0, time.UTC)), true},
		"UTCTime/MaxYear":         {asn1.UTCTime(time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC)), true},
		"UTCTime/Before1950":      {asn1.UTCTime(time.Date(1949, 12, 31, 23, 59, 59, 0, time.UTC)), false},
		"UTCTime/After2049":       {asn1.UTCTime(time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC)), false},
		"UTCTime/MinuteOffset":    {asn1.UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, time.FixedZone("", -5*3600))), true},
		"UTCTime/SecondsOffset":   {asn1.UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, secOffset)), false},
		"UTCTime/Fraction":        {asn1.UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 1, time.UTC)), false},
		"UTCTime/ASN1Local":       {asn1.UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, asn1.LocalTime)), false},
		"UTCTime/Local":           {asn1.UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, time.Local)), false},
		"GeneralizedTime/Valid":   {asn1.GeneralizedTime(time.Date(2026, 11, 26, 10, 5, 7, 1, time.UTC)), true},
		"GeneralizedTime/Year0":   {asn1.GeneralizedTime(time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)), false},
		"GeneralizedTime/Year10k": {asn1.GeneralizedTime(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)), false},
		"GeneralizedTime/Offset":  {asn1.GeneralizedTime(time.Date(2026, 11, 26, 10, 5, 7, 0, secOffset)), false},
		"Date/MinYear":            {asn1.Date(time.Date(1582, 1, 1, 0, 0, 0, 0, time.Local)), true},
		"Date/Proleptic":          {asn1.Date(time.Date(1581, 12, 31, 0, 0, 0, 0, time.Local)), false},
		"Date/Year10k":            {asn1.Date(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)), false},
		"Date/WithTime":           {asn1.Date(time.Date(2026, 11, 26, 1, 0, 0, 0, time.UTC)), false},
		"TimeOfDay/Valid":         {asn1.TimeOfDay(time.Date(1, 1, 1, 10, 5, 7, 0, time.UTC)), true},
		"TimeOfDay/WithDate":      {asn1.TimeOfDay(time.Date(2026, 1, 1, 10, 5, 7, 0, time.UTC)), false},
		"TimeOfDay/Fraction":      {asn1.TimeOfDay(time.Date(1, 1, 1, 10, 5, 7, 1, time.Local)), false},
		"DateTime/MaxYear":        {asn1.DateTime(time.Date(9999, 12, 31, 23, 59, 59, 0, time.Local)), true},
		"DateTime/Proleptic":      {asn1.DateTime(time.Date(1581, 12, 31, 23, 59, 59, 0, time.Local)), false},
		"DateTime/Fraction":       {asn1.DateTime(time.Date(2026, 11, 26, 10, 5, 7, 1, time.Local)), false},
		"DateTime/Year10k":        {asn1.DateTime(time.Date(10000, 1, 1, 0, 0, 0, 0, time.Local)), false},
		"DateTime/OffsetIgnored":  {asn1.DateTime(time.Date(2026, 11, 26, 10, 5, 7, 0, secOffset)), true},
		"Duration/Zero":           {asn1.Duration(0), true},
		"Duration/Negative":       {asn1.Duration(-1), false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.v.IsValid(); got != tt.want {
				t.Errorf("IsValid() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTypes_Schema(t *testing.T) {
	t.Parallel()
	tests := []struct {
		definer asn1.SchemaDefiner
		want    asn1.Builtin
	}{
		{asn1.BitString{}, asn1.BuiltinBitString},
		{asn1.Null{}, asn1.BuiltinNull},
		{asn1.ObjectIdentifier{}, asn1.BuiltinOID},
		{asn1.Enumerated(0), asn1.BuiltinEnumerated},
		{asn1.UTF8String(""), asn1.BuiltinUTF8String},
		{asn1.RelativeOID{}, asn1.BuiltinRelativeOID},
		{asn1.Time{}, asn1.BuiltinTime},
		{asn1.SetOf[int]{}, asn1.BuiltinSetOf},
		{asn1.NumericString(""), asn1.BuiltinNumericString},
		{asn1.PrintableString(""), asn1.BuiltinPrintableString},
		{asn1.IA5String(""), asn1.BuiltinIA5String},
		{asn1.UTCTime{}, asn1.BuiltinUTCTime},
		{asn1.GeneralizedTime{}, asn1.BuiltinGeneralizedTime},
		{asn1.VisibleString(""), asn1.BuiltinVisibleString},
		{asn1.UniversalString(""), asn1.BuiltinUniversalString},
		{asn1.BMPString(""), asn1.BuiltinBMPString},
		{asn1.Date{}, asn1.BuiltinDate},
		{asn1.TimeOfDay{}, asn1.BuiltinTimeOfDay},
		{asn1.DateTime{}, asn1.BuiltinDateTime},
		{asn1.Duration(0), asn1.BuiltinDuration},
	}
	for _, tt := range tests {
		if got := tt.definer.ASN1Schema().Builtin; got != tt.want {
			t.Errorf("%T.ASN1Schema().Builtin = %v, want %v", tt.definer, got, tt.want)
		}
	}
}

func TestBitString(t *testing.T) {
	t.Parallel()
	bs := asn1.BitString{Bytes: []byte{0b10110010, 0b10000000}, BitLength: 9}
	if got := bs.Len(); got != 9 {
		t.Errorf("Len() = %d, want 9", got)
	}
	wantBits := []int{1, 0, 1, 1, 0, 0, 1, 0, 1}
	for i, want := range wantBits {
		if got := bs.At(i); got != want {
			t.Errorf("At(%d) = %d, want %d", i, got, want)
		}
	}
	for _, idx := range []int{-1, 9} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("At(%d) did not panic", idx)
				}
			}()
			bs.At(idx)
		}()
	}

	t.Run("FromUint", func(t *testing.T) {
		t.Parallel()
		type flags uint16
		tests := map[string]struct {
			got     asn1.BitString
			wantLen int
			wantB   []byte
		}{
			"Explicit8":  {asn1.BitStringFromUint(uint8(0b0000_0101), 8), 8, []byte{0xA0}},
			"Explicit9":  {asn1.BitStringFromUint(flags(1<<0|1<<8), 9), 9, []byte{0x80, 0x80}},
			"Truncated":  {asn1.BitStringFromUint(uint8(0b101), 2), 2, []byte{0x80}},
			"ZeroLen":    {asn1.BitStringFromUint(uint8(0b101), 0), 0, nil},
			"Minimal":    {asn1.BitStringFromUint(flags(0b101), -1), 3, []byte{0xA0}},
			"Minimal0":   {asn1.BitStringFromUint(uint16(0), -1), 0, nil},
			"Bit63":      {asn1.BitStringFromUint(uint64(1<<63), 64), 64, []byte{0, 0, 0, 0, 0, 0, 0, 0x01}},
			"Over64Bits": {asn1.BitStringFromUint(uint8(1), 72), 72, []byte{0x80, 0, 0, 0, 0, 0, 0, 0, 0}},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if tt.got.BitLength != tt.wantLen || !slices.Equal(tt.got.Bytes, tt.wantB) {
					t.Errorf("BitStringFromUint() = (%x, %d), want (%x, %d)", tt.got.Bytes, tt.got.BitLength, tt.wantB, tt.wantLen)
				}
			})
		}
		defer func() {
			if recover() == nil {
				t.Error("BitStringFromUint(-2) did not panic")
			}
		}()
		asn1.BitStringFromUint(uint8(1), -2)
	})

	uintTests := map[string]struct {
		in     asn1.BitString
		want   uint64
		wantOK bool
	}{
		"Empty":           {asn1.BitString{}, 0, true},
		"Bits0And2":       {asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3}, 0b101, true},
		"DirtyPadding":    {asn1.BitString{Bytes: []byte{0xFF}, BitLength: 1}, 1, true},
		"Bit63":           {asn1.BitString{Bytes: []byte{0, 0, 0, 0, 0, 0, 0, 0x01}, BitLength: 64}, 1 << 63, true},
		"LongTrailing0s":  {asn1.BitString{Bytes: []byte{0x80, 0, 0, 0, 0, 0, 0, 0, 0x7F}, BitLength: 65}, 1, true},
		"OverflowBit64":   {asn1.BitString{Bytes: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x80}, BitLength: 65}, 0, false},
		"OverflowByte8":   {asn1.BitString{Bytes: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00}, BitLength: 80}, 0, false},
		"Invalid":         {asn1.BitString{BitLength: 1}, 0, false},
		"InvalidNegative": {asn1.BitString{BitLength: -1}, 0, false},
	}
	for name, tt := range uintTests {
		t.Run("Uint64/"+name, func(t *testing.T) {
			t.Parallel()
			if got, ok := tt.in.Uint64(); got != tt.want || ok != tt.wantOK {
				t.Errorf("Uint64() = (%#x, %t), want (%#x, %t)", got, ok, tt.want, tt.wantOK)
			}
		})
	}

	trimTests := map[string]struct {
		in      asn1.BitString
		wantLen int
		wantB   []byte
	}{
		"Empty":        {asn1.BitString{}, 0, nil},
		"AllZero":      {asn1.BitString{Bytes: []byte{0x00, 0x00}, BitLength: 16}, 0, nil},
		"CrossByte":    {asn1.BitString{Bytes: []byte{0xA0, 0x00}, BitLength: 16}, 3, []byte{0xA0}},
		"DirtyPadding": {asn1.BitString{Bytes: []byte{0x8F}, BitLength: 4}, 1, []byte{0x8F}},
		"NoTrim":       {asn1.BitString{Bytes: []byte{0x81}, BitLength: 8}, 8, []byte{0x81}},
	}
	for name, tt := range trimTests {
		t.Run("Trim/"+name, func(t *testing.T) {
			t.Parallel()
			got := tt.in.Trim()
			if got.BitLength != tt.wantLen || !slices.Equal(got.Bytes, tt.wantB) {
				t.Errorf("Trim() = (%x, %d), want (%x, %d)", got.Bytes, got.BitLength, tt.wantB, tt.wantLen)
			}
		})
	}

	equalTests := map[string]struct {
		a, b asn1.BitString
		want bool
	}{
		"Empty":        {asn1.BitString{}, asn1.BitString{Bytes: []byte{0xFF}, BitLength: 0}, true},
		"IgnorePad":    {asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3}, asn1.BitString{Bytes: []byte{0xBF, 0xFF}, BitLength: 3}, true},
		"DiffLen":      {asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}, asn1.BitString{Bytes: []byte{0x80}, BitLength: 2}, false},
		"DiffFullByte": {asn1.BitString{Bytes: []byte{0x80, 0x01}, BitLength: 16}, asn1.BitString{Bytes: []byte{0x81, 0x01}, BitLength: 16}, false},
		"Invalid":      {asn1.BitString{BitLength: 4}, asn1.BitString{BitLength: 4}, false},
	}
	for name, tt := range equalTests {
		t.Run("Equal/"+name, func(t *testing.T) {
			t.Parallel()
			if got := tt.a.Equal(tt.b); got != tt.want {
				t.Errorf("Equal() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestOID_Equal(t *testing.T) {
	t.Parallel()
	oid := asn1.ObjectIdentifier{1, 2, 3}
	if !oid.Equal(asn1.ObjectIdentifier{1, 2, 3}) {
		t.Error("equal ObjectIdentifiers reported false")
	}
	if oid.Equal(asn1.ObjectIdentifier{1, 2, 4}) {
		t.Error("different ObjectIdentifiers reported true")
	}
	rel := asn1.RelativeOID{8, 9}
	if !rel.Equal(asn1.RelativeOID{8, 9}) {
		t.Error("equal RelativeOIDs reported false")
	}
	if rel.Equal(asn1.RelativeOID{8}) {
		t.Error("different RelativeOIDs reported true")
	}
}

func TestInLocal(t *testing.T) {
	t.Parallel()
	in := time.Date(2026, 11, 26, 10, 5, 7, 8, asn1.LocalTime)
	got := asn1.InLocal(in)
	want := time.Date(2026, 11, 26, 10, 5, 7, 8, time.Local)
	if !got.Equal(want) || got.Location() != time.Local {
		t.Errorf("InLocal(%v) = %v, want %v", in, got, want)
	}
}
