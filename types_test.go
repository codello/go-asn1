// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package asn1

import (
	"math"
	"strconv"
	"testing"
	"time"
)

func TestTime_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		t    time.Time
		want string
	}{
		"Example":       {time.Date(1985, 11, 06, 21, 06, 21, 0, time.UTC), "1985-11-06T21:06:21Z"},
		"Nanos":         {time.Date(1985, 11, 06, 21, 06, 21, 500000000, time.UTC), "1985-11-06T21:06:21.5Z"},
		"LocalTime":     {time.Date(1985, 11, 06, 21, 06, 21, 500000000, time.Local), "1985-11-06T21:06:21.5"},
		"ASN1Local":     {time.Date(1985, 11, 06, 21, 06, 21, 500000000, LocalTime), "1985-11-06T21:06:21.5"},
		"FixedTime":     {time.Date(2582, 11, 06, 21, 06, 21, 500000000, time.FixedZone("", 5*3600)), "2582-11-06T21:06:21.5+05"},
		"MinutesOffset": {time.Date(2582, 11, 06, 21, 06, 21, 0, time.FixedZone("", -(5*3600+30*60))), "2582-11-06T21:06:21-05:30"},
		"NegativeYear":  {time.Date(-5, 1, 2, 3, 4, 5, 0, time.UTC), "-0005-01-02T03:04:05Z"},
		"LargeYear":     {time.Date(12345, 1, 2, 3, 4, 5, 0, time.UTC), "+12345-01-02T03:04:05Z"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := Time(tt.t).String(); got != tt.want {
				t.Errorf("Time.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestUTCTime_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		t    time.Time
		want string
	}{
		"EarlyUTC":       {time.Date(1962, 7, 23, 16, 12, 3, 0, time.UTC), "620723161203Z"},
		"LateUTC":        {time.Date(2048, 7, 23, 8, 12, 0, 0, time.UTC), "480723081200Z"},
		"PositiveOffset": {time.Date(2048, 7, 23, 23, 12, 0, 0, time.FixedZone("", 3*60*60)), "480723231200+0300"},
		"NegativeOffset": {time.Date(2048, 7, 23, 2, 12, 0, 0, time.FixedZone("", -(5*60+30)*60)), "480723021200-0530"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := UTCTime(tt.t).String(); got != tt.want {
				t.Errorf("UTCTime.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGeneralizedTime_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		t    time.Time
		want string
	}{
		"Example":       {time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.Local), "19851106210627.3"},
		"ASN1Local":     {time.Date(1985, 11, 06, 21, 06, 27, 300000000, LocalTime), "19851106210627.3"},
		"ExampleUTC":    {time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.UTC), "19851106210627.3Z"},
		"Fractional":    {time.Date(1985, 11, 06, 21, 06, 27, 30000000, time.UTC), "19851106210627.03Z"},
		"ExampleOffset": {time.Date(1985, 11, 06, 21, 06, 27, 300000000, time.FixedZone("", -5*3600)), "19851106210627.3-0500"},
		"SecondsOffset": {time.Date(1985, 11, 06, 21, 06, 27, 0, time.FixedZone("", 20)), "19851106210627+0000"},
		"LargeYear":     {time.Date(12345, 1, 2, 3, 4, 5, 0, time.UTC), "123450102030405Z"},
		"Example2":      {time.Date(1985, 11, 06, 21, 06, 00, 456000000, time.Local), "19851106210600.456"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := GeneralizedTime(tt.t).String(); got != tt.want {
				t.Errorf("GeneralizedTime.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDate_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		t    time.Time
		want string
	}{
		"Simple":    {time.Date(6352, 4, 23, 0, 0, 0, 0, time.UTC), "6352-04-23"},
		"LocalTime": {time.Date(6352, 4, 23, 0, 0, 0, 0, time.Local), "6352-04-23"},
		"WithTime":  {time.Date(6352, 4, 23, 18, 2, 4, 62, time.Local), "6352-04-23"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := Date(tt.t).String(); got != tt.want {
				t.Errorf("Date.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTimeOfDay_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		t    time.Time
		want string
	}{
		"Simple":         {time.Date(0, 0, 0, 15, 12, 8, 0, time.Local), "15:12:08"},
		"IgnoreDate":     {time.Date(1985, 12, 5, 15, 12, 8, 0, time.Local), "15:12:08"},
		"IgnoreLocation": {time.Date(1985, 12, 5, 15, 12, 8, 0, time.UTC), "15:12:08"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := TimeOfDay(tt.t).String(); got != tt.want {
				t.Errorf("TimeOfDay.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDateTime_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		t    time.Time
		want string
	}{
		"Simple":         {time.Date(1985, 12, 5, 15, 12, 8, 0, time.Local), "1985-12-05T15:12:08"},
		"IgnoreTimeZone": {time.Date(1985, 12, 5, 15, 12, 8, 0, time.UTC), "1985-12-05T15:12:08"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := DateTime(tt.t).String(); got != tt.want {
				t.Errorf("DateTime.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDuration_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		t    time.Duration
		want string
	}{
		"Zero":         {0, "PT0S"},
		"Hour":         {time.Hour, "PT1H"},
		"Minute":       {time.Minute, "PT1M"},
		"Second":       {time.Second, "PT1S"},
		"Mixed":        {2*time.Hour + 23*time.Minute + 15*time.Second, "PT2H23M15S"},
		"Fractional":   {15*time.Second + 13*time.Millisecond, "PT15.013S"},
		"OnlyFraction": {500 * time.Millisecond, "PT0.5S"},
		"HourFraction": {time.Hour + 500*time.Millisecond, "PT1H0.5S"},
		"MinuteNanos":  {time.Minute + time.Nanosecond, "PT1M0.000000001S"},
		"Min":          {math.MinInt64, "-PT2562047H47M16.854775808S"},
		"Negative":     {-2*time.Hour - 15*time.Minute - 4*time.Second, "-PT2H15M4S"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := Duration(tt.t).String(); got != tt.want {
				t.Errorf("Duration.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTimeTypes_IsValid(t *testing.T) {
	t.Parallel()
	offset := time.FixedZone("", 20)
	tests := map[string]struct {
		valid interface{ IsValid() bool }
		want  bool
	}{
		"Time":                  {Time(time.Date(2026, 11, 26, 10, 5, 7, 0, time.UTC)), true},
		"TimeSecondsOffset":     {Time(time.Date(2026, 11, 26, 10, 5, 7, 0, offset)), false},
		"UTCTime":               {UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, time.UTC)), true},
		"UTCTimeMinuteOffset":   {UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, time.FixedZone("", -5*3600))), true},
		"UTCTimeSecondsOffset":  {UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, offset)), false},
		"UTCTimeFraction":       {UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 1, time.UTC)), false},
		"UTCTimeASN1Local":      {UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, LocalTime)), false},
		"UTCTimeLocal":          {UTCTime(time.Date(2026, 11, 26, 10, 5, 7, 0, time.Local)), false},
		"GeneralizedTimeOffset": {GeneralizedTime(time.Date(2026, 11, 26, 10, 5, 7, 0, offset)), false},
		"Date":                  {Date(time.Date(1582, 1, 1, 0, 0, 0, 0, time.Local)), true},
		"DateProleptic":         {Date(time.Date(1581, 12, 31, 0, 0, 0, 0, time.Local)), false},
		"DateUTC":               {Date(time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)), true},
		"TimeOfDayFraction":     {TimeOfDay(time.Date(1, 1, 1, 10, 5, 7, 1, time.Local)), false},
		"DateTime":              {DateTime(time.Date(9999, 12, 31, 23, 59, 59, 0, time.Local)), true},
		"DateTimeFraction":      {DateTime(time.Date(2026, 11, 26, 10, 5, 7, 1, time.Local)), false},
		"DateTimeLargeYear":     {DateTime(time.Date(10000, 1, 1, 0, 0, 0, 0, time.Local)), false},
		"DateTimeOffset":        {DateTime(time.Date(2026, 11, 26, 10, 5, 7, 0, offset)), true},
		"Duration":              {Duration(0), true},
		"DurationNegative":      {Duration(-1), false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.valid.IsValid(); got != tt.want {
				t.Errorf("IsValid() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestObjectIdentifier_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		oid  ObjectIdentifier
		want string
	}{
		"Empty":   {ObjectIdentifier{}, ""},
		"Simple":  {ObjectIdentifier{1, 2, 840, 113549}, "1.2.840.113549"},
		"MaxUint": {ObjectIdentifier{2, math.MaxUint}, "2." + strconv.FormatUint(math.MaxUint, 10)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.oid.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRelativeOID_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		oid  RelativeOID
		want string
	}{
		"Empty":   {RelativeOID{}, ""},
		"Simple":  {RelativeOID{8571, 3, 2}, "8571.3.2"},
		"MaxUint": {RelativeOID{math.MaxUint}, strconv.FormatUint(math.MaxUint, 10)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.oid.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBitString_String(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		s    BitString
		want string
	}{
		"Empty":         {BitString{}, "''B"},
		"LeadingZeros":  {BitString{[]byte{0x05}, 8}, "'00000101'B"},
		"Padding":       {BitString{[]byte{0xA0}, 3}, "'101'B"},
		"MultipleBytes": {BitString{[]byte{0x0F, 0xF0, 0x80}, 17}, "'00001111111100001'B"},
		"ExtraBytes":    {BitString{[]byte{0xFF, 0xFF}, 4}, "'1111'B"},
		"Invalid":       {BitString{[]byte{0x80}, 12}, "'10000000'B"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.s.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBMPString_IsValid(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		s    BMPString
		want bool
	}{
		"ASCII":            {"abc", true},
		"CJK":              {"退一", true},
		"LastBMP":          {"�", true},
		"NonCharacterFFFE": {"\uFFFE", false},
		"NonCharacterFFFF": {"\uFFFF", false},
		"Supplementary":    {"\U0001F600", false},
		"InvalidUTF8":      {"\xFF", false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tt.s.IsValid(); got != tt.want {
				t.Errorf("BMPString(%q).IsValid() = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
}

func TestInLocal(t *testing.T) {
	t.Parallel()
	in := time.Date(2026, 11, 26, 10, 5, 7, 8, LocalTime)
	got := InLocal(in)
	want := time.Date(2026, 11, 26, 10, 5, 7, 8, time.Local)
	if !got.Equal(want) || got.Location() != time.Local {
		t.Errorf("InLocal(%v) = %v, want %v", in, got, want)
	}
}
