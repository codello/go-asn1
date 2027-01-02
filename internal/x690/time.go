package x690

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"codello.dev/asn1"
)

var errInvalidDuration = errors.New("invalid DURATION")

// errDurationRange indicates a DURATION that is too large for a [time.Duration].
const errDurationRange = RangeError("DURATION overflows time.Duration")

// AppendTime appends the contents octets of t for the time type builtin to dst.
// DATE, TIME-OF-DAY, and DATE-TIME ignore any location of t.
//
// If canonical is true, a UTCTime or GeneralizedTime is converted to UTC (see
// Rec. ITU-T X.690, sections 11.7 and 11.8). AppendTime returns an error if
// this is not possible.
func AppendTime(dst []byte, builtin asn1.Builtin, t time.Time, canonical bool) ([]byte, error) {
	loc := t.Location()
	local := loc == time.Local || loc == asn1.LocalTime
	if canonical && (builtin == asn1.BuiltinUTCTime || builtin == asn1.BuiltinGeneralizedTime) {
		if local {
			return dst, errors.New("local time without time zone")
		}
		t = t.UTC()
		if builtin == asn1.BuiltinUTCTime && !asn1.UTCTime(t).IsValid() ||
			builtin == asn1.BuiltinGeneralizedTime && !asn1.GeneralizedTime(t).IsValid() {
			return dst, errors.New("cannot represent time as " + builtin.String())
		}
	}
	year, month, day := t.Date()
	hour, minute, sec := t.Clock()
	switch builtin {
	case asn1.BuiltinUTCTime:
		dst = appendDigits2(dst, year%100)
		dst = appendDigits2(dst, int(month))
		dst = appendDigits2(dst, day)
		dst = appendDigits2(dst, hour)
		dst = appendDigits2(dst, minute)
		dst = appendDigits2(dst, sec)
		return appendZone(dst, t, false), nil
	case asn1.BuiltinGeneralizedTime:
		dst = appendYear4(dst, year)
		dst = appendDigits2(dst, int(month))
		dst = appendDigits2(dst, day)
		dst = appendDigits2(dst, hour)
		dst = appendDigits2(dst, minute)
		dst = appendDigits2(dst, sec)
		if ns := t.Nanosecond(); ns > 0 {
			dst = appendFrac(dst, ns)
		}
		if !local {
			dst = appendZone(dst, t, false)
		}
		return dst, nil
	case asn1.BuiltinDate:
		dst = appendYear4(dst, year)
		dst = appendDigits2(dst, int(month))
		return appendDigits2(dst, day), nil
	case asn1.BuiltinTimeOfDay:
		dst = appendDigits2(dst, hour)
		dst = appendDigits2(dst, minute)
		return appendDigits2(dst, sec), nil
	case asn1.BuiltinDateTime:
		dst = appendYear4(dst, year)
		dst = appendDigits2(dst, int(month))
		dst = appendDigits2(dst, day)
		dst = appendDigits2(dst, hour)
		dst = appendDigits2(dst, minute)
		return appendDigits2(dst, sec), nil
	}
	if year < 0 {
		dst = append(dst, '-')
		year = -year
	} else if year > 9999 {
		dst = append(dst, '+')
	}
	if year <= 9999 {
		dst = appendYear4(dst, year)
	} else {
		dst = strconv.AppendInt(dst, int64(year), 10)
	}
	dst = append(dst, '-')
	dst = appendDigits2(dst, int(month))
	dst = append(dst, '-')
	dst = appendDigits2(dst, day)
	dst = append(dst, 'T')
	dst = appendDigits2(dst, hour)
	dst = append(dst, ':')
	dst = appendDigits2(dst, minute)
	dst = append(dst, ':')
	dst = appendDigits2(dst, sec)
	if ns := t.Nanosecond(); ns > 0 {
		dst = appendFrac(dst, ns)
	}
	if !local {
		dst = appendZone(dst, t, true)
	}
	return dst, nil
}

// appendDigits2 appends n (0..99) as two decimal digits to dst.
func appendDigits2(dst []byte, n int) []byte {
	return append(dst, byte('0'+n/10), byte('0'+n%10))
}

// appendYear4 appends year (0..9999) as four decimal digits to dst.
func appendYear4(dst []byte, year int) []byte {
	return append(dst,
		byte('0'+year/1000),
		byte('0'+year/100%10),
		byte('0'+year/10%10),
		byte('0'+year%10),
	)
}

// appendFrac appends a decimal point and the fractional seconds of ns
// (1..999_999_999) without trailing zeros to dst.
func appendFrac(dst []byte, ns int) []byte {
	var digits [9]byte
	for i := 8; i >= 0; i-- {
		digits[i] = byte('0' + ns%10)
		ns /= 10
	}
	end := 9
	for end > 0 && digits[end-1] == '0' {
		end--
	}
	return append(append(dst, '.'), digits[:end]...)
}

// appendZone appends the time zone of t to dst. If extended is true, it uses
// the TIME format (colon separator, omitting ":00" for whole hours).
func appendZone(dst []byte, t time.Time, extended bool) []byte {
	_, offset := t.Zone()
	if offset == 0 {
		return append(dst, 'Z')
	}
	mins := offset / 60
	if mins < 0 {
		dst = append(dst, '-')
		mins = -mins
	} else {
		dst = append(dst, '+')
	}
	dst = appendDigits2(dst, mins/60)
	if !extended {
		return appendDigits2(dst, mins%60)
	}
	if m := mins % 60; m != 0 {
		dst = append(dst, ':')
		dst = appendDigits2(dst, m)
	}
	return dst
}

// DecodeTime decodes the contents octets of the time type builtin. Values
// without a time zone use [asn1.LocalTime].
//
// If canonical is true, the value must have the canonical form of Rec. ITU-T
// X.690, sections 11.7 to 11.9.
func DecodeTime(builtin asn1.Builtin, contents string, canonical bool) (time.Time, error) {
	var t time.Time
	var ok bool
	switch builtin {
	case asn1.BuiltinUTCTime:
		t, ok = parseUTCTime(contents)
	case asn1.BuiltinGeneralizedTime:
		t, ok = parseGeneralizedTime(contents)
	case asn1.BuiltinDate:
		t, ok = parseDate(contents)
	case asn1.BuiltinTimeOfDay:
		t, ok = parseTimeOfDay(contents)
	case asn1.BuiltinDateTime:
		t, ok = parseDateTime(contents)
	default:
		t, ok = parseTime(contents)
	}
	if !ok {
		return time.Time{}, errors.New("invalid " + builtin.String())
	}
	if canonical && !isCanonicalTime(builtin, contents) {
		return time.Time{}, errors.New(builtin.String() + " is not in canonical form")
	}
	return t, nil
}

// isCanonicalTime reports whether s, a valid value of the time type builtin,
// has the canonical form of Rec. ITU-T X.690, sections 11.7 to 11.9.
func isCanonicalTime(builtin asn1.Builtin, s string) bool {
	switch builtin {
	case asn1.BuiltinUTCTime:
		// UTC with seconds
		return len(s) == 13 && s[12] == 'Z'
	case asn1.BuiltinGeneralizedTime:
		// UTC with seconds, and a fraction of seconds without trailing zeros
		if len(s) < 15 || s[len(s)-1] != 'Z' {
			return false
		}
		for i := range 14 {
			if !isDigit(s[i]) {
				return false
			}
		}
		f := s[14 : len(s)-1]
		return f == "" || len(f) >= 2 && f[0] == '.' && f[len(f)-1] != '0'
	case asn1.BuiltinTime:
		// no minutes in a time difference of whole hours
		if n := len(s); n >= 6 && (s[n-6] == '+' || s[n-6] == '-') && s[n-3:] == ":00" {
			return false
		}
		// a full stop as the decimal sign
		return !strings.ContainsRune(s, ',')
	}
	// The parsers of the other types accept only the canonical form.
	return true
}

// parseTime parses the value notation of a TIME value that is a date (Date=YMD,
// Date=YD, or Date=YWD), optionally with a time of day.
func parseTime(s string) (time.Time, bool) {
	datePart, timePart, hasTime := strings.Cut(s, "T")
	year, month, day, ok := parseTimeDate(datePart)
	if !ok {
		return time.Time{}, false
	}
	var tod time.Duration
	loc := asn1.LocalTime
	if hasTime {
		var rest string
		if tod, rest, ok = parseHMS(timePart, ":"); !ok {
			return time.Time{}, false
		}
		if loc, ok = parseTimeZone(rest, ":"); !ok {
			return time.Time{}, false
		}
	}
	return makeTime(year, month, day, tod, loc)
}

// parseUTCTime parses the value notation of a UTCTime value.
func parseUTCTime(s string) (time.Time, bool) {
	if len(s) < 11 {
		return time.Time{}, false
	}
	year, ok1 := atoi(s[:2])
	month, ok2 := atoi(s[2:4])
	day, ok3 := atoi(s[4:6])
	hour, ok4 := atoi(s[6:8])
	minute, ok5 := atoi(s[8:10])
	s = s[10:]
	second, ok6 := 0, true
	if len(s) >= 2 && isDigit(s[0]) {
		second, ok6 = atoi(s[:2])
		s = s[2:]
	}
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, false
	}
	// The time zone has minutes.
	if s != "Z" && len(s) != 5 {
		return time.Time{}, false
	}
	loc, ok := parseTimeZone(s, "")
	if !ok {
		return time.Time{}, false
	}
	// UTCTime only encodes times prior to 2050. See https://tools.ietf.org/html/rfc5280#section-4.1.2.5.1
	if year < 50 {
		year += 2000
	} else {
		year += 1900
	}
	return makeTime(year, time.Month(month), day, time.Duration(hour)*time.Hour+time.Duration(minute)*time.Minute+time.Duration(second)*time.Second, loc)
}

// parseGeneralizedTime parses the value notation of a GeneralizedTime value.
func parseGeneralizedTime(s string) (time.Time, bool) {
	if len(s) < 10 {
		return time.Time{}, false
	}
	year, ok1 := atoi(s[:4])
	month, ok2 := atoi(s[4:6])
	day, ok3 := atoi(s[6:8])
	t, rest, ok4 := parseHMS(s[8:], "")
	// Midnight at the end of a day is not allowed.
	if !ok1 || !ok2 || !ok3 || !ok4 || year == 0 || t == 24*time.Hour {
		return time.Time{}, false
	}
	loc, ok := parseTimeZone(rest, "")
	if !ok {
		return time.Time{}, false
	}
	return makeTime(year, time.Month(month), day, t, loc)
}

// parseDate parses the contents octets of a DATE value: YYYYMMDD.
func parseDate(s string) (time.Time, bool) {
	if len(s) != 8 {
		return time.Time{}, false
	}
	year, ok1 := atoi(s[:4])
	month, ok2 := atoi(s[4:6])
	day, ok3 := atoi(s[6:])
	if !ok1 || !ok2 || !ok3 || year < 1582 {
		return time.Time{}, false
	}
	return makeTime(year, time.Month(month), day, 0, asn1.LocalTime)
}

// parseTimeOfDay parses the contents octets of a TIME-OF-DAY value: hhmmss.
// Midnight at the end of a day is not supported.
func parseTimeOfDay(s string) (time.Time, bool) {
	// The value has no fraction.
	if len(s) != 6 || strings.ContainsAny(s, ".,") {
		return time.Time{}, false
	}
	t, rest, ok := parseHMS(s, "")
	if !ok || rest != "" || t == 24*time.Hour {
		return time.Time{}, false
	}
	return makeTime(1, 1, 1, t, asn1.LocalTime)
}

// parseDateTime parses the contents octets of a DATE-TIME value:
// YYYYMMDDhhmmss.
func parseDateTime(s string) (time.Time, bool) {
	// The value has no fraction.
	if len(s) != 14 || strings.ContainsAny(s, ".,") {
		return time.Time{}, false
	}
	date, ok := parseDate(s[:8])
	if !ok {
		return time.Time{}, false
	}
	t, rest, ok := parseHMS(s[8:], "")
	if !ok || rest != "" {
		return time.Time{}, false
	}
	return makeTime(date.Year(), date.Month(), date.Day(), t, asn1.LocalTime)
}

// AppendDuration appends the contents octets of a DURATION value to dst. d must
// not be negative. The result has the canonical form of Rec. ITU-T X.690,
// section 11.9.
func AppendDuration(dst []byte, d time.Duration) []byte {
	if d == 0 {
		return append(dst, "T0S"...)
	}
	u := uint64(d)
	dst = append(dst, 'T')
	if h := u / uint64(time.Hour); h > 0 {
		dst = strconv.AppendUint(dst, h, 10)
		dst = append(dst, 'H')
	}
	if m := u / uint64(time.Minute) % 60; m > 0 {
		dst = strconv.AppendUint(dst, m, 10)
		dst = append(dst, 'M')
	}
	if ns := u % uint64(time.Minute); ns > 0 {
		dst = strconv.AppendUint(dst, ns/uint64(time.Second), 10)
		if frac := ns % uint64(time.Second); frac > 0 {
			var digits [10]byte
			f := strconv.AppendUint(digits[:0], frac+uint64(time.Second), 10)[1:]
			dst = append(dst, '.')
			dst = append(dst, bytes.TrimRight(f, "0")...)
		}
		dst = append(dst, 'S')
	}
	return dst
}

// DecodeDuration decodes the contents octets of a DURATION value (the value
// notation without "P"). Only hours, minutes, and seconds are supported.
//
// If canonical is true, the value must have the canonical form of Rec. ITU-T
// X.690, section 11.9.
func DecodeDuration(contents string, canonical bool) (time.Duration, error) {
	s, ok := strings.CutPrefix(contents, "T")
	if !ok || s == "" {
		return 0, errInvalidDuration
	}
	var d time.Duration
	units := "HMS"
	for s != "" {
		n := 0
		for n < len(s) && isDigit(s[n]) {
			n++
		}
		// The integral part has no leading zeros.
		if n == 0 || n > 1 && s[0] == '0' {
			return 0, errInvalidDuration
		}
		integral := s[:n]
		s = s[n:]
		var frac string
		if s != "" && (s[0] == '.' || s[0] == ',') {
			n = 1
			for n < len(s) && isDigit(s[n]) {
				n++
			}
			frac = s[1:n]
			s = s[n:]
			if frac == "" {
				return 0, errInvalidDuration
			}
		}
		if s == "" {
			return 0, errInvalidDuration
		}
		i := strings.IndexByte(units, s[0])
		if i < 0 {
			return 0, errInvalidDuration
		}
		unit := [...]time.Duration{time.Hour, time.Minute, time.Second}[i+3-len(units)]
		units = units[i+1:]
		s = s[1:]
		// Only the last component can have a fraction.
		if frac != "" && s != "" {
			return 0, errInvalidDuration
		}
		v, err := strconv.ParseInt(integral, 10, 64)
		if err != nil || v > int64(math.MaxInt64-d)/int64(unit) {
			return 0, errDurationRange
		}
		d += time.Duration(v) * unit
		// Digits below one nanosecond are discarded.
		var f time.Duration
		for i := len(frac) - 1; i >= 0; i-- {
			f = (f + time.Duration(frac[i]-'0')*unit) / 10
		}
		if f > math.MaxInt64-d {
			return 0, errDurationRange
		}
		d += f
	}
	if canonical && !isCanonicalDuration(contents) {
		return 0, errors.New("DURATION is not in canonical form")
	}
	return d, nil
}

// isCanonicalDuration reports whether s, a valid DURATION value, has the
// canonical form of Rec. ITU-T X.690, section 11.9.
func isCanonicalDuration(s string) bool {
	// a full stop as the decimal sign
	if strings.ContainsRune(s, ',') {
		return false
	}
	// Rec. ITU-T X.690, section 11.9.1 d): no zero components, except the least
	// significant component. s is a valid DURATION, so only the last
	// component can have a fraction, and there are no leading zeros.
	s = strings.TrimPrefix(s, "T")
	for first := true; ; first = false {
		i := strings.IndexAny(s, "HMS")
		if i < len(s)-1 {
			if s[:i] == "0" {
				return false
			}
			s = s[i+1:]
			continue
		}
		if !first && strings.Trim(s[:i], "0.") == "" { //nolint:revive,staticcheck // The condition documents the case that is accepted.
			// The least significant component is zero. It is not clear if
			// 11.9.1 d) keeps it ("except the least significant time
			// component that is present") or if it requires the shorter
			// form. Thus both forms are accepted.
		}
		return true
	}
}

// parseTimeDate parses a date of a TIME value in the extended format. It
// returns the calendar date.
func parseTimeDate(s string) (year int, month time.Month, day int, ok bool) {
	// The year has four digits (Year=Basic, Year=Proleptic), a minus sign and
	// four digits (Year=Negative), or a sign and five or more digits without
	// leading zeros (Year=L5, Year=L6, …).
	sign := 0
	if s != "" && (s[0] == '+' || s[0] == '-') {
		sign = 44 - int(s[0])
		s = s[1:]
	}
	n := 0
	for n < len(s) && isDigit(s[n]) {
		n++
	}
	// More than 9 digits can overflow an int.
	if !(n == 4 && sign <= 0 || n > 4 && n <= 9 && sign != 0 && s[0] != '0') {
		return 0, 0, 0, false
	}
	year, _ = atoi(s[:n])
	if sign < 0 {
		if year == 0 {
			return 0, 0, 0, false
		}
		year = -year
	}
	s = s[n:]
	switch {
	case len(s) == 6 && s[0] == '-' && s[3] == '-' && s[1] != 'W': // -MM-DD
		m, ok1 := atoi(s[1:3])
		d, ok2 := atoi(s[4:])
		return year, time.Month(m), d, ok1 && ok2
	case len(s) == 4 && s[0] == '-': // -DDD
		n, ok := atoi(s[1:])
		t := time.Date(year, 1, n, 0, 0, 0, 0, time.UTC)
		return year, t.Month(), t.Day(), ok && n > 0 && t.Year() == year
	case len(s) == 6 && s[:2] == "-W" && s[4] == '-': // -Www-D
		w, ok1 := atoi(s[2:4])
		d, ok2 := atoi(s[5:])
		if !ok1 || !ok2 || w < 1 || d < 1 || d > 7 {
			return 0, 0, 0, false
		}
		// Week 1 is the week with January 4. Weeks start on Monday.
		jan4 := time.Date(year, 1, 4, 0, 0, 0, 0, time.UTC)
		t := jan4.AddDate(0, 0, (w-1)*7+d-1-(int(jan4.Weekday())+6)%7)
		y, wk := t.ISOWeek()
		return t.Year(), t.Month(), t.Day(), y == year && wk == w
	}
	return 0, 0, 0, false
}

// parseHMS parses a time of day: hours, optional minutes, optional seconds,
// and an optional decimal fraction of the last component. These are the
// settings Time=H, HM, HMS, HFn, HMFn, and HMSFn of Rec. ITU-T X.680, Table 6.
// sep is the separator between the components. It returns the time since the
// start of the day (24:00:00 at the end of the day) and the rest of s.
func parseHMS(s, sep string) (d time.Duration, rest string, ok bool) {
	if len(s) < 2 {
		return 0, s, false
	}
	var hour, minute, second int
	var frac time.Duration
	if hour, ok = atoi(s[:2]); !ok {
		return 0, s, false
	}
	s = s[2:]
	unit := time.Hour
	// A digit that is not followed by a second digit is left in rest, which
	// the callers reject.
	if r, found := strings.CutPrefix(s, sep); found && len(r) >= 2 && isDigit(r[0]) {
		if minute, ok = atoi(r[:2]); !ok {
			return 0, s, false
		}
		s = r[2:]
		unit = time.Minute
		if r, found := strings.CutPrefix(s, sep); found && len(r) >= 2 && isDigit(r[0]) {
			if second, ok = atoi(r[:2]); !ok {
				return 0, s, false
			}
			s = r[2:]
			unit = time.Second
		}
	}
	if s != "" && (s[0] == '.' || s[0] == ',') {
		i := 1
		for ; i < len(s) && isDigit(s[i]); i++ {
			// Digits below one nanosecond are discarded.
			unit /= 10
			frac += time.Duration(s[i]-'0') * unit
		}
		if i == 1 {
			return 0, s, false
		}
		s = s[i:]
	}
	if hour == 24 {
		ok = minute == 0 && second == 0 && frac == 0
	} else {
		ok = hour < 24 && minute < 60 && second < 60
	}
	d = time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute + time.Duration(second)*time.Second + frac
	return d, s, ok
}

// parseTimeZone parses the time zone of a time value: "Z" for UTC, or a sign
// and the difference to UTC in hours and optional minutes. sep is the separator
// between hours and minutes. An empty s is local time.
func parseTimeZone(s, sep string) (*time.Location, bool) {
	switch {
	case s == "":
		return asn1.LocalTime, true
	case s == "Z":
		return time.UTC, true
	case s[0] != '+' && s[0] != '-':
		return nil, false
	}
	sign := 44 - int(s[0])
	var hh, mm string
	switch z := s[1:]; {
	case len(z) == 2:
		hh, mm = z, "00"
	case len(z) == 4+len(sep) && z[2:2+len(sep)] == sep:
		hh, mm = z[:2], z[2+len(sep):]
	default:
		return nil, false
	}
	hour, ok1 := atoi(hh)
	minute, ok2 := atoi(mm)
	if !ok1 || !ok2 || hour > 23 || minute > 59 {
		return nil, false
	}
	return time.FixedZone("", sign*(hour*3600+minute*60)), true
}

// makeTime returns the time for the calendar date and the time of day in loc.
// It reports whether the date is valid. 24:00:00 is 00:00:00 of the next day.
func makeTime(year int, month time.Month, day int, d time.Duration, loc *time.Location) (time.Time, bool) {
	date := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	if date.Year() != year || date.Month() != month || date.Day() != day {
		return time.Time{}, false
	}
	// time.Date adds the excess seconds to the wall clock time.
	return time.Date(year, month, day, 0, 0, int(d/time.Second), int(d%time.Second), loc), true
}

// atoi parses s, which must contain only decimal digits. s must be short
// enough for the value to fit into an int.
func atoi(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for i := range len(s) {
		if !isDigit(s[i]) {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }
