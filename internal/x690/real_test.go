package x690_test

import (
	"errors"
	"math"
	"testing"

	"codello.dev/asn1/internal/x690"
)

func TestDecodeReal(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data      []byte
		want      float64
		wantBase  int
		wantErr   bool
		wantRange bool // the error is a RangeError
	}{
		"Zero":            {want: 0},
		"Infinity":        {data: []byte{0x40}, want: math.Inf(1)},
		"SpecialTrailing": {data: []byte{0x40, 0x00}, wantErr: true},
		"SpecialUnknown":  {data: []byte{0x44}, wantErr: true},
		"Binary":          {data: []byte{0x80, 0x01, 0x05}, want: 10, wantBase: 2},
		"BinaryBase16":    {data: []byte{0xA0, 0x01, 0x01}, want: 16, wantBase: 2},
		"BinaryTooShort":  {data: []byte{0x81, 0x01}, wantErr: true},
		"NoMantissa":      {data: []byte{0x80, 0x01}, wantErr: true},
		"BinaryTooLarge":  {data: []byte{0x81, 0x04, 0x00, 0x01}, wantErr: true, wantRange: true},
		"Decimal":         {data: []byte("\x031.E+1"), want: 10, wantBase: 10},
		"DecimalTooLarge": {data: []byte("\x031.E400"), wantErr: true, wantRange: true},
		"DecimalNoNumber": {data: []byte{0x03}, wantErr: true},
	}
	check := func(t *testing.T, got float64, base int, err error, want float64, wantBase int, wantErr, wantRange bool) {
		t.Helper()
		if _, ok := errors.AsType[x690.RangeError](err); (err != nil) != wantErr || ok != wantRange {
			t.Fatalf("error = %v, want error %t, want RangeError %t", err, wantErr, wantRange)
		}
		if !wantErr && (got != want || base != wantBase) {
			t.Errorf("got %v with base %d, want %v with base %d", got, base, want, wantBase)
		}
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, base, err := x690.DecodeReal(tc.data, 64, false)
			check(t, got, base, err, tc.want, tc.wantBase, tc.wantErr, tc.wantRange)
			if tc.wantRange {
				return // a big.Float has a larger range
			}
			x, base, err := x690.DecodeBigReal(tc.data, false)
			if err == nil {
				got, _ = x.Float64()
			}
			check(t, got, base, err, tc.want, tc.wantBase, tc.wantErr, tc.wantRange)
		})
	}
}

func TestDecodeBigReal_NaN(t *testing.T) {
	t.Parallel()
	_, _, err := x690.DecodeBigReal([]byte{0x42}, false)
	if _, ok := errors.AsType[x690.RangeError](err); !ok {
		t.Errorf("DecodeBigReal() error = %v, want RangeError", err)
	}
}
