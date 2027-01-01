package oer

import "testing"

func TestCompareZeroPadded(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		a, b []byte
		want int
	}{
		"Equal":              {[]byte{0x01, 0x02}, []byte{0x01, 0x02}, 0},
		"EqualZeroPaddedA":   {[]byte{0x01}, []byte{0x01, 0x00, 0x00}, 0},
		"EqualZeroPaddedB":   {[]byte{0x01, 0x00}, []byte{0x01}, 0},
		"EmptyAndZeros":      {nil, []byte{0x00, 0x00}, 0},
		"LessPrefix":         {[]byte{0x01, 0xFF}, []byte{0x02}, -1},
		"GreaterPrefix":      {[]byte{0x02}, []byte{0x01, 0xFF}, 1},
		"ShorterLessNonZero": {[]byte{0x01}, []byte{0x01, 0x00, 0x01}, -1},
		"LongerGtNonZero":    {[]byte{0x01, 0x00, 0x01}, []byte{0x01}, 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := compareZeroPadded(tt.a, tt.b); got != tt.want {
				t.Errorf("compareZeroPadded(% X, % X) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}
