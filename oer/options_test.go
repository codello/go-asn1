package oer_test

import (
	"bytes"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

func TestCanonicalPreset(t *testing.T) {
	t.Parallel()
	opts := asn1.JoinOptions(oer.Canonical)

	if b, ok := asn1.GetOption(opts, oer.WithTrueByte); b != 0xFF || !ok {
		t.Errorf("WithTrueByte = (%#x, %t), want (0xFF, true)", b, ok)
	}
	for name, fn := range map[string]func(bool) asn1.Option{
		"RequireMinimalLength":       oer.RequireMinimalLength,
		"RequireMinimalIntegers":     oer.RequireMinimalIntegers,
		"RequireCanonicalBitStrings": oer.RequireCanonicalBitStrings,
		"RequireSortedSetOf":         oer.RequireSortedSetOf,
		"RequireCanonicalTimes":      oer.RequireCanonicalTimes,
	} {
		if v, ok := asn1.GetOption(opts, fn); !v || !ok {
			t.Errorf("%s = (%t, %t), want (true, true)", name, v, ok)
		}
	}

	// Later options override Canonical.
	relaxed := asn1.JoinOptions(oer.Canonical, oer.WithTrueByte(0), oer.RequireMinimalLength(false), oer.RequireMinimalIntegers(false))
	if b, ok := asn1.GetOption(relaxed, oer.WithTrueByte); b != 0 || !ok {
		t.Errorf("overridden WithTrueByte = (%#x, %t), want (0, true)", b, ok)
	}
	if v, ok := asn1.GetOption(relaxed, oer.RequireMinimalLength); v || !ok {
		t.Errorf("overridden RequireMinimalLength = (%t, %t), want (false, true)", v, ok)
	}
	if v, ok := asn1.GetOption(relaxed, oer.RequireMinimalIntegers); v || !ok {
		t.Errorf("overridden RequireMinimalIntegers = (%t, %t), want (false, true)", v, ok)
	}
}

func TestWithTrueByte(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		opts []asn1.Option
		want byte
	}{
		"Default": {nil, 0xFF},
		"0x01":    {[]asn1.Option{oer.WithTrueByte(0x01)}, 0x01},
		"Reset":   {[]asn1.Option{oer.WithTrueByte(0x01), oer.WithTrueByte(0)}, 0xFF},
	} {
		t.Run("Marshal/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := oer.Marshal(true, tt.opts...); err != nil || !bytes.Equal(got, []byte{tt.want}) {
				t.Errorf("Marshal() = (% X, %v), want %02X", got, err, tt.want)
			}
		})
	}

	for name, tt := range map[string]struct {
		b       byte
		opts    []asn1.Option
		want    bool
		wantErr bool
	}{
		"BasicNonFF":  {0x05, nil, true, false},
		"FalseStrict": {0x00, []asn1.Option{oer.WithTrueByte(0xFF)}, false, false},
		"TrueStrict":  {0xFF, []asn1.Option{oer.WithTrueByte(0xFF)}, true, false},
		"InvalidCOER": {0x01, []asn1.Option{oer.Canonical}, false, true},
		"CustomTrue":  {0x42, []asn1.Option{oer.WithTrueByte(0x42)}, true, false},
		"CustomBad":   {0xFF, []asn1.Option{oer.WithTrueByte(0x42)}, false, true},
	} {
		t.Run("Unmarshal/"+name, func(t *testing.T) {
			t.Parallel()
			var got bool
			err := oer.Unmarshal([]byte{tt.b}, &got, tt.opts...)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("Unmarshal() = (%t, %v), want (%t, err=%t)", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestRequireMinimalLength(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data       []byte
		want       []byte
		wantBasic  bool
		wantStrict bool
	}{
		"ShortForm":           {[]byte{0x02, 0xAA, 0xBB}, []byte{0xAA, 0xBB}, false, false},
		"LongFormForSmallLen": {[]byte{0x81, 0x02, 0xAA, 0xBB}, []byte{0xAA, 0xBB}, false, true},
		"LongFormLeadingZero": {append([]byte{0x82, 0x00, 0x80}, bytes.Repeat([]byte{0x01}, 128)...), bytes.Repeat([]byte{0x01}, 128), false, true},
		"LongFormMinimal128":  {append([]byte{0x81, 0x80}, bytes.Repeat([]byte{0x01}, 128)...), bytes.Repeat([]byte{0x01}, 128), false, false},
		"LongFormManyZeros":   {[]byte{0x89, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x42}, []byte{0x42}, false, true},
		"Invalid0x80":         {[]byte{0x80}, nil, true, true},
		"MaxLengthOctets0xFF": {append(append([]byte{0xFF}, make([]byte, 126)...), 0x01, 0x99), []byte{0x99}, false, true},
		"LongFormZero":        {[]byte{0x81, 0x00}, []byte{}, false, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []byte
			err := oer.Unmarshal(tt.data, &got)
			if (err != nil) != tt.wantBasic {
				t.Fatalf("Unmarshal(basic) error = %v, wantErr %t", err, tt.wantBasic)
			}
			if !tt.wantBasic && !bytes.Equal(got, tt.want) {
				t.Errorf("Unmarshal(basic) = % X, want % X", got, tt.want)
			}
			err = oer.Unmarshal(tt.data, &got, oer.RequireMinimalLength(true))
			if (err != nil) != tt.wantStrict {
				t.Errorf("Unmarshal(minimal) error = %v, wantErr %t", err, tt.wantStrict)
			}
		})
	}
}

func TestRequireMinimalIntegers_Quantity(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		data       []byte
		want       []bool
		wantBasic  bool
		wantStrict bool
	}{
		"MinimalZero":    {[]byte{0x01, 0x00}, []bool{}, false, false},
		"NonMinimalZero": {[]byte{0x02, 0x00, 0x00}, []bool{}, false, true},
		"MinimalOne":     {[]byte{0x01, 0x01, 0xFF}, []bool{true}, false, false},
		"NonMinimalOne":  {[]byte{0x02, 0x00, 0x01, 0xFF}, []bool{true}, false, true},
		"EmptyQuantity":  {[]byte{0x00}, nil, true, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []bool
			err := oer.Unmarshal(tt.data, &got)
			if (err != nil) != tt.wantBasic {
				t.Fatalf("Unmarshal(basic) error = %v, wantErr %t", err, tt.wantBasic)
			}
			if !tt.wantBasic && len(got) != len(tt.want) {
				t.Errorf("Unmarshal(basic) len = %d, want %d", len(got), len(tt.want))
			}
			err = oer.Unmarshal(tt.data, &got, oer.RequireMinimalIntegers(true))
			if (err != nil) != tt.wantStrict {
				t.Errorf("Unmarshal(minimal) error = %v, wantErr %t", err, tt.wantStrict)
			}
		})
	}
}

func TestRequireSortedSetOf(t *testing.T) {
	t.Parallel()
	// Compare right-zero-padded encodings per X.696 §31.8:
	// - {0x02, 0x01, 0x00} vs {0x01, 0x02}: 0x01 < 0x02 so len-1 {0x02} sorts before len-2 {0x01, 0x00}.
	// With fixed-size OCTET STRINGs of different lengths inside a CHOICE, or
	// variable-size OCTET STRINGs where a shorter element shares a prefix with a
	// longer element, zero-padding determines order.
	set := asn1.SetOf[[]byte]{
		{0x02},
		{0x01, 0x05},
		{0x01},
		{0x01, 0x00},
	}
	// Variable-size OCTET STRING encodings:
	//   {0x02}       -> 01 02
	//   {0x01, 0x05} -> 02 01 05
	//   {0x01}       -> 01 01
	//   {0x01, 0x00} -> 02 01 00
	// Sorted order: 01 01, 01 02, 02 01 00, 02 01 05.
	wantSorted := []byte{
		0x01, 0x04,
		0x01, 0x01,
		0x01, 0x02,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x05,
	}
	got, err := oer.Marshal(set, oer.RequireSortedSetOf(true))
	if err != nil || !bytes.Equal(got, wantSorted) {
		t.Fatalf("Marshal(sorted) = (% X, %v), want % X", got, err, wantSorted)
	}
}
