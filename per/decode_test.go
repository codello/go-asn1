package per

import (
	"encoding/hex"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func assertNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func assertEqual[T comparable](t *testing.T, want, got T, msg string) {
	t.Helper()
	if got != want {
		t.Errorf("%s: want %v, got %v", msg, want, got)
	}
}

// ---------------------------------------------------------------------------
// bitsNeeded
// ---------------------------------------------------------------------------

func TestBitsNeeded(t *testing.T) {
	tests := []struct {
		rng  uint64
		want int
	}{
		{0, 0},
		{1, 0},
		{2, 1},
		{3, 2},
		{4, 2},
		{8, 3},
		{16, 4},
		{32, 5},
		{35, 6},
		{98, 7},
		{256, 8},
		{65536, 16},
	}
	for _, tt := range tests {
		got := bitsNeeded(tt.rng)
		if got != tt.want {
			t.Errorf("bitsNeeded(%d) = %d, want %d", tt.rng, got, tt.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Constrained whole number — UPER
// ---------------------------------------------------------------------------

func TestConstrainedWholeNumberUPER(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		lb   int64
		ub   int64
		want int64
	}{
		{"single value", []byte{}, 5, 5, 5},
		{"range 2 val=0", []byte{0x00}, 0, 1, 0},
		{"range 2 val=1", []byte{0x80}, 0, 1, 1},
		{"range 32 val=3", []byte{0x10}, 1, 32, 3},         // 00010 -> 2 + 1
		{"range 98 val=45", []byte{0x5A}, 0, 97, 45},       // 0101101x -> 45
		{"range 35 val=11", []byte{0x2C}, 0, 34, 11},       // 001011xx -> 11
		{"range 256 val=0", []byte{0x00, 0x00}, 0, 255, 0}, // 8 bits
		{"range 256 val=255", []byte{0xFF, 0x00}, 0, 255, 255},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bb := NewBitBuffer(tt.data, false)
			got, err := decodeConstrainedWholeNumberRange(bb, tt.lb, tt.ub)
			assertNoErr(t, err)
			assertEqual(t, tt.want, got, "value")
		})
	}
}

// ---------------------------------------------------------------------------
// Constrained whole number — APER
// ---------------------------------------------------------------------------

func TestConstrainedWholeNumberAPER(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		lb   int64
		ub   int64
		want int64
	}{
		{"single value", []byte{}, 5, 5, 5},
		// range ≤ 255: bit-field, no alignment
		{"range 3 val=1", []byte{0x40}, 0, 2, 1},     // 01 -> 1
		{"range 16 val=10", []byte{0xA0}, 0, 15, 10}, // 1010 -> 10
		// range == 256: 1 octet, aligned
		{"range 256 val=18", []byte{0x12}, 0, 255, 18},
		{"range 256 val=0", []byte{0x00}, 0, 255, 0},
		// range ≤ 65536: 2 octets, aligned
		{"range 65536 val=3", []byte{0x00, 0x03}, 0, 65535, 3},
		{"range 65536 val=1000", []byte{0x03, 0xE8}, 0, 65535, 1000},
		// range 256 with lb offset
		{"range 256 lb=100 val=200", []byte{0x64}, 100, 355, 200}, // 0x64=100, 100+100=200
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bb := NewBitBuffer(tt.data, true)
			got, err := decodeConstrainedWholeNumberRange(bb, tt.lb, tt.ub)
			assertNoErr(t, err)
			assertEqual(t, tt.want, got, "value")
		})
	}
}

// ---------------------------------------------------------------------------
// Large range APER (range > 65536) — X.691 §12.2.2(d)
// ---------------------------------------------------------------------------

func TestRangeLargeAPER(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		lb   int64
		rng  int64
		want int64
	}{
		// MME-UE-S1AP-ID: INTEGER (0..4294967295), range=2^32
		// length [1..4] (2 bits) = 3 -> 4 bytes, then 4 bytes of value
		{
			"MME-UE-S1AP-ID",
			[]byte{0xC0, 0x04, 0x50, 0x05, 0xEB},
			0, 4294967296,
			72353259,
		},
		// eNB-UE-S1AP-ID: INTEGER (0..16777215), range=2^24
		// length [1..3] (2 bits) = 2 -> 3 bytes, then 3 bytes of value
		{
			"eNB-UE-S1AP-ID",
			[]byte{0x80, 0x34, 0x30, 0xA3},
			0, 16777216,
			3420323,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bb := NewBitBuffer(tt.data, true)
			got, err := decodeRangeLargeAPER(bb, tt.lb, tt.rng)
			assertNoErr(t, err)
			assertEqual(t, tt.want, got, "value")
		})
	}
}

// ---------------------------------------------------------------------------
// Unconstrained length determinant — X.691 §11.9
// ---------------------------------------------------------------------------

func TestUnconstrainedLength(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		aper bool
		want int64
	}{
		// 0xxxxxxx: 0..127
		{"short 0", []byte{0x00}, true, 0},
		{"short 5", []byte{0x05}, true, 5},
		{"short 26", []byte{0x1A}, true, 26},
		{"short 127", []byte{0x7F}, true, 127},
		// 10xxxxxx xxxxxxxx: 128..16383
		{"medium 128", []byte{0x80, 0x80}, true, 128},
		{"medium 1000", []byte{0x83, 0xE8}, true, 1000},
		{"medium 16383", []byte{0xBF, 0xFF}, true, 16383},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bb := NewBitBuffer(tt.data, tt.aper)
			got, err := decodeUnconstrainedLength(bb)
			assertNoErr(t, err)
			assertEqual(t, tt.want, got, "length")
		})
	}
}

func TestUnconstrainedLengthFragment(t *testing.T) {
	// 11000001 -> fragment multiplier 1
	bb := NewBitBuffer([]byte{0xC1}, true)
	got, err := decodeUnconstrainedLength(bb)
	assertNoErr(t, err)
	if got >= 0 {
		t.Fatalf("expected negative (fragment marker), got %d", got)
	}
	assertEqual(t, int64(-1), got, "fragment multiplier")
}

func TestUnconstrainedLengthInvalidFragment(t *testing.T) {
	// 11000000 -> fragment multiplier 0 (invalid, must be 1..4)
	bb := NewBitBuffer([]byte{0xC0}, true)
	_, err := decodeUnconstrainedLength(bb)
	if err == nil {
		t.Fatal("expected error for invalid fragment multiplier 0")
	}
}

// ---------------------------------------------------------------------------
// Unconstrained whole number (2's complement) — X.691 §11.8
// ---------------------------------------------------------------------------

func TestUnconstrainedWholeNumber(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want int64
	}{
		// length=1, value=0
		{"zero", []byte{0x01, 0x00}, 0},
		// length=1, value=42
		{"positive 42", []byte{0x01, 0x2A}, 42},
		// length=1, value=-1 (0xFF sign-extended)
		{"negative -1", []byte{0x01, 0xFF}, -1},
		// length=2, value=256
		{"positive 256", []byte{0x02, 0x01, 0x00}, 256},
		// length=2, value=-256 (0xFF00)
		{"negative -256", []byte{0x02, 0xFF, 0x00}, -256},
		// length=0
		{"length zero", []byte{0x00}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bb := NewBitBuffer(tt.data, true)
			got, err := decodeUnconstrainedWholeNumber(bb)
			assertNoErr(t, err)
			assertEqual(t, tt.want, got, "value")
		})
	}
}

// ---------------------------------------------------------------------------
// Semi-constrained whole number — X.691 §11.7
// ---------------------------------------------------------------------------

func TestSemiConstrainedWholeNumber(t *testing.T) {
	// lb=10, length=1, encoded_value=5 -> result = 10+5 = 15
	bb := NewBitBuffer([]byte{0x01, 0x05}, true)
	got, err := decodeSemiConstrainedWholeNumber(bb, 10)
	assertNoErr(t, err)
	assertEqual(t, int64(15), got, "semi-constrained")
}

// ---------------------------------------------------------------------------
// Normally small non-negative — X.691 §11.6
// ---------------------------------------------------------------------------

func TestNormallySmallNonNegative(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want int64
	}{
		// Format: 0 + 6 bits value (7 bits total)
		// val=0: 0_000000_0 = 0x00
		{"val 0", []byte{0x00}, 0},
		// val=1: 0_000001_0 = 00000010 = 0x02
		{"val 1", []byte{0x02}, 1},
		// val=63: 0_111111_0 = 01111110 = 0x7E
		{"val 63", []byte{0x7E}, 63},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bb := NewBitBuffer(tt.data, false)
			got, err := decodeNormallySmallNonNegative(bb)
			assertNoErr(t, err)
			assertEqual(t, tt.want, got, "value")
		})
	}
}

func TestNormallySmallNonNegativeSmallValues(t *testing.T) {
	// 0 + 6 bits for values 0..63
	// bit pattern: 0 VVVVVV (7 bits total)
	for _, val := range []int64{0, 1, 15, 32, 63} {
		// Construct byte: 0 + val in 6 bits + trailing padding
		bits := uint8(val << 1) // shift left 1 for trailing bit
		bb := NewBitBuffer([]byte{bits}, false)
		got, err := decodeNormallySmallNonNegative(bb)
		assertNoErr(t, err)
		assertEqual(t, val, got, "normally-small")
	}
}

// ---------------------------------------------------------------------------
// DecodeChoiceIndex — X.691 §22/§23
// ---------------------------------------------------------------------------

func TestDecodeChoiceIndex(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		numRoot int
		ext     bool
		wantIdx int
		wantExt bool
	}{
		// Non-extensible, 2 alternatives: 1 bit
		{"2 alts idx=0", []byte{0x00}, 2, false, 0, false},
		{"2 alts idx=1", []byte{0x80}, 2, false, 1, false},
		// Non-extensible, 16 alternatives: 4 bits
		{"16 alts idx=1", []byte{0x10}, 16, false, 1, false},
		{"16 alts idx=15", []byte{0xF0}, 16, false, 15, false},
		// Extensible, root: ext_bit=0 + index
		{"ext 2 alts idx=0", []byte{0x00}, 2, true, 0, false}, // 0 + 0
		{"ext 2 alts idx=1", []byte{0x40}, 2, true, 1, false}, // 0 + 1
		// Extensible, extension chosen: ext_bit=1 + normally-small
		{"ext chosen idx=0", []byte{0x80, 0x00}, 2, true, 0, true}, // 1 + 0_000000
		// Single alternative, no index bits
		{"1 alt", []byte{}, 1, false, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bb := NewBitBuffer(tt.data, false) // UPER
			idx, isExt, err := DecodeChoiceIndex(bb, tt.numRoot, tt.ext)
			assertNoErr(t, err)
			assertEqual(t, tt.wantIdx, idx, "index")
			assertEqual(t, tt.wantExt, isExt, "isExtension")
		})
	}
}

// ---------------------------------------------------------------------------
// Unmarshal — BOOLEAN
// ---------------------------------------------------------------------------

func TestUnmarshalBool(t *testing.T) {
	type Flags struct {
		A bool
		B bool
		C bool
	}
	// A=1, B=0, C=1, pad=00000 -> 10100000 = 0xA0
	var result Flags
	assertNoErr(t, UnmarshalUPER([]byte{0xA0}, &result))
	assertEqual(t, true, result.A, "A")
	assertEqual(t, false, result.B, "B")
	assertEqual(t, true, result.C, "C")
}

// ---------------------------------------------------------------------------
// Unmarshal — INTEGER (constrained)
// ---------------------------------------------------------------------------

func TestUnmarshalConstrainedInteger(t *testing.T) {
	type PCell struct {
		RsrpResult int `asn1:"valueLB:0,valueUB:97"`
		RsrqResult int `asn1:"valueLB:0,valueUB:34"`
	}
	// rsrp=45 (7 bits: 0101101) + rsrq=11 (6 bits: 001011) + pad(000)
	// 0101101 001011 000 = 01011010 01011000 = 0x5A 0x58
	var result PCell
	assertNoErr(t, UnmarshalUPER([]byte{0x5A, 0x58}, &result))
	assertEqual(t, 45, result.RsrpResult, "rsrp")
	assertEqual(t, 11, result.RsrqResult, "rsrq")
}

func TestUnmarshalAPERConstrainedInteger(t *testing.T) {
	type Info struct {
		Code int `asn1:"valueLB:0,valueUB:255"`
		Crit int `asn1:"valueLB:0,valueUB:2"`
	}
	// Code=18 (range=256: 1 byte aligned) + Crit=1 (range=3: 2 bits) + pad
	// 0x12 0x40
	var result Info
	assertNoErr(t, UnmarshalAPER([]byte{0x12, 0x40}, &result))
	assertEqual(t, 18, result.Code, "code")
	assertEqual(t, 1, result.Crit, "crit")
}

func TestUnmarshalUnsignedInteger(t *testing.T) {
	type Msg struct {
		Val uint16 `asn1:"valueLB:0,valueUB:97"`
	}
	// val=45 -> 0101101 + pad -> 0x5A
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0x5A}, &result))
	assertEqual(t, uint16(45), result.Val, "unsigned val")
}

// ---------------------------------------------------------------------------
// Unmarshal — INTEGER (extensible)
// ---------------------------------------------------------------------------

func TestUnmarshalExtensibleInteger(t *testing.T) {
	type Msg struct {
		Val int `asn1:"valueLB:0,valueUB:100,valueExt"`
	}
	// ext=0, then constrained [0..100], range=101, 7 bits: val=50 = 0110010
	// 0 0110010 0 = 0x32 0x00... wait
	// bits: 0 0110010 (8 bits) = 00110010 = 0x32
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0x32}, &result))
	assertEqual(t, 50, result.Val, "extensible int root")
}

// ---------------------------------------------------------------------------
// Unmarshal — ENUMERATED
// ---------------------------------------------------------------------------

func TestUnmarshalEnumerated(t *testing.T) {
	type Msg struct {
		Kind int `asn1:"enumerated,valueLB:0,valueUB:2,valueExt"`
	}
	// ext=0, constrained [0..2], range=3, 2 bits: val=1 -> 01
	// total: 0 01 00000 = 00100000 = 0x20
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0x20}, &result))
	assertEqual(t, 1, result.Kind, "enumerated root")
}

func TestUnmarshalEnumeratedUint(t *testing.T) {
	type Msg struct {
		Kind uint8 `asn1:"enumerated,valueLB:0,valueUB:2"`
	}
	// No ext, constrained [0..2], range=3, 2 bits: val=2 -> 10
	// 10 000000 = 0x80
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0x80}, &result))
	assertEqual(t, uint8(2), result.Kind, "enumerated uint")
}

// ---------------------------------------------------------------------------
// Unmarshal — OCTET STRING
// ---------------------------------------------------------------------------

func TestUnmarshalOctetStringFixed(t *testing.T) {
	type Msg struct {
		Data []byte `asn1:"sizeLB:3,sizeUB:3"`
	}
	// Fixed 3-byte OCTET STRING: no length, just 3 bytes (UPER: inline bits)
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0xAB, 0xCD, 0xEF}, &result))
	if len(result.Data) != 3 || result.Data[0] != 0xAB || result.Data[1] != 0xCD || result.Data[2] != 0xEF {
		t.Errorf("expected [AB CD EF], got %X", result.Data)
	}
}

func TestUnmarshalOctetStringFixedAPER_Short(t *testing.T) {
	type Msg struct {
		Data []byte `asn1:"sizeLB:2,sizeUB:2"`
	}
	// APER fixed ≤ 2 bytes: NO alignment, inline bits
	var result Msg
	assertNoErr(t, UnmarshalAPER([]byte{0xAB, 0xCD}, &result))
	if len(result.Data) != 2 || result.Data[0] != 0xAB || result.Data[1] != 0xCD {
		t.Errorf("expected [AB CD], got %X", result.Data)
	}
}

func TestUnmarshalOctetStringVariable(t *testing.T) {
	type Msg struct {
		Data []byte `asn1:"sizeLB:1,sizeUB:10"`
	}
	// Variable length [1..10], range=10, bitsNeeded(10)=4 bits
	// length=3 -> 0010, then 3 bytes: AA BB CC
	// UPER: 0010 10101010 10111011 11001100 ...
	// 0010 1010 = 0x2A, 1010 1011 = 0xAB, 1011 1100 = 0xBC, 1100 xxxx = 0xC0
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0x2A, 0xAB, 0xBC, 0xC0}, &result))
	if len(result.Data) != 3 || result.Data[0] != 0xAA || result.Data[1] != 0xBB || result.Data[2] != 0xCC {
		t.Errorf("expected [AA BB CC], got %X", result.Data)
	}
}

// ---------------------------------------------------------------------------
// Unmarshal — BIT STRING
// ---------------------------------------------------------------------------

func TestUnmarshalBitStringFixed(t *testing.T) {
	type Msg struct {
		Bits asn1.BitString `asn1:"sizeLB:8,sizeUB:8"`
	}
	// Fixed 8-bit BIT STRING, no length
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0xA5}, &result))
	assertEqual(t, 8, result.Bits.BitLength, "bitLen")
	if result.Bits.Bytes[0] != 0xA5 {
		t.Errorf("expected 0xA5, got 0x%X", result.Bits.Bytes[0])
	}
}

func TestUnmarshalBitStringVariable(t *testing.T) {
	type Msg struct {
		Bits asn1.BitString `asn1:"sizeLB:1,sizeUB:16"`
	}
	// Variable [1..16], range=16, 4 bits for length
	// length=4 -> 0011, then 4 bits: 1010
	// 0011 1010 xxxx xxxx = 0x3A
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0x3A}, &result))
	assertEqual(t, 4, result.Bits.BitLength, "bitLen")
	// The 4 bits should be 1010 = 0xA0 (left-aligned in byte)
	if result.Bits.Bytes[0] != 0xA0 {
		t.Errorf("expected 0xA0, got 0x%X", result.Bits.Bytes[0])
	}
}

// ---------------------------------------------------------------------------
// Unmarshal — NULL
// ---------------------------------------------------------------------------

func TestUnmarshalNull(t *testing.T) {
	type Msg struct {
		N asn1.Null
		V int `asn1:"valueLB:0,valueUB:7"`
	}
	// NULL consumes 0 bits. V=5 (3 bits: 101) + pad
	// 10100000 = 0xA0
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0xA0}, &result))
	assertEqual(t, 5, result.V, "value after null")
}

// ---------------------------------------------------------------------------
// Unmarshal — SEQUENCE with OPTIONAL
// ---------------------------------------------------------------------------

func TestUnmarshalSequenceOptional(t *testing.T) {
	type Inner struct {
		A int  `asn1:"valueLB:0,valueUB:7"`
		B *int `asn1:"valueLB:0,valueUB:7,optional"`
		C int  `asn1:"valueLB:0,valueUB:7"`
	}
	// Optional bitmap: B present -> 1
	// A=3 (011), B=5 (101), C=7 (111)
	// bitmap=1, A=011, B=101, C=111 -> 1 011 101 111 xxxxxx
	// 10111011 11xxxxxx = 0xBB 0xC0
	var result Inner
	assertNoErr(t, UnmarshalUPER([]byte{0xBB, 0xC0}, &result))
	assertEqual(t, 3, result.A, "A")
	if result.B == nil {
		t.Fatal("B should not be nil")
	}
	assertEqual(t, 5, *result.B, "B")
	assertEqual(t, 7, result.C, "C")
}

func TestUnmarshalSequenceOptionalAbsent(t *testing.T) {
	type Inner struct {
		A int  `asn1:"valueLB:0,valueUB:7"`
		B *int `asn1:"valueLB:0,valueUB:7,optional"`
		C int  `asn1:"valueLB:0,valueUB:7"`
	}
	// Optional bitmap: B absent -> 0
	// A=3 (011), C=7 (111)
	// bitmap=0, A=011, C=111 -> 0 011 111 x = 00111110 = 0x3E
	var result Inner
	assertNoErr(t, UnmarshalUPER([]byte{0x3E}, &result))
	assertEqual(t, 3, result.A, "A")
	if result.B != nil {
		t.Error("B should be nil")
	}
	assertEqual(t, 7, result.C, "C")
}

// ---------------------------------------------------------------------------
// Unmarshal — SEQUENCE with extension marker
// ---------------------------------------------------------------------------

func TestUnmarshalSequenceExtensible(t *testing.T) {
	type Inner struct {
		asn1.Extensible
		A int `asn1:"valueLB:0,valueUB:7"`
		B int `asn1:"valueLB:0,valueUB:7"`
	}
	// ext=0, A=3 (011), B=5 (101)
	// 0 011 101 x = 00111010 = 0x3A
	var result Inner
	assertNoErr(t, UnmarshalUPER([]byte{0x3A}, &result))
	assertEqual(t, 3, result.A, "A")
	assertEqual(t, 5, result.B, "B")
}

// ---------------------------------------------------------------------------
// Unmarshal — SEQUENCE OF
// ---------------------------------------------------------------------------

func TestUnmarshalSequenceOf(t *testing.T) {
	type Item struct {
		Val int `asn1:"valueLB:0,valueUB:7"`
	}
	type Msg struct {
		Items []Item `asn1:"sizeLB:1,sizeUB:4"`
	}
	// Length [1..4], range=4, 2 bits: count=2 -> 01
	// Item[0].Val=3 (011), Item[1].Val=5 (101)
	// 01 011 101 = 01011101 = 0x5D
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0x5D}, &result))
	assertEqual(t, 2, len(result.Items), "count")
	assertEqual(t, 3, result.Items[0].Val, "item0")
	assertEqual(t, 5, result.Items[1].Val, "item1")
}

// ---------------------------------------------------------------------------
// Unmarshal — pointer field
// ---------------------------------------------------------------------------

func TestUnmarshalPointer(t *testing.T) {
	type Msg struct {
		Val *int `asn1:"valueLB:0,valueUB:7"`
	}
	// val=6 (110) + pad -> 11000000 = 0xC0
	var result Msg
	assertNoErr(t, UnmarshalUPER([]byte{0xC0}, &result))
	if result.Val == nil {
		t.Fatal("Val should not be nil")
	}
	assertEqual(t, 6, *result.Val, "pointer val")
}

// ---------------------------------------------------------------------------
// Unmarshal — error cases
// ---------------------------------------------------------------------------

func TestUnmarshalRequiresPointer(t *testing.T) {
	var val int
	err := UnmarshalUPER([]byte{0x00}, val)
	if err == nil {
		t.Fatal("expected error for non-pointer")
	}
}

func TestUnmarshalUnsupportedType(t *testing.T) {
	var val map[string]int
	err := UnmarshalUPER([]byte{0x00}, &val)
	if err == nil {
		t.Fatal("expected error for unsupported type")
	}
}

func TestUnmarshalNegativeForUnsigned(t *testing.T) {
	type Msg struct {
		Val uint8
	}
	// Unconstrained integer: length=1, value=0xFF (-1 signed)
	var result Msg
	err := UnmarshalUPER([]byte{0x01, 0xFF}, &result)
	if err == nil {
		t.Fatal("expected error for negative value in unsigned field")
	}
}

func TestUnmarshalInvalidRange(t *testing.T) {
	bb := NewBitBuffer([]byte{0x00}, false)
	_, err := decodeConstrainedWholeNumberRange(bb, 10, 5) // lb > ub
	if err == nil {
		t.Fatal("expected error for invalid range")
	}
}

// ---------------------------------------------------------------------------
// FieldParameters parsing
// ---------------------------------------------------------------------------

func TestFieldParametersParsing(t *testing.T) {
	params := internal.ParseFieldParameters("valueLB:0,valueUB:97,optional")
	if params.ValueLB == nil || *params.ValueLB != 0 {
		t.Errorf("valueLB: want 0, got %v", params.ValueLB)
	}
	if params.ValueUB == nil || *params.ValueUB != 97 {
		t.Errorf("valueUB: want 97, got %v", params.ValueUB)
	}
	if !params.Optional {
		t.Error("expected Optional=true")
	}

	params2 := internal.ParseFieldParameters("sizeLB:1,sizeUB:65535,sizeExt,enumerated")
	if params2.SizeLB == nil || *params2.SizeLB != 1 {
		t.Errorf("sizeLB: want 1, got %v", params2.SizeLB)
	}
	if params2.SizeUB == nil || *params2.SizeUB != 65535 {
		t.Errorf("sizeUB: want 65535, got %v", params2.SizeUB)
	}
	if !params2.SizeExtensible {
		t.Error("expected SizeExtensible=true")
	}
	if !params2.Enumerated {
		t.Error("expected Enumerated=true")
	}
}

func TestFieldParametersOpenType(t *testing.T) {
	params := internal.ParseFieldParameters("openType,referenceField:typeId")
	if !params.OpenType {
		t.Error("expected OpenType=true")
	}
	assertEqual(t, "typeId", params.ReferenceField, "referenceField")
}

// ---------------------------------------------------------------------------
// Real-world PDU traces — UPER (LTE-RRC MeasurementReport)
// ---------------------------------------------------------------------------

// TestUPER_MeasurementReport traces UPER decoding of a real LTE-RRC
// MeasurementReport PDU (pdu_hex: "08012d2c") using low-level primitives.
// Expected: measId=3, rsrpResult=45, rsrqResult=11
func TestUPER_MeasurementReport(t *testing.T) {
	data, _ := hex.DecodeString("08012d2c")
	bb := NewBitBuffer(data, false) // UPER

	// UL-DCCH-MessageType CHOICE (2 root alts, no ext marker)
	idx, err := decodeConstrainedWholeNumberRange(bb, 0, 1)
	assertNoErr(t, err)
	assertEqual(t, int64(0), idx, "choice c1")

	// c1 outer CHOICE (16 alts)
	idx, err = decodeConstrainedWholeNumberRange(bb, 0, 15)
	assertNoErr(t, err)
	assertEqual(t, int64(1), idx, "measurementReport")

	// MeasurementReport SEQUENCE ext bit
	ext, err := bb.ReadBool()
	assertNoErr(t, err)
	assertEqual(t, false, ext, "MeasReport ext")

	// criticalExtensions CHOICE (2 alts)
	idx, err = decodeConstrainedWholeNumberRange(bb, 0, 1)
	assertNoErr(t, err)
	assertEqual(t, int64(0), idx, "criticalExt c1")

	// c1 inner CHOICE (8 alts)
	idx, err = decodeConstrainedWholeNumberRange(bb, 0, 7)
	assertNoErr(t, err)
	assertEqual(t, int64(0), idx, "measReport-r8")

	// MeasurementReport-r8-IEs ext bit
	ext, err = bb.ReadBool()
	assertNoErr(t, err)
	assertEqual(t, false, ext, "r8-IEs ext")

	// MeasResults ext bit
	ext, err = bb.ReadBool()
	assertNoErr(t, err)
	assertEqual(t, false, ext, "MeasResults ext")

	// No optional bitmap (0 OPTIONAL root fields in MeasResults)

	// measId: INTEGER (1..32)
	measId, err := decodeConstrainedWholeNumberRange(bb, 1, 32)
	assertNoErr(t, err)
	assertEqual(t, int64(3), measId, "measId")

	// rsrpResult: INTEGER (0..97)
	rsrp, err := decodeConstrainedWholeNumberRange(bb, 0, 97)
	assertNoErr(t, err)
	assertEqual(t, int64(45), rsrp, "rsrpResult")

	// rsrqResult: INTEGER (0..34)
	rsrq, err := decodeConstrainedWholeNumberRange(bb, 0, 34)
	assertNoErr(t, err)
	assertEqual(t, int64(11), rsrq, "rsrqResult")

	if bb.BitsRemaining() > 7 {
		t.Errorf("expected at most 7 padding bits, got %d", bb.BitsRemaining())
	}
}

// ---------------------------------------------------------------------------
// Real-world PDU traces — APER (S1AP InitiatingMessage)
// ---------------------------------------------------------------------------

func TestAPER_S1AP_InitiatingMessage(t *testing.T) {
	data, _ := hex.DecodeString("0012401a00000300000005c0045005eb00080004803430a3000240020280")
	bb := NewBitBuffer(data, true)

	// S1AP-PDU CHOICE (extensible, 3 root alts)
	ext, err := bb.ReadBool()
	assertNoErr(t, err)
	assertEqual(t, false, ext, "S1AP-PDU ext")

	idx, err := decodeConstrainedWholeNumberRange(bb, 0, 2)
	assertNoErr(t, err)
	assertEqual(t, int64(0), idx, "initiatingMessage")

	// procedureCode: INTEGER (0..255)
	procCode, err := decodeConstrainedWholeNumberRange(bb, 0, 255)
	assertNoErr(t, err)
	assertEqual(t, int64(18), procCode, "procedureCode")

	// criticality: ENUMERATED {reject, ignore, notify}
	crit, err := decodeConstrainedWholeNumberRange(bb, 0, 2)
	assertNoErr(t, err)
	assertEqual(t, int64(1), crit, "criticality")

	// OPEN TYPE: align + length + content
	bb.Align()
	openLen, err := decodeUnconstrainedLength(bb)
	assertNoErr(t, err)
	assertEqual(t, int64(26), openLen, "open type length")

	// Inside open type: SEQUENCE ext bit
	bb.Align()
	seqExt, err := bb.ReadBool()
	assertNoErr(t, err)
	assertEqual(t, false, seqExt, "UEContextRelease ext")

	// protocolIEs count: SIZE (0..65535)
	bb.Align()
	ieCount, err := decodeConstrainedWholeNumberRange(bb, 0, 65535)
	assertNoErr(t, err)
	assertEqual(t, int64(3), ieCount, "IE count")

	// IE 1: id=0 (MME-UE-S1AP-ID)
	ieID, err := decodeConstrainedWholeNumberRange(bb, 0, 65535)
	assertNoErr(t, err)
	assertEqual(t, int64(0), ieID, "IE1 id")

	ieCrit, err := decodeConstrainedWholeNumberRange(bb, 0, 2)
	assertNoErr(t, err)
	assertEqual(t, int64(0), ieCrit, "IE1 criticality")

	bb.Align()
	ie1Len, err := decodeUnconstrainedLength(bb)
	assertNoErr(t, err)
	assertEqual(t, int64(5), ie1Len, "IE1 value length")

	bb.Align()
	mmeID, err := decodeRangeLargeAPER(bb, 0, 4294967296)
	assertNoErr(t, err)
	assertEqual(t, int64(72353259), mmeID, "MME-UE-S1AP-ID")

	// IE 2: id=8 (eNB-UE-S1AP-ID)
	ieID, err = decodeConstrainedWholeNumberRange(bb, 0, 65535)
	assertNoErr(t, err)
	assertEqual(t, int64(8), ieID, "IE2 id")

	ieCrit, err = decodeConstrainedWholeNumberRange(bb, 0, 2)
	assertNoErr(t, err)
	assertEqual(t, int64(0), ieCrit, "IE2 criticality")

	bb.Align()
	ie2Len, err := decodeUnconstrainedLength(bb)
	assertNoErr(t, err)
	assertEqual(t, int64(4), ie2Len, "IE2 value length")

	bb.Align()
	enbID, err := decodeRangeLargeAPER(bb, 0, 16777216)
	assertNoErr(t, err)
	assertEqual(t, int64(3420323), enbID, "eNB-UE-S1AP-ID")

	// IE 3: id=2 (Cause)
	ieID, err = decodeConstrainedWholeNumberRange(bb, 0, 65535)
	assertNoErr(t, err)
	assertEqual(t, int64(2), ieID, "IE3 id")

	ieCrit, err = decodeConstrainedWholeNumberRange(bb, 0, 2)
	assertNoErr(t, err)
	assertEqual(t, int64(1), ieCrit, "IE3 criticality")

	bb.Align()
	ie3Len, err := decodeUnconstrainedLength(bb)
	assertNoErr(t, err)
	assertEqual(t, int64(2), ie3Len, "IE3 value length")
}

// ---------------------------------------------------------------------------
// Bulk validation — 50 real UPER MeasurementReport PDUs
// ---------------------------------------------------------------------------

func TestUPER_BulkMeasurementReport(t *testing.T) {
	type testCase struct {
		hex    string
		measId int64
		rsrp   int64
		rsrq   int64
		hasExt bool
	}

	cases := []testCase{
		{"08012d2c", 3, 45, 11, false},
		{"0810ad2c06cdab1c", 2, 45, 11, true},
		{"0830a8340181a7303e000800325142524bc500", 2, 40, 13, true},
		{"0810ae2c1025ac211e6a82", 2, 46, 11, true},
		{"08033438", 7, 52, 14, false},
		{"0810aa3c0181a408", 2, 42, 15, true},
		{"08342f241031aa19b46a040f8002000c94569892b300", 9, 47, 9, true},
		{"08101100006916", 1, 17, 0, true},
		{"0834ac480069a03042001928ae49242880", 10, 44, 18, true},
		{"08302c00006931088064a2d474930600", 1, 44, 0, true},
		{"0825ac4842001928a92d256580", 12, 44, 18, false},
		{"0820a6343a001a114268", 2, 38, 13, false},
		{"0812221400279f000a049d00", 5, 34, 5, true},
		{"0834af2806d1a6143e00080032515c6a4acc00", 10, 47, 10, true},
		{"0810bf3406d1bc18", 2, 63, 13, true},
		{"0810a83416cda6286067c0", 2, 40, 13, true},
		{"08013130", 3, 49, 12, false},
		{"0810a6300025a108", 2, 38, 12, true},
		{"0810ae3c0025a808", 2, 46, 15, true},
		{"0810af300039aa0c", 2, 47, 12, true},
		{"08013138", 3, 49, 14, false},
		{"0812a83416d1a40d1de8000281268000", 6, 40, 13, true},
		{"0830ab340025aa282a0068455160", 2, 43, 13, true},
		{"0830a13c00699a000e02000c944d9e92e3c0", 2, 33, 15, true},
		{"0810b1300181ad14", 2, 49, 12, true},
		{"0810ab3c1069a40809e8c00281274000", 2, 43, 15, true},
		{"0810a7200181a510", 2, 39, 8, true},
		{"0800ae2c", 2, 46, 11, false},
		{"0824aa183e0008003251400249c500", 10, 42, 6, false},
		{"0810a73c16d1a0011d67c8", 2, 39, 15, true},
		{"0800ac3c", 2, 44, 15, false},
		{"0801282c", 3, 40, 11, false},
		{"0810a82c0025a624", 2, 40, 11, true},
		{"0810a62c0025a51c", 2, 38, 11, true},
		{"082131503a001a1160a8", 3, 49, 20, false},
		{"0810af3016d1aa0d1f6a48", 2, 47, 12, true},
		{"0810a02010699d08096741", 2, 32, 8, true},
		{"0810a02424799f1c1a67420259d040", 2, 32, 9, true},
		{"0810aa28047dab30", 2, 42, 10, true},
		{"081223340025a120", 5, 35, 13, true},
		{"0810a8180069aa24", 2, 40, 6, true},
		{"08101e08006921", 1, 30, 2, true},
		{"0810210c06cd27", 1, 33, 3, true},
		{"0810a10c06cda734", 2, 33, 3, true},
		{"08213b482201928b33d2707800", 3, 59, 18, false},
		{"0830a82806d1a30c420019289f35268800", 2, 40, 10, true},
		{"08042e24", 9, 46, 9, false},
		{"0813ae240025aa04", 8, 46, 9, true},
		{"081129200181a60c", 3, 41, 8, true},
		{"0830a00c255d9b01de66c06cd9a00160100034227820", 2, 32, 3, true},
	}

	for i, tc := range cases {
		data, err := hex.DecodeString(tc.hex)
		if err != nil {
			t.Fatalf("case %d: bad hex: %v", i, err)
		}
		bb := NewBitBuffer(data, false)

		// Navigate LTE-RRC message structure to MeasResults
		decodeConstrainedWholeNumberRange(bb, 0, 1)  // UL-DCCH-MessageType
		decodeConstrainedWholeNumberRange(bb, 0, 15) // c1 outer
		bb.ReadBool()                                // MeasurementReport ext
		decodeConstrainedWholeNumberRange(bb, 0, 1)  // criticalExtensions
		decodeConstrainedWholeNumberRange(bb, 0, 7)  // c1 inner
		bb.ReadBool()                                // r8-IEs ext
		ext, _ := bb.ReadBool()                      // MeasResults ext

		if ext != tc.hasExt {
			t.Errorf("case %d (%s): ext: got %v, want %v", i, tc.hex, ext, tc.hasExt)
			continue
		}

		measId, _ := decodeConstrainedWholeNumberRange(bb, 1, 32)
		rsrp, _ := decodeConstrainedWholeNumberRange(bb, 0, 97)
		rsrq, _ := decodeConstrainedWholeNumberRange(bb, 0, 34)

		if measId != tc.measId {
			t.Errorf("case %d (%s): measId: got %d, want %d", i, tc.hex, measId, tc.measId)
		}
		if rsrp != tc.rsrp {
			t.Errorf("case %d (%s): rsrp: got %d, want %d", i, tc.hex, rsrp, tc.rsrp)
		}
		if rsrq != tc.rsrq {
			t.Errorf("case %d (%s): rsrq: got %d, want %d", i, tc.hex, rsrq, tc.rsrq)
		}
	}
}
