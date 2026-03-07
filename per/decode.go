package per

import (
	"fmt"
	"math/bits"
	"reflect"

	"codello.dev/asn1"
	"codello.dev/asn1/internal"
)

var (
	bitStringType = reflect.TypeFor[asn1.BitString]()
	nullType      = reflect.TypeFor[asn1.Null]()
)

// Unmarshal decodes PER-encoded data into v. The mode (APER/UPER) is
// determined by the aligned parameter.
func Unmarshal(data []byte, v interface{}, aligned bool) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("per: Unmarshal requires a non-nil pointer")
	}
	bb := NewBitBuffer(data, aligned)
	return decodeValue(bb, rv.Elem(), internal.FieldParameters{})
}

// UnmarshalAPER decodes APER (Aligned PER) encoded data into v.
func UnmarshalAPER(data []byte, v interface{}) error {
	return Unmarshal(data, v, true)
}

// UnmarshalUPER decodes UPER (Unaligned PER) encoded data into v.
func UnmarshalUPER(data []byte, v interface{}) error {
	return Unmarshal(data, v, false)
}

// decodeValue dispatches to the appropriate type decoder.
func decodeValue(bb *BitBuffer, v reflect.Value, params internal.FieldParameters) error {
	// Check for PER decoder interface
	if v.CanAddr() {
		if dec, ok := v.Addr().Interface().(PerDecoder); ok {
			return dec.PerDecode(bb, params)
		}
	}

	switch v.Kind() {
	case reflect.Bool:
		return decodeBool(bb, v)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if params.Enumerated {
			return decodeEnumerated(bb, v, params)
		}
		return decodeInteger(bb, v, params)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if params.Enumerated {
			return decodeEnumerated(bb, v, params)
		}
		return decodeUnsignedInteger(bb, v, params)
	case reflect.Struct:
		if v.Type() == bitStringType {
			return decodeBitString(bb, v, params)
		}
		if v.Type() == nullType {
			return decodeNull(bb, v)
		}
		return decodeStruct(bb, v, params)
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return decodeOctetString(bb, v, params)
		}
		return decodeSequenceOf(bb, v, params)
	case reflect.Ptr:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return decodeValue(bb, v.Elem(), params)
	default:
		return fmt.Errorf("per: unsupported type %v", v.Type())
	}
}

// PerDecoder can be implemented by types that need custom PER decoding.
type PerDecoder interface {
	PerDecode(bb *BitBuffer, params internal.FieldParameters) error
}

// decodeBool decodes a PER BOOLEAN (1 bit).
func decodeBool(bb *BitBuffer, v reflect.Value) error {
	b, err := bb.ReadBool()
	if err != nil {
		return err
	}
	v.SetBool(b)
	return nil
}

// decodeInteger decodes a PER INTEGER into a signed Go integer.
func decodeInteger(bb *BitBuffer, v reflect.Value, params internal.FieldParameters) error {
	val, err := decodeConstrainedWholeNumber(bb, params)
	if err != nil {
		return err
	}
	v.SetInt(val)
	return nil
}

// decodeUnsignedInteger decodes a PER INTEGER into an unsigned Go integer.
func decodeUnsignedInteger(bb *BitBuffer, v reflect.Value, params internal.FieldParameters) error {
	val, err := decodeConstrainedWholeNumber(bb, params)
	if err != nil {
		return err
	}
	if val < 0 {
		return fmt.Errorf("per: negative value %d for unsigned integer", val)
	}
	v.SetUint(uint64(val))
	return nil
}

// decodeConstrainedWholeNumber decodes a PER constrained whole number per X.691.
// Uses valueLB/valueUB from params to determine encoding.
func decodeConstrainedWholeNumber(bb *BitBuffer, params internal.FieldParameters) (int64, error) {
	hasLB := params.ValueLB != nil
	hasUB := params.ValueUB != nil
	isExtensible := params.ValueExtensible

	if isExtensible {
		extended, err := bb.ReadBool()
		if err != nil {
			return 0, err
		}
		if extended {
			// Extension value: decode as unconstrained
			return decodeUnconstrainedWholeNumber(bb)
		}
	}

	if hasLB && hasUB {
		lb := *params.ValueLB
		ub := *params.ValueUB
		return decodeConstrainedWholeNumberRange(bb, lb, ub)
	}

	if hasLB {
		lb := *params.ValueLB
		return decodeSemiConstrainedWholeNumber(bb, lb)
	}

	// Unconstrained
	return decodeUnconstrainedWholeNumber(bb)
}

// decodeConstrainedWholeNumberRange decodes a value with known range [lb..ub].
// X.691 §12.2.2 (APER) / §11.5 (UPER)
func decodeConstrainedWholeNumberRange(bb *BitBuffer, lb, ub int64) (int64, error) {
	rng := ub - lb + 1 // range
	if rng <= 0 {
		return 0, fmt.Errorf("per: invalid constraint range [%d..%d]", lb, ub)
	}
	if rng == 1 {
		return lb, nil // single value, zero bits
	}

	if bb.aligned {
		return decodeConstrainedWholeNumberAPER(bb, lb, rng)
	}
	return decodeConstrainedWholeNumberUPER(bb, lb, rng)
}

// decodeConstrainedWholeNumberAPER - X.691 §12.2.2
func decodeConstrainedWholeNumberAPER(bb *BitBuffer, lb, rng int64) (int64, error) {
	if rng <= 255 {
		// X.691 §12.2.2: range fits in a byte - bit-field of minimum bits
		n := bitsNeeded(uint64(rng))
		v, err := bb.ReadBits(n)
		if err != nil {
			return 0, err
		}
		return lb + int64(v), nil
	}
	if rng == 256 {
		// Exactly one byte, octet-aligned
		bb.Align()
		v, err := bb.ReadBits(8)
		if err != nil {
			return 0, err
		}
		return lb + int64(v), nil
	}
	if rng <= 65536 {
		// Two bytes, octet-aligned
		bb.Align()
		v, err := bb.ReadBits(16)
		if err != nil {
			return 0, err
		}
		return lb + int64(v), nil
	}
	// Range > 65536: encode as a length-determined integer
	return decodeRangeLargeAPER(bb, lb, rng)
}

// decodeRangeLargeAPER handles constrained integers with range > 65536.
// X.691 §12.2.2(d): encoded as constrained length [1..maxBytes] + value bytes,
// where maxBytes = ceil(log256(range-1)).
func decodeRangeLargeAPER(bb *BitBuffer, lb, rng int64) (int64, error) {
	// Calculate max bytes needed: ceil(bits_needed / 8)
	maxBytes := int64((bitsNeeded(uint64(rng-1)) + 7) / 8)
	if maxBytes < 1 {
		maxBytes = 1
	}
	length, err := decodeLengthDeterminant(bb, 1, maxBytes)
	if err != nil {
		return 0, err
	}
	bb.Align()
	var val int64
	for i := 0; i < int(length); i++ {
		b, err := bb.ReadBits(8)
		if err != nil {
			return 0, err
		}
		val = (val << 8) | int64(b)
	}
	return lb + val, nil
}

// decodeConstrainedWholeNumberUPER - X.691 §11.5
func decodeConstrainedWholeNumberUPER(bb *BitBuffer, lb, rng int64) (int64, error) {
	n := bitsNeeded(uint64(rng))
	v, err := bb.ReadBits(n)
	if err != nil {
		return 0, err
	}
	return lb + int64(v), nil
}

// decodeSemiConstrainedWholeNumber - X.691 §12.2.3 (APER) / §11.7 (UPER)
func decodeSemiConstrainedWholeNumber(bb *BitBuffer, lb int64) (int64, error) {
	length, err := decodeLengthDeterminant(bb, 0, 0)
	if err != nil {
		return 0, err
	}
	bb.Align()
	var val int64
	for i := 0; i < int(length); i++ {
		b, err := bb.ReadBits(8)
		if err != nil {
			return 0, err
		}
		val = (val << 8) | int64(b)
	}
	return lb + val, nil
}

// decodeUnconstrainedWholeNumber - X.691 §12.2.4 / §11.8
func decodeUnconstrainedWholeNumber(bb *BitBuffer) (int64, error) {
	length, err := decodeLengthDeterminant(bb, 0, 0)
	if err != nil {
		return 0, err
	}
	bb.Align()
	if length == 0 {
		return 0, nil
	}
	// Read as signed (2's complement)
	first, err := bb.ReadBits(8)
	if err != nil {
		return 0, err
	}
	var val int64
	if first&0x80 != 0 {
		val = -1 // sign extend
	}
	val = (val << 8) | int64(first)
	for i := 1; i < int(length); i++ {
		b, err := bb.ReadBits(8)
		if err != nil {
			return 0, err
		}
		val = (val << 8) | int64(b)
	}
	return val, nil
}

// decodeLengthDeterminant decodes a PER length determinant.
// If lb > 0 and ub > 0 and ub < 65536, it's a constrained length.
// Otherwise it's an unconstrained (or semi-constrained) length.
// Note: for unconstrained lengths, fragmentation is not supported for
// integer/string length determinants — only ReadFragmentedBytes handles it.
func decodeLengthDeterminant(bb *BitBuffer, lb, ub int64) (int64, error) {
	if lb >= 0 && ub > 0 && ub < 65536 {
		// Constrained length - decode as constrained whole number
		return decodeConstrainedWholeNumberRange(bb, lb, ub)
	}
	v, err := decodeUnconstrainedLength(bb)
	if err != nil {
		return 0, err
	}
	if v < 0 {
		return 0, fmt.Errorf("per: fragmented length determinant not supported for integers/strings (fragment multiplier %d)", -v)
	}
	return v, nil
}

// DecodeUnconstrainedLength decodes an unconstrained length determinant.
// X.691 §11.9 (UPER) / §12.2.6 (APER)
// For non-fragmented lengths (< 16384), returns the length directly.
// For fragmented lengths, returns the first fragment size (fragment * 16384).
// Callers that need full fragmentation support should use ReadFragmentedBytes.
func DecodeUnconstrainedLength(bb *BitBuffer) (int64, error) {
	v, err := decodeUnconstrainedLength(bb)
	if err != nil {
		return 0, err
	}
	if v < 0 {
		// Convert internal fragment marker to actual byte count
		return -v * 16384, nil
	}
	return v, nil
}

// ReadFragmentedBytes reads a potentially fragmented open type value.
// Handles X.691 §11.9.3.8 fragmented encoding with automatic reassembly.
func ReadFragmentedBytes(bb *BitBuffer) ([]byte, error) {
	return readFragmentedBytes(bb)
}

func decodeUnconstrainedLength(bb *BitBuffer) (int64, error) {
	if bb.aligned {
		bb.Align()
	}

	// First bit
	b, err := bb.ReadBool()
	if err != nil {
		return 0, err
	}
	if !b {
		// 0xxxxxxx: length 0..127
		v, err := bb.ReadBits(7)
		if err != nil {
			return 0, err
		}
		return int64(v), nil
	}

	// Second bit
	b2, err := bb.ReadBool()
	if err != nil {
		return 0, err
	}
	if !b2 {
		// 10xxxxxx xxxxxxxx: length 0..16383
		v, err := bb.ReadBits(14)
		if err != nil {
			return 0, err
		}
		return int64(v), nil
	}

	// 11xxxxxx: fragmentation (length >= 16384)
	// Each fragment is n * 16K where n is 1..4
	v, err := bb.ReadBits(6)
	if err != nil {
		return 0, err
	}
	if v < 1 || v > 4 {
		return 0, fmt.Errorf("per: invalid fragment multiplier %d", v)
	}
	// Negative value signals "this is a fragment, not final length".
	// Callers that support fragmentation should use readFragmentedBytes instead.
	return -int64(v), nil
}

// readFragmentedBytes reads a potentially-fragmented sequence of bytes using
// X.691 §11.9.3.8 fragmented length encoding. Returns all accumulated bytes.
func readFragmentedBytes(bb *BitBuffer) ([]byte, error) {
	var result []byte
	for {
		length, err := decodeUnconstrainedLength(bb)
		if err != nil {
			return nil, err
		}
		if length >= 0 {
			// Final (non-fragmented) length — read remaining bytes
			bb.Align()
			chunk, err := bb.ReadBytes(int(length))
			if err != nil {
				return nil, err
			}
			result = append(result, chunk...)
			return result, nil
		}
		// Fragmented: length is -multiplier, actual bytes = multiplier * 16384
		fragmentBytes := int(-length) * 16384
		bb.Align()
		chunk, err := bb.ReadBytes(fragmentBytes)
		if err != nil {
			return nil, err
		}
		result = append(result, chunk...)
		// Loop to read next fragment or final length
	}
}

// DecodeNormallySmallNonNegative decodes a "normally small non-negative whole number".
// X.691 §11.6 — used for CHOICE indexes, bitmap lengths, ENUMERATED extension values, etc.
// Exported for use by protocol-specific decoders.
func DecodeNormallySmallNonNegative(bb *BitBuffer) (int64, error) {
	return decodeNormallySmallNonNegative(bb)
}

func decodeNormallySmallNonNegative(bb *BitBuffer) (int64, error) {
	b, err := bb.ReadBool()
	if err != nil {
		return 0, err
	}
	if !b {
		// 0 + 6 bits: value 0..63
		v, err := bb.ReadBits(6)
		if err != nil {
			return 0, err
		}
		return int64(v), nil
	}
	// 1 + semi-constrained: value >= 64
	return decodeSemiConstrainedWholeNumber(bb, 0)
}

// decodeStruct decodes a PER SEQUENCE into a Go struct.
func decodeStruct(bb *BitBuffer, v reflect.Value, params internal.FieldParameters) error {
	// Collect fields
	type fieldInfo struct {
		value  reflect.Value
		params internal.FieldParameters
	}
	var fields []fieldInfo
	isExtensible := false

	for fv, fp := range internal.StructFields(v) {
		if fv.Type() == internal.ExtensibleType {
			isExtensible = true
			continue
		}
		fields = append(fields, fieldInfo{value: fv, params: fp})
	}

	// Extension bit
	hasExtensions := false
	if isExtensible {
		ext, err := bb.ReadBool()
		if err != nil {
			return fmt.Errorf("per: reading extension bit: %w", err)
		}
		hasExtensions = ext
	}

	// Count optional fields in the root component
	var optionalCount int
	for _, f := range fields {
		if f.params.Optional {
			optionalCount++
		}
	}

	// Read optional bitmap
	optionalBitmap := make([]bool, optionalCount)
	optIdx := 0
	for i := 0; i < optionalCount; i++ {
		b, err := bb.ReadBool()
		if err != nil {
			return fmt.Errorf("per: reading optional bitmap bit %d: %w", i, err)
		}
		optionalBitmap[i] = b
	}

	// Decode root fields
	optIdx = 0
	for _, f := range fields {
		if f.params.Optional {
			if !optionalBitmap[optIdx] {
				optIdx++
				continue
			}
			optIdx++
		}
		if err := decodeValue(bb, f.value, f.params); err != nil {
			return fmt.Errorf("per: decoding field %v: %w", f.value.Type(), err)
		}
	}

	// Handle extensions
	if hasExtensions {
		if err := skipExtensions(bb); err != nil {
			return fmt.Errorf("per: skipping extensions: %w", err)
		}
	}

	return nil
}

// skipExtensions skips over extension additions in a SEQUENCE.
// X.691 §18.8 — read the extension bitmap and skip each present extension as an open type.
func skipExtensions(bb *BitBuffer) error {
	// Number of extension additions (normally small length)
	count, err := decodeNormallySmallNonNegative(bb)
	if err != nil {
		return err
	}
	count++ // bitmap length is count+1

	// Read extension presence bitmap
	bitmap := make([]bool, count)
	for i := int64(0); i < count; i++ {
		b, err := bb.ReadBool()
		if err != nil {
			return err
		}
		bitmap[i] = b
	}

	// Skip each present extension as an open type value
	for i := int64(0); i < count; i++ {
		if !bitmap[i] {
			continue
		}
		if err := skipOpenType(bb); err != nil {
			return err
		}
	}
	return nil
}

// skipOpenType skips an open type value (length + complete encoding).
func skipOpenType(bb *BitBuffer) error {
	_, err := readFragmentedBytes(bb)
	return err
}

// decodeOctetString decodes an OCTET STRING into a byte slice.
func decodeOctetString(bb *BitBuffer, v reflect.Value, params internal.FieldParameters) error {
	isFixed := params.SizeLB != nil && params.SizeUB != nil && *params.SizeLB == *params.SizeUB

	length, err := decodeStringLength(bb, params)
	if err != nil {
		return err
	}
	n := int(length)

	if bb.aligned && isFixed && n <= 2 {
		// APER: fixed-size OCTET STRING ≤ 2 bytes — NO alignment, read bits inline
		data := make([]byte, n)
		for i := 0; i < n; i++ {
			b, err := bb.ReadBits(8)
			if err != nil {
				return err
			}
			data[i] = byte(b)
		}
		v.SetBytes(data)
		return nil
	}

	// For > 2 fixed bytes or variable length: ReadBytes handles alignment
	data, err := bb.ReadBytes(n)
	if err != nil {
		return err
	}
	v.SetBytes(data)
	return nil
}

// decodeBitString decodes a BIT STRING into an asn1.BitString.
func decodeBitString(bb *BitBuffer, v reflect.Value, params internal.FieldParameters) error {
	isFixed := params.SizeLB != nil && params.SizeUB != nil && *params.SizeLB == *params.SizeUB

	length, err := decodeStringLength(bb, params)
	if err != nil {
		return err
	}
	bitLen := int(length)

	// APER alignment for fixed-size BIT STRING > 16 bits
	if bb.aligned && isFixed && bitLen > 16 {
		bb.Align()
	}

	byteLen := (bitLen + 7) / 8
	data := make([]byte, byteLen)
	for i := 0; i < bitLen; i++ {
		bit, err := bb.ReadBits(1)
		if err != nil {
			return err
		}
		if bit == 1 {
			data[i/8] |= 1 << (7 - uint(i%8))
		}
	}

	bs := asn1.BitString{
		Bytes:     data,
		BitLength: bitLen,
	}
	v.Set(reflect.ValueOf(bs))
	return nil
}

// decodeStringLength decodes the length for OCTET STRING or BIT STRING.
func decodeStringLength(bb *BitBuffer, params internal.FieldParameters) (int64, error) {
	hasLB := params.SizeLB != nil
	hasUB := params.SizeUB != nil
	isExtensible := params.SizeExtensible

	if isExtensible {
		extended, err := bb.ReadBool()
		if err != nil {
			return 0, err
		}
		if extended {
			return decodeUnconstrainedLength(bb)
		}
	}

	if hasLB && hasUB {
		lb := *params.SizeLB
		ub := *params.SizeUB
		if lb == ub {
			// Fixed size — no length encoding
			return lb, nil
		}
		return decodeConstrainedWholeNumberRange(bb, lb, ub)
	}

	return decodeUnconstrainedLength(bb)
}

// decodeSequenceOf decodes a SEQUENCE OF into a Go slice.
func decodeSequenceOf(bb *BitBuffer, v reflect.Value, params internal.FieldParameters) error {
	length, err := decodeStringLength(bb, params)
	if err != nil {
		return err
	}

	elemType := v.Type().Elem()
	slice := reflect.MakeSlice(v.Type(), int(length), int(length))
	for i := int64(0); i < length; i++ {
		elem := slice.Index(int(i))
		elemParams := internal.FieldParameters{}
		// For SEQUENCE OF with typed elements, use the element's tags if struct
		if elemType.Kind() == reflect.Struct {
			// No additional params needed — struct fields carry their own
		}
		if err := decodeValue(bb, elem, elemParams); err != nil {
			return fmt.Errorf("per: decoding element %d of SEQUENCE OF: %w", i, err)
		}
	}
	v.Set(slice)
	return nil
}

// decodeEnumerated decodes an ENUMERATED value.
// Uses normally-small-non-negative (X.691 §11.6) for extension values,
// unlike INTEGER which uses unconstrained whole number.
func decodeEnumerated(bb *BitBuffer, v reflect.Value, params internal.FieldParameters) error {
	isExtensible := params.ValueExtensible

	if isExtensible {
		extended, err := bb.ReadBool()
		if err != nil {
			return err
		}
		if extended {
			val, err := decodeNormallySmallNonNegative(bb)
			if err != nil {
				return err
			}
			setIntOrUint(v, val)
			return nil
		}
	}

	if params.ValueLB != nil && params.ValueUB != nil {
		val, err := decodeConstrainedWholeNumberRange(bb, *params.ValueLB, *params.ValueUB)
		if err != nil {
			return err
		}
		setIntOrUint(v, val)
		return nil
	}

	// Default: unconstrained
	val, err := decodeUnconstrainedWholeNumber(bb)
	if err != nil {
		return err
	}
	setIntOrUint(v, val)
	return nil
}

// setIntOrUint sets v to val, handling both signed and unsigned integer kinds.
func setIntOrUint(v reflect.Value, val int64) {
	switch v.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(uint64(val))
	default:
		v.SetInt(val)
	}
}

// decodeOpenType decodes an open type value (used for OPEN TYPE / ANY).
// Returns the raw bytes of the complete encoding, with fragmentation support.
func decodeOpenType(bb *BitBuffer) ([]byte, error) {
	return readFragmentedBytes(bb)
}

// bitsNeeded returns the minimum number of bits to represent a range of values.
// For range r, we need ceil(log2(r)) bits.
func bitsNeeded(r uint64) int {
	if r <= 1 {
		return 0
	}
	return bits.Len64(r - 1)
}

// decodeNull decodes a PER NULL (0 bits).
func decodeNull(bb *BitBuffer, v reflect.Value) error {
	// NULL has no encoding in PER
	return nil
}

// DecodeChoiceIndex decodes a CHOICE index for extensible choices.
func DecodeChoiceIndex(bb *BitBuffer, numRootAlternatives int, extensible bool) (index int, isExtension bool, err error) {
	if extensible {
		ext, err := bb.ReadBool()
		if err != nil {
			return 0, false, err
		}
		if ext {
			idx, err := decodeNormallySmallNonNegative(bb)
			if err != nil {
				return 0, false, err
			}
			return int(idx), true, nil
		}
	}

	if numRootAlternatives <= 1 {
		return 0, false, nil
	}

	idx, err := decodeConstrainedWholeNumberRange(bb, 0, int64(numRootAlternatives-1))
	if err != nil {
		return 0, false, err
	}
	return int(idx), false, nil
}
