package x690

import (
	"errors"
	"math"

	"codello.dev/asn1"
	"codello.dev/asn1/internal/vlq"
)

// AppendOID appends the contents octets of an OBJECT IDENTIFIER to dst. oid
// must be valid. AppendOID returns an error if the second arc is too large.
func AppendOID(dst []byte, oid asn1.ObjectIdentifier) ([]byte, error) {
	// The first two arcs are encoded as one number (Rec. ITU-T X.690, section
	// 8.19.4).
	if oid[1] > math.MaxUint-80 {
		return dst, errors.New("second arc too large")
	}
	dst = vlq.Append(dst, oid[0]*40+oid[1])
	return AppendRelativeOID(dst, asn1.RelativeOID(oid[2:])), nil
}

// DecodeOID decodes the contents octets of an OBJECT IDENTIFIER.
func DecodeOID(b []byte) (asn1.ObjectIdentifier, error) {
	if len(b) == 0 {
		return nil, errors.New("zero length OBJECT IDENTIFIER")
	}
	// The first number is 40*value1 + value2:
	// When value1 = 0 or value1 = 1, value2 is <= 39. When value1 = 2, there
	// are no restrictions on value2.
	n, size, err := decodeSubidentifier(b)
	if err != nil {
		return nil, err
	}
	oid := make(asn1.ObjectIdentifier, 2, min(16, len(b)+1))
	if n < 80 {
		oid[0] = n / 40
		oid[1] = n % 40
	} else {
		oid[0] = 2
		oid[1] = n - 80
	}
	for b = b[size:]; len(b) > 0; b = b[size:] {
		if n, size, err = decodeSubidentifier(b); err != nil {
			return nil, err
		}
		oid = append(oid, n)
	}
	return oid, nil
}

// AppendRelativeOID appends the contents octets of a RELATIVE-OID to dst.
func AppendRelativeOID(dst []byte, oid asn1.RelativeOID) []byte {
	for _, n := range oid {
		dst = vlq.Append(dst, n)
	}
	return dst
}

// DecodeRelativeOID decodes the contents octets of a RELATIVE-OID.
func DecodeRelativeOID(b []byte) (asn1.RelativeOID, error) {
	if len(b) == 0 {
		return nil, errors.New("zero length RELATIVE-OID")
	}
	var oid asn1.RelativeOID
	for len(b) > 0 {
		n, size, err := decodeSubidentifier(b)
		if err != nil {
			return nil, err
		}
		oid = append(oid, n)
		b = b[size:]
	}
	return oid, nil
}

// decodeSubidentifier decodes one minimal VLQ sub-identifier from b.
func decodeSubidentifier(b []byte) (n uint, size int, err error) {
	n, size, err = vlq.DecodeMinimal[uint](b)
	if err == vlq.ErrOverflow {
		// Only a complete sub-identifier is a range error.
		for _, c := range b {
			if c&0x80 == 0 {
				return 0, 0, RangeError(err.Error())
			}
		}
		return 0, 0, vlq.ErrTruncated
	}
	return n, size, err
}
