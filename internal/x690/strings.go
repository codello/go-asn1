package x690

import (
	"errors"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"codello.dev/asn1"
)

// AppendString appends the contents octets of s, which must be valid for the
// character string type builtin, to dst.
func AppendString(dst []byte, builtin asn1.Builtin, s string) []byte {
	switch builtin {
	case asn1.BuiltinUniversalString:
		for _, r := range s {
			dst = append(dst, byte(r>>24), byte(r>>16), byte(r>>8), byte(r))
		}
		return dst
	case asn1.BuiltinBMPString:
		for _, r := range s {
			dst = append(dst, byte(r>>8), byte(r))
		}
		return dst
	}
	return append(dst, s...)
}

// DecodeString decodes the contents octets of the character string type
// builtin. The result can share the memory of contents.
func DecodeString(builtin asn1.Builtin, contents string) (string, error) {
	ok := true
	switch builtin {
	case asn1.BuiltinUniversalString:
		// The encoding is UTF-32.
		if len(contents)%4 != 0 {
			return "", errors.New("length of UniversalString is no multiple of 4")
		}
		var sb strings.Builder
		sb.Grow(len(contents) / 4)
		for i := 0; i < len(contents) && ok; i += 4 {
			x := rune(contents[i])<<24 | rune(contents[i+1])<<16 | rune(contents[i+2])<<8 | rune(contents[i+3])
			ok = utf8.ValidRune(x)
			sb.WriteRune(x)
		}
		contents = sb.String()
	case asn1.BuiltinBMPString:
		// The encoding is UTF-16.
		if len(contents)%2 != 0 {
			return "", errors.New("odd-length BMP string")
		}
		var sb strings.Builder
		sb.Grow(len(contents) / 2)
		for i := 0; i < len(contents) && ok; i += 2 {
			x := rune(contents[i])<<8 | rune(contents[i+1])
			// A string cannot contain surrogates, so IsValid cannot find them.
			ok = !utf16.IsSurrogate(x)
			sb.WriteRune(x)
		}
		contents = sb.String()
		ok = ok && asn1.BMPString(contents).IsValid()
	case asn1.BuiltinUTF8String:
		ok = asn1.UTF8String(contents).IsValid()
	case asn1.BuiltinNumericString:
		ok = asn1.NumericString(contents).IsValid()
	case asn1.BuiltinPrintableString:
		ok = asn1.PrintableString(contents).IsValid()
	case asn1.BuiltinIA5String:
		ok = asn1.IA5String(contents).IsValid()
	case asn1.BuiltinVisibleString:
		ok = asn1.VisibleString(contents).IsValid()
	}
	if !ok {
		return "", errors.New(builtin.String() + " contains invalid characters")
	}
	return contents, nil
}
