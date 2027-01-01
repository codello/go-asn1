# ASN.1 Data Structures in Go

[![Go Reference](https://pkg.go.dev/badge/codello.dev/asn1.svg)](https://pkg.go.dev/codello.dev/asn1)
![Test Status](https://github.com/codello/go-asn1/actions/workflows/test.yml/badge.svg)

This module provides a framework for modeling, encoding, and decoding ASN.1 data structures as defined in [Rec. ITU-T X.680] in Go.
The root `codello.dev/asn1` package contains tools to define ASN.1 schemas and map them to Go types.
Specific encoding rules are implemented in the sub-packages of this module.

[Rec. ITU-T X.680]: https://www.itu.int/rec/T-REC-X.680

## Supported Encoding Rules

- [x] Basic Encoding Rules (BER) — `codello.dev/asn1/ber` ([Rec. ITU-T X.690])
- [x] Canonical Encoding Rules (CER) — `codello.dev/asn1/cer` ([Rec. ITU-T X.690])
- [x] Distinguished Encoding Rules (DER) — `codello.dev/asn1/der` ([Rec. ITU-T X.690])
- [x] Octet Encoding Rules (OER) — `codello.dev/asn1/oer` ([Rec. ITU-T X.696])
- [x] Canonical Octet Encoding Rules (COER) — `codello.dev/asn1/coer` ([Rec. ITU-T X.696])
- [ ] Packed Encoding Rules (PER) ([Rec. ITU-T X.691])
- [ ] XML Encoding Rules (XER) ([Rec. ITU-T X.693])
- [ ] JSON Encoding Rules (JER) ([Rec. ITU-T X.697])

[Rec. ITU-T X.690]: https://www.itu.int/rec/T-REC-X.690
[Rec. ITU-T X.691]: https://www.itu.int/rec/T-REC-X.691
[Rec. ITU-T X.693]: https://www.itu.int/rec/T-REC-X.693
[Rec. ITU-T X.696]: https://www.itu.int/rec/T-REC-X.696
[Rec. ITU-T X.697]: https://www.itu.int/rec/T-REC-X.697

## Quick Start

Consider the following ASN.1 type definition:

```asn1
MyModule DEFINITIONS IMPLICIT TAGS ::= BEGIN

MyType ::= SEQUENCE {
    num                  INTEGER,
    str                  UTF8String   OPTIONAL,
    data [APPLICATION 5] OCTET STRING,
    ...
}

END
```

You can model `MyType` directly as a Go struct, similar to the `encoding` packages in the Go standard library:

```go
package main

import "codello.dev/asn1"

type MyType struct {
	Num  int
	Str  *string `asn1:"optional"`
	Data []byte  `asn1:"application,tag:5"`
	asn1.Extensible
}
```

Encode and decode values using any encoding rule package (for example `ber`, `der`, or `cer`):

```go
package main

import (
	"io"
	"log"

	"codello.dev/asn1/ber"
)

var val MyType // see example above

func main() {
	// encode to a byte slice
	data, err := ber.Marshal(val)
	if err != nil {
		log.Fatal(err)
	}

	// decode from a byte slice
	if err := ber.Unmarshal(data, &val); err != nil {
		log.Fatal(err)
	}

	// encode to an io.Writer
	var w io.Writer
	if err := ber.MarshalWrite(w, val); err != nil {
		log.Fatal(err)
	}

	// decode from an io.Reader
	var r io.Reader
	if err := ber.UnmarshalRead(r, &val); err != nil {
		log.Fatal(err)
	}
}
```

## Custom Schemas and Types

Most standard Go types (`bool`, `int`, `float64`, `string`, `[]byte`, `time.Time`, structs, slices) map to ASN.1 types automatically.
Additionally `codello.dev/asn1` provides types for many ASN.1 built-ins such as `BitString`, `ObjectIdentifier`, `PrintableString`, `UTCTime`, and `SetOf`.

Struct tags are not able to express the entirety of ASN.1 features (for example `DEFAULT` values).
You can support marshaling and unmarshaling custom types in multiple ways:

- Implement `asn1.SchemaDefiner` to define a type's `asn1.Schema` (or pass a schema explicitly with `asn1.WithSchema`).
- Implement `asn1.Valuer` and `asn1.ValueSetter` to convert a custom Go type to and from a native ASN.1 representation across all encoding rules.
- Implement specific encodings for an encoding rule, for example `ber.Marshaler` and `ber.Unmarshaler`.

See the [package documentation](https://pkg.go.dev/codello.dev/asn1) for full details, including encoding-rule-specific options and interfaces.

## Contributing

If you encounter a bug or are missing a feature, please do open an issue.

Pull requests are also very welcome, for example to add support for additional encoding rules or ASN.1 features.

By submitting a pull request, you agree that your contributions are licensed under the [MIT License](LICENSE).
