# Architecture

This document is for contributors who want to contribute to `codello.dev/asn1`.
It explains the high-level structure of the module and its guiding design principles.
If you are just looking for a guide how to use the, start with the README and the Go package documentation instead.

## Overview & Goals

This project aims to provide an idiomatic and ergonomic way to work with ASN.1 data structures in Go.
For an experienced Go developer, many ASN.1 types have a natural translation into Go types.
This project builds on that intuition and expands it to a large subset of the ASN.1 specification (Rec. ITU-T X.680).

Unlike formats such as JSON or YAML, ASN.1 encoding rules are, in general, schema-aware:
data can only be encoded or decoded when the ASN.1 type is known.
To keep Go usage convenient without coupling ASN.1 modeling to any single wire format,
the module separates its design into four conceptual layers.

This module has no dependencies outside the Go standard library.

## Terminology

Many ASN.1 concepts have close parallels in Go.
Throughout this module, we call an ASN.1 type a **schema** to distinguish it from a Go type:

| ASN.1 term                         | Go parallel                              | In this module        |
| ---------------------------------- | ---------------------------------------- | --------------------- |
| Type                               | Go type                                  | `asn1.Schema`         |
| Built-in type                      | Basic or composite type (`reflect.Kind`) | `asn1.Builtin`        |
| Data value                         | Go value                                 | _Native Go value_[^1] |
| Component (of `SEQUENCE` or `SET`) | Struct field                             | `asn1.Component`      |
| Open type                          | `any`                                    | `asn1.BuiltinOpen`    |

Additional terms used across the layers:

- **Native Go type**:
  A Go type that directly represents the data values of a given `asn1.Builtin` across all encoding rules
  (for example, Go integers or `*big.Int` for `INTEGER`, or Go structs for `SEQUENCE`).
  See `asn1.Builtin` and the "Value Mappings" section of the `asn1` package documentation for the full mapping and rules.
- **Encoding rule**:
  A wire-format specification that encodes data values to bytes and decodes them back according to a schema
  (such as BER, CER, DER, OER, PER, JER, or XER).
- **ASN.1 tag**:
  A class and number (`asn1.Tag`) that identifies an ASN.1 type.
  Do not confuse this with Go struct tags (`` `asn1:"..."` ``),
  which are Go source annotations used by the reflection and binding layers.

## Layers

### 1. Schema Layer

The schema layer models ASN.1 types around the `asn1.Schema` type.
This layer captures the abstract ASN.1 metadata needed by encoding rules:
built-in types, tags, components, extensibility, and constraints.

The schema layer is that it is completely independent of everything else.
A `Schema` describes an ASN.1 type, not a Go type or a wire format.
If you wanted to build an ASN.1 notation parser or code generator,
this is the only layer you would reuse.

Resolved schemas are treated as immutable after creation,
because other layers cache them.

> [!NOTE]
>
> You will notice that the code differentiates unresolved from resolved schemas.
> Conceptually those are two different things, both represented by `asn1.Schema`.
> A resolved schema is what's described above.
> An unresolved schema is an intermediate step used in the reflection layer (see below).

### 2. Reflection Layer

Writing `*Schema` values by hand is verbose,
so the root package `codello.dev/asn1` also provides an optional reflection-based DSL (`ReflectSchema`, `SchemaFor`, `SchemaDefiner`).
This layer derives schemas from Go types using struct tags, marker types, and convenience ASN.1 types.

The reflection layer is not complete: Not every schema can be expressed in the reflection-based DSL.
This is intentional to keep this layer easy to use in the more common cases.

The reflection layer only produces `*asn1.Schema` values.
It does not read or write Go values during encoding or decoding,
and it does not know about any encoding rule.

> [!IMPORTANT]
>
> Both the reflection layer and the binding layer are based on Go types.
> The Go struct shapes accepted by the reflection DSL are designed to align closely with the Go struct shapes accepted by the binding layer,
> but the two are independent concepts.
> The shape of a Go type and the shape of its schema don't have to align,
> and a schema constructed by hand binds to Go values in the exact same way as a reflected one.

### 3. Binding Layer

The binding layer implements the mapping between an ASN.1 schema and Go values.
It lives in `internal/binding`.
This layer exists because ASN.1 does not map one-to-one onto Go types the way schemaless formats like JSON do.
The same Go type can represent different ASN.1 types depending on the schema,
and one ASN.1 type can bind to several native Go types
(for example, different integer widths, choice structs or choice interfaces, or flattened structs).

If you are implementing an encoding rule,
use the `internal/binding` package to access Go values and their schemas.
It handles the Go-side mechanics shared across encoding rules, like
matching struct fields to schema components,
enforcing X.680 constraints,
and invoking value-level extension hooks (`asn1.Valuer`, `asn1.ValueSetter`, `asn1.Validator`).

> [!NOTE]
>
> In the binding layer, data values are represented as _Native Go values_[^1].
> See `asn1.Builtin` and the "Value Mappings" section of the `asn1` package documentation for the full mapping and rules.

### 4. Encoding Rule Layer

Encoding rules translate between schemas, Go values, and wire bytes.
Encoding rules are implemented in subpackages (currently `ber`, `cer`, and `der`, with room for rules such as `oer`, `per`, `jer`, or `xer`).

An encoding rule often separates naturally into two sub-layers:
a low-level, schema-independent wire serialization package that works directly on the wire format
(for example, `tlv` for the BER family, or `encoding/json/v2` for a future JER),
and a semantic encoding rule package on top that connects that wire layer to `asn1.Schema` and `internal/binding`.

All encoding rules share a single option model (`asn1.Option`, `asn1.Options`).
To avoid import cycles without introducing separate option types per package,
option storage lives in the dependency-free `internal/options` package,
and each encoding rule defines constructors for its own options and ignores options that do not apply to it.

## Future Work

The following areas are a good fit for this project in general.
However, they are not immediate priorities.
Each comes with real design complexity and should be designed carefully if pursued:

- **Additional encoding rules (OER, PER, JER, XER)**:
  OER and PER use X.680 constraints directly in their wire layout (including bit-level packing in PER).
  JER and XER map ASN.1 semantics onto JSON and XML, where ASN.1 rules differ in subtle ways from standard Go JSON/XML serialization.
- **Code generation**:
  Generating Go types and schemas (or specialized codecs) from ASN.1 notation fits naturally on top of the schema layer,
  but requires a complete ASN.1 parser and careful design to produce idiomatic Go APIs.

[^1]: Internally, the binding layer passes scalar data values between encoding rules and Go values using `binding.Value`.
