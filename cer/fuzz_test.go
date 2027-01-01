package cer_test

import (
	"bytes"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/cer"
)

type fuzzStruct struct {
	A *int    `asn1:"optional"`
	B *string `asn1:"tag:0,optional"`
	C []byte  `asn1:"tag:1,explicit,optional"`
	D *bool   `asn1:"optional"`
}

// fuzzCanonical verifies that any accepted CER encoding re-encodes identically.
func fuzzCanonical[T any](t *testing.T, data []byte) {
	t.Helper()
	var v T
	if err := cer.Unmarshal(data, &v); err != nil {
		// invalid fuzz data, ignore
		return
	}
	got, err := cer.Marshal(v)
	if err != nil {
		t.Fatalf("cer.Marshal(%#v) error = %v (decoded from % X)", v, err, data)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("cer.Marshal(cer.Unmarshal(% X)) = % X", data, got)
	}
}

// Only the types that CER encodes differently from DER. The fuzz target of
// package der contains the other types.
func FuzzUnmarshal(f *testing.F) {
	segmented, err := cer.Marshal(bytes.Repeat([]byte{'a'}, 1005))
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range [][]byte{
		{0x03, 0x02, 0x04, 0xF0},
		{0x04, 0x02, 0xAA, 0xBB},
		segmented,
		{0x0C, 0x02, 'h', 'i'},
		{0x30, 0x80, 0x02, 0x01, 0x05, 0x80, 0x01, 0x41, 0x00, 0x00},
		{0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzCanonical[asn1.BitString](t, data)
		fuzzCanonical[[]byte](t, data)
		fuzzCanonical[asn1.UTF8String](t, data)
		fuzzCanonical[asn1.BMPString](t, data)
		fuzzCanonical[[]int](t, data)
		fuzzCanonical[fuzzStruct](t, data)
		fuzzCanonical[ber.RawValue](t, data)
	})
}
