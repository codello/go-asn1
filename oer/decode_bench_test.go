package oer_test

import (
	"bytes"
	"io"
	"testing"

	"codello.dev/asn1/oer"
)

func BenchmarkUnmarshal(b *testing.B) {
	structData, err := oer.Marshal(newBenchStruct(), oer.Canonical)
	if err != nil {
		b.Fatal(err)
	}
	scalarData, err := oer.Marshal(newBenchScalar())
	if err != nil {
		b.Fatal(err)
	}
	extensibleData, err := oer.Marshal(newBenchExtensible())
	if err != nil {
		b.Fatal(err)
	}
	sliceData, err := oer.Marshal(newBenchSlice())
	if err != nil {
		b.Fatal(err)
	}

	b.Run("OER", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(structData)))
		for b.Loop() {
			var v benchStruct
			if err := oer.Unmarshal(structData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("COER", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(structData)))
		for b.Loop() {
			var v benchStruct
			if err := oer.Unmarshal(structData, &v, oer.Canonical); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Scalar", func(b *testing.B) {
		var v benchScalar
		b.ReportAllocs()
		b.SetBytes(int64(len(scalarData)))
		for b.Loop() {
			if err := oer.Unmarshal(scalarData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Extensible", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(extensibleData)))
		for b.Loop() {
			var v benchExtensible
			if err := oer.Unmarshal(extensibleData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Slice", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(sliceData)))
		for b.Loop() {
			var v []int
			if err := oer.Unmarshal(sliceData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("SliceReuse", func(b *testing.B) {
		v := make([]int, 0, 100)
		b.ReportAllocs()
		b.SetBytes(int64(len(sliceData)))
		for b.Loop() {
			if err := oer.Unmarshal(sliceData, &v); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkUnmarshalRead(b *testing.B) {
	data, err := oer.Marshal(newBenchStruct())
	if err != nil {
		b.Fatal(err)
	}
	// The reader has no ReadByte method, so the decoder needs its buffer.
	type readerOnly struct{ io.Reader }
	var r bytes.Reader
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		r.Reset(data)
		var v benchStruct
		if err := oer.UnmarshalRead(readerOnly{&r}, &v); err != nil {
			b.Fatal(err)
		}
	}
}
