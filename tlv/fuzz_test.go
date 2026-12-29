// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"bytes"
	"io"
	"reflect"
	"testing"

	"codello.dev/asn1/tlv"
)

// fuzzSeeds are valid and invalid encodings for the fuzz tests.
var fuzzSeeds = [][]byte{
	{},
	{0x02, 0x01, 0x05},
	{0x05, 0x00},
	{0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF},
	{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00},
	{0x24, 0x80, 0x04, 0x01, 0xAA, 0x04, 0x01, 0xBB, 0x00, 0x00},
	{0xBF, 0x81, 0x00, 0x03, 0x80, 0x01, 0x07},
	{0x04, 0x81, 0x01, 0xAA},
	{0x30, 0x03, 0x30, 0x81, 0x00},
	{0x02, 0x01, 0x05, 0x05, 0x00},
	{0x30, 0x03, 0x02, 0x01},
	{0x1F, 0x05, 0x00},
	{0x02, 0xFF},
}

func FuzzDecoder(f *testing.F) {
	for _, seed := range fuzzSeeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		elems, err := readElements(tlv.NewDecoder(bytes.NewReader(data)))
		if err != nil {
			return
		}
		// Header lengths in the input can be longer than necessary. Then the
		// definite length of a parent does not match the encoder output.
		for i := range elems {
			if elems[i].h.Constructed {
				elems[i].h.Length = tlv.LengthIndefinite
			}
		}
		var buf bytes.Buffer
		if err = writeElements(tlv.NewEncoder(&buf), elems); err != nil {
			t.Fatalf("encoding %v (decoded from % X) error = %v", elems, data, err)
		}
		got, err := readElements(tlv.NewDecoder(bytes.NewReader(buf.Bytes())))
		if err != nil {
			t.Fatalf("decoding % X (encoded from % X) error = %v", buf.Bytes(), data, err)
		}
		if !reflect.DeepEqual(got, elems) {
			t.Fatalf("decoding % X (encoded from % X) = %v, want %v", buf.Bytes(), data, got, elems)
		}
	})
}

func FuzzDecoder_ReadRawValue(f *testing.F) {
	for _, seed := range fuzzSeeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d := tlv.NewDecoder(bytes.NewReader(data))
		var raw []byte
		for {
			_, r, err := d.ReadRawValue()
			if err == io.EOF {
				break
			} else if err != nil {
				return
			}
			if raw, err = r.AppendTo(raw); err != nil {
				return
			}
		}
		if !bytes.Equal(raw, data) {
			t.Fatalf("raw values of % X = % X", data, raw)
		}
		var buf bytes.Buffer
		e := tlv.NewEncoder(&buf)
		d.Reset(bytes.NewReader(data))
		for {
			_, r, err := d.ReadRawValue()
			if err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("ReadRawValue() error = %v", err)
			}
			b, err := r.AppendTo(nil)
			if err != nil {
				t.Fatalf("AppendTo() error = %v", err)
			}
			if err = e.WriteRawValue(b); err != nil {
				t.Fatalf("WriteRawValue(% X) error = %v", b, err)
			}
		}
		if err := e.Flush(); err != nil {
			t.Fatalf("Flush() error = %v", err)
		}
		if !bytes.Equal(buf.Bytes(), data) {
			t.Fatalf("WriteRawValue output = % X, want % X", buf.Bytes(), data)
		}
	})
}

func FuzzCopy(f *testing.F) {
	for _, seed := range fuzzSeeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var buf bytes.Buffer
		err := tlv.Copy(tlv.NewEncoder(&buf), tlv.NewDecoder(bytes.NewReader(data)))
		if _, decodeErr := readElements(tlv.NewDecoder(bytes.NewReader(data))); decodeErr != nil {
			if err == nil {
				t.Fatalf("Copy(% X) error = nil, want error like %v", data, decodeErr)
			}
			return
		}
		if err != nil || !bytes.Equal(buf.Bytes(), data) {
			t.Fatalf("Copy(% X) = % X, %v", data, buf.Bytes(), err)
		}
	})
}
