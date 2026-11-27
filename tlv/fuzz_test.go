// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"bytes"
	"io"
	"slices"
	"testing"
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

// fuzzEvent is a header and the contents of a primitive data value.
type fuzzEvent struct {
	h        Header
	contents []byte
}

// decodeEvents reads all data values of data with ReadHeader. It returns the
// headers and contents in input order. Constructed data values have the length
// [LengthIndefinite], because a length in the long form can change their length
// when they are encoded again.
func decodeEvents(data []byte) ([]fuzzEvent, error) {
	d := NewDecoder(bytes.NewReader(data))
	var events []fuzzEvent
	for {
		h, r, err := d.ReadHeader()
		if err == io.EOF && d.StackDepth() == 0 {
			return events, nil
		} else if err != nil {
			return events, err
		}
		if h.Constructed {
			h.Length = LengthIndefinite
		}
		ev := fuzzEvent{h: h}
		if r != nil {
			if ev.contents, err = r.AppendTo(nil); err != nil {
				return events, err
			}
		}
		events = append(events, ev)
	}
}

func FuzzDecoder(f *testing.F) {
	for _, seed := range fuzzSeeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		events, err := decodeEvents(data)
		if err != nil {
			return
		}

		// Encoding the data values gives an encoding with the same data values.
		var buf bytes.Buffer
		e := NewEncoder(&buf)
		for _, ev := range events {
			w, err := e.WriteHeader(ev.h)
			if err != nil {
				t.Fatalf("WriteHeader(%+v) error = %v", ev.h, err)
			}
			if w != nil {
				if _, err = w.Write(ev.contents); err != nil {
					t.Fatalf("Write() error = %v", err)
				}
			}
		}
		if err = e.Flush(); err != nil {
			t.Fatalf("Flush() error = %v", err)
		}
		got, err := decodeEvents(buf.Bytes())
		if err != nil {
			t.Fatalf("decoding % X (encoded from % X) error = %v", buf.Bytes(), data, err)
		}
		if !slices.EqualFunc(got, events, func(a, b fuzzEvent) bool {
			return a.h == b.h && bytes.Equal(a.contents, b.contents)
		}) {
			t.Fatalf("decoding % X (encoded from % X) = %v, want %v", buf.Bytes(), data, got, events)
		}
	})
}

func FuzzDecoder_ReadRawValue(f *testing.F) {
	for _, seed := range fuzzSeeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d := NewDecoder(bytes.NewReader(data))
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
		// The raw values together are the input.
		if !bytes.Equal(raw, data) {
			t.Fatalf("raw values of % X = % X", data, raw)
		}

		// Writing the raw values gives the input.
		var buf bytes.Buffer
		e := NewEncoder(&buf)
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
		err := Copy(NewEncoder(&buf), NewDecoder(bytes.NewReader(data)))
		if _, decodeErr := decodeEvents(data); decodeErr != nil {
			if err == nil {
				t.Fatalf("Copy(% X) error = nil, want error like %v", data, decodeErr)
			}
			return
		}
		// Copy writes valid data unchanged.
		if err != nil || !bytes.Equal(buf.Bytes(), data) {
			t.Fatalf("Copy(% X) = % X, %v", data, buf.Bytes(), err)
		}
	})
}
