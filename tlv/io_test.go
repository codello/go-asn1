// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

func TestBufferedReader_Read(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)
	for _, limit := range []int{-1, 0, 1, 10, 20, 64, 1024} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			t.Parallel()
			r := new(bufferedReader)
			r.Reset(strings.NewReader(input))
			r.SetLimit(limit)
			if err := iotest.TestReader(r, []byte(input)); err != nil {
				t.Errorf("Read() error = %v", err)
			}
		})
	}
}

func TestBufferedReader_Limit(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)
	for _, limit := range []int{0, 1, 10, 20, 64, 1024} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			t.Parallel()
			sr := strings.NewReader(input)
			r := new(bufferedReader)
			r.Reset(sr)
			r.SetLimit(limit)
			if _, err := r.ReadByte(); err != nil {
				t.Fatalf("ReadByte() error = %v", err)
			}
			if r.Buffered() > max(limit-1, 0) {
				t.Errorf("Buffered() = %d, want <= %d", r.Buffered(), max(limit-1, 0))
			}
			if read := len(input) - sr.Len(); read != r.Buffered()+1 {
				t.Errorf("read %d bytes, want %d", read, r.Buffered()+1)
			}
		})
	}

	t.Run("DirectRead", func(t *testing.T) {
		t.Parallel()
		sr := strings.NewReader(input)
		r := new(bufferedReader)
		r.Reset(sr)
		r.SetLimit(2000)
		if _, err := io.ReadFull(r, make([]byte, 1500)); err != nil {
			t.Fatalf("ReadFull() error = %v", err)
		}
		if _, err := r.ReadByte(); err != nil {
			t.Fatalf("ReadByte() error = %v", err)
		}
		if read := len(input) - sr.Len(); read > 2000 {
			t.Errorf("read %d bytes, want <= 2000", read)
		}
	})
}

func TestBufferedReader_Discard(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)
	t.Run("Seeker", func(t *testing.T) {
		t.Parallel()
		r := new(bufferedReader)
		r.Reset(strings.NewReader(input))
		if n, err := r.Discard(100); n != 100 || err != nil {
			t.Errorf("Discard(100) = (%d, %v), want (100, nil)", n, err)
		}
	})
	t.Run("BeyondEOF", func(t *testing.T) {
		t.Parallel()
		r := new(bufferedReader)
		r.Reset(strings.NewReader(input))
		if n, err := r.Discard(len(input) + 5); n != len(input) || err != io.EOF {
			t.Errorf("Discard(%d) = (%d, %v), want (%d, EOF)", len(input)+5, n, err, len(input))
		}
	})
}

func TestBufferedWriter_Write(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)
	var buf bytes.Buffer
	w := new(bufferedWriter)
	w.Reset(&buf)
	n, err := io.WriteString(w, input)
	if err != nil || n != len(input) {
		t.Fatalf("WriteString() = (%d, %v), want (%d, nil)", n, err, len(input))
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if buf.String() != input {
		t.Errorf("written data mismatch (len=%d, want %d)", buf.Len(), len(input))
	}
}

// shortWriter writes one byte less than requested without returning an error.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return max(len(p)-1, 0), nil }

func TestBufferedWriter_ShortWrite(t *testing.T) {
	t.Parallel()
	w := new(bufferedWriter)
	w.Reset(shortWriter{})
	if _, err := w.Write([]byte("abc")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := w.Flush(); err != io.ErrShortWrite {
		t.Errorf("Flush() = %v, want %v", err, io.ErrShortWrite)
	}
}

func TestBufferedWriter_Flushable(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)
	var buf bytes.Buffer
	w := &bufferedWriter{buf: make([]byte, 1024)}
	w.Reset(&buf)
	if n, err := io.WriteString(w, input[:500]); n != 500 || err != nil {
		t.Fatalf("WriteString(500) = (%d, %v)", n, err)
	}
	w.Flushable()
	if n, err := io.WriteString(w, input[500:1500]); n != 1000 || err != nil {
		t.Fatalf("WriteString(1000) = (%d, %v)", n, err)
	}
	if buf.Len() != 500 {
		t.Errorf("buf.Len() = %d, want 500", buf.Len())
	}
	if n, err := io.WriteString(w, input[1500:2000]); n != 500 || err != nil {
		t.Fatalf("WriteString(500) = (%d, %v)", n, err)
	}
	if buf.Len() != 1524 {
		t.Errorf("buf.Len() = %d, want 1524", buf.Len())
	}
}
