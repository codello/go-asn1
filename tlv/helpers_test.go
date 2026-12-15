// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"bytes"
	"fmt"
	"io"
)

// onlyReader exposes only io.Reader so Decoder uses its own buffering.
type onlyReader struct{ io.Reader }

// onlyWriter exposes only io.Writer so Encoder uses its own buffering.
type onlyWriter struct{ io.Writer }

// byteReader exposes only io.Reader and io.ByteReader.
type byteReader struct{ r *bytes.Reader }

func (r byteReader) Read(p []byte) (int, error) { return r.r.Read(p) }
func (r byteReader) ReadByte() (byte, error)    { return r.r.ReadByte() }

// readerSeeker exposes only io.Reader and io.Seeker.
type readerSeeker struct {
	io.Reader
	io.Seeker
}

// scriptReader yields bytes (byte or int) and errors from data in order.
type scriptReader struct {
	data []any
}

func (r *scriptReader) Read(p []byte) (n int, err error) {
	for n < len(p) && len(r.data) > 0 && err == nil {
		switch v := r.data[0].(type) {
		case byte:
			p[n] = v
			n++
		case int:
			p[n] = byte(v)
			n++
		case rune:
			p[n] = byte(v)
			n++
		case error:
			err = v
		default:
			panic(fmt.Sprintf("invalid script item: %T", v))
		}
		r.data = r.data[1:]
	}
	if len(r.data) == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

// transientError represents a retryable I/O error; its int value is the number
// of bytes errorWriter accepts before returning the error.
type transientError int

func (transientError) Error() string { return "transient error" }

// errorWriter wraps wr and injects err once after n bytes have been written.
type errorWriter struct {
	wr interface {
		io.Writer
		io.ByteWriter
	}
	n   int
	err error
}

func (w *errorWriter) WriteByte(c byte) error {
	if w.n == 0 && w.err != nil {
		err := w.err
		w.err = nil
		return err
	}
	err := w.wr.WriteByte(c)
	if err == nil && w.n > 0 {
		w.n--
	}
	return err
}

func (w *errorWriter) Write(p []byte) (int, error) {
	if w.n == 0 && w.err != nil {
		err := w.err
		w.err = nil
		return 0, err
	}
	if w.n > 0 && len(p) > w.n {
		p = p[:w.n]
	}
	n, err := w.wr.Write(p)
	w.n -= n
	if w.n == 0 && err == nil && w.err != nil {
		err = w.err
		w.err = nil
	}
	return n, err
}
