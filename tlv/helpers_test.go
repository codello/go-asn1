// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv_test

import (
	"bytes"
	"errors"
	"io"

	"codello.dev/asn1/tlv"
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

// errTransient is a retryable I/O error.
var errTransient = errors.New("transient error")

// errOnce is an empty reader that fails with errTransient on the first call.
type errOnce struct{ failed bool }

func (r *errOnce) Read([]byte) (int, error) {
	if r.failed {
		return 0, io.EOF
	}
	r.failed = true
	return 0, errTransient
}

// failAt returns a reader of data that fails once with errTransient, before the
// byte at offset i.
func failAt(data []byte, i int) io.Reader {
	return io.MultiReader(bytes.NewReader(data[:i]), &errOnce{}, bytes.NewReader(data[i:]))
}

// errorWriter writes to buf and fails once with err after n bytes.
type errorWriter struct {
	buf *bytes.Buffer
	n   int
	err error
}

func (w *errorWriter) WriteByte(c byte) error {
	_, err := w.Write([]byte{c})
	return err
}

func (w *errorWriter) Write(p []byte) (int, error) {
	if w.err == nil || len(p) <= w.n {
		w.n -= len(p)
		return w.buf.Write(p)
	}
	n, _ := w.buf.Write(p[:w.n])
	err := w.err
	w.err = nil
	return n, err
}

// element is a TLV header with the contents of a primitive data value.
type element struct {
	h        tlv.Header
	contents []byte
}

// readElements reads from d up to the end of the input.
func readElements(d *tlv.Decoder) ([]element, error) {
	var elems []element
	for {
		h, r, err := d.ReadHeader()
		if err == io.EOF && d.StackDepth() == 0 {
			return elems, nil
		} else if err != nil {
			return elems, err
		}
		elem := element{h: h}
		if r != nil {
			if elem.contents, err = r.AppendTo(nil); err != nil {
				return elems, err
			}
		}
		elems = append(elems, elem)
	}
}

// writeElements writes elems to e.
func writeElements(e *tlv.Encoder, elems []element) error {
	for _, elem := range elems {
		w, err := e.WriteHeader(elem.h)
		if err != nil {
			return err
		}
		if w != nil {
			if _, err = w.Write(elem.contents); err != nil {
				return err
			}
		}
	}
	return nil
}
