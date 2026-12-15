// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tlv

import (
	"errors"
	"io"

	"codello.dev/asn1/internal/options"
)

// Copy copies data values from src to dst until src reaches the end of the
// current constructed data value, or the end of its input at the top level.
// Copy reads the end-of-contents of the constructed data value from src, but
// it does not write it to dst.
//
// dst must encode headers in the same number of bytes as src, otherwise
// Copy may fail for nested constructed values. Copy does not keep a complete
// data value in memory.
//
// If an error occurs, src and dst can be left in the middle of a data value.
func Copy(dst *Encoder, src *Decoder) error {
	_, err := copyValues(dst, src, -1)
	return err
}

// CopyN copies at most n data values from src to dst in the same way as [Copy].
// It returns the number of data values that were copied completely. If src
// reaches the end of the current constructed data value or the end of its input
// before, CopyN returns [io.EOF]. CopyN stops before reading the end-of-contents.
func CopyN(dst *Encoder, src *Decoder, n int) (int, error) {
	if n <= 0 {
		return 0, nil
	}
	return copyValues(dst, src, n)
}

// copyValues implements [Copy] and [CopyN]. If n is negative, all data values
// are copied, including the final end-of-contents. The final end-of-contents is
// not written to dst.
func copyValues(dst *Encoder, src *Decoder, n int) (int, error) {
	var buf []byte
	count := 0
	for n < 0 || count < n {
		h, err := src.PeekHeader()
		switch {
		case err == io.EOF && n < 0:
			return count, nil
		case err != nil:
			return count, err
		case h.Tag == TagEndOfContents && n < 0:
			_, _, err = src.ReadHeader()
			return count, err
		case h.Tag == TagEndOfContents:
			return count, io.EOF
		}
		if err = copyValue(dst, src, &buf); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// copyValue copies a single data value from src to dst. buf is the buffer for
// the contents of primitive data values and is allocated when needed. The next
// header in src must not be [TagEndOfContents].
func copyValue(dst *Encoder, src *Decoder, buf *[]byte) error {
	depth := src.StackDepth()
	for {
		h, err := src.PeekHeader()
		if err != nil {
			return noEOF(err)
		}
		var w *ValueWriter
		if h.Tag == TagEndOfContents {
			_, err = dst.WriteHeader(h)
		} else {
			w, err = dst.writeEncodedHeader(h, src.peekBuf[:src.peekLen])
		}
		if err != nil {
			return err
		}
		_, r, err := src.ReadHeader()
		if err != nil {
			return err
		}
		switch {
		case r == nil:
			// Constructed header or end-of-contents: no primitive bytes to copy.
		case len(*buf) == 0 && r.Len() <= 16:
			// allocation-free fast path for small primitive values
			for r.Len() > 0 {
				b, err := r.ReadByte()
				if err != nil {
					return err
				}
				if err = w.WriteByte(b); err != nil {
					return err
				}
			}
		default:
			// io.CopyBuffer needs a buffer that is not empty.
			if size := min(max(r.Len(), 1), 32*1024); len(*buf) < size {
				*buf = make([]byte, size)
			}
			if _, err = io.CopyBuffer(w, r, *buf); err != nil {
				return err
			}
		}
		// Finish the data value now, so that src and dst are at the
		// starting depth when the copy ends.
		if err = src.finishPrimitive(); err != nil {
			return err
		}
		if err = dst.finishPrimitive(); err != nil {
			return err
		}
		if src.StackDepth() == depth {
			return nil
		}
	}
}

// writeEncodedHeader writes the header h with its encoding b. It is the same
// as [Encoder.WriteHeader], but the encoding of the length in b does not need
// to be minimal.
func (e *Encoder) writeEncodedHeader(h Header, b []byte) (*ValueWriter, error) {
	notMinimal := options.Test(e.opt, options.FlagTLVMinimalLength) && len(b) != HeaderSize(h)
	switch {
	case notMinimal && e.curr.length != LengthIndefinite:
		// A shorter header changes the length of the definite-length data
		// values that contain it.
		return nil, &SyntaxError{ByteOffset: e.offset, Header: e.curr.header, Err: errors.New("length not minimally-encoded")}
	case notMinimal || e.convertHeader(h) != h:
		return e.WriteHeader(h)
	}
	if e.flushPending || e.peekLen > 0 || e.rawLen > 0 {
		return nil, errPendingWrite
	}
	if err := e.finishPrimitive(); err != nil {
		return nil, err
	}
	// WriteHeader handles an encoded header like a retry.
	e.peekHeader = h
	e.peekLen = copy(e.peekBuf[:], b)
	e.peekAt = 0
	w, err := e.WriteHeader(h)
	if _, ok := errors.AsType[*ioError](err); err != nil && !ok {
		e.peekLen = 0
		e.peekAt = 0
	}
	return w, err
}
