package oer_test

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/oer"
)

// roundTripCheck verifies that Marshal, MarshalWrite, Unmarshal, UnmarshalRead,
// and UnmarshalDecode all agree on encoding v to want and decoding back to v.
func roundTripCheck[T any](t *testing.T, v T, want []byte, opts ...asn1.Option) {
	t.Helper()

	got, err := oer.Marshal(v, opts...)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Marshal() = % X, want % X", got, want)
	}

	var buf bytes.Buffer
	if err := oer.MarshalWrite(&buf, v, opts...); err != nil {
		t.Fatalf("MarshalWrite() error = %v", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("MarshalWrite() = % X, want % X", buf.Bytes(), want)
	}

	var dst1 T
	if err := oer.Unmarshal(want, &dst1, opts...); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !reflect.DeepEqual(dst1, v) {
		t.Errorf("Unmarshal() = %#v, want %#v", dst1, v)
	}

	var dst2 T
	if err := oer.UnmarshalRead(bytes.NewReader(want), &dst2, opts...); err != nil {
		t.Fatalf("UnmarshalRead() error = %v", err)
	}
	if !reflect.DeepEqual(dst2, v) {
		t.Errorf("UnmarshalRead() = %#v, want %#v", dst2, v)
	}

	var dst3 T
	br := bufio.NewReader(bytes.NewReader(want))
	if err := oer.UnmarshalDecode(br, &dst3, opts...); err != nil {
		t.Fatalf("UnmarshalDecode() error = %v", err)
	}
	if !reflect.DeepEqual(dst3, v) {
		t.Errorf("UnmarshalDecode() = %#v, want %#v", dst3, v)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Errorf("UnmarshalDecode() left unread bytes (ReadByte err = %v)", err)
	}
}

// failReader fails the test if Read or ReadByte is called.
type failReader struct{ t *testing.T }

func (f failReader) Read([]byte) (int, error) {
	f.t.Error("unexpected Read call on zero-byte OER value")
	return 0, errors.New("unexpected read")
}

func (f failReader) ReadByte() (byte, error) {
	f.t.Error("unexpected ReadByte call on zero-byte OER value")
	return 0, errors.New("unexpected read")
}

// plainReader wraps an io.Reader without implementing io.ByteReader so tests
// exercise UnmarshalRead's internal buffering.
type plainReader struct{ r io.Reader }

func (p plainReader) Read(b []byte) (int, error) { return p.r.Read(b) }

// errReader returns err after yielding data.
type errReader struct {
	data []byte
	err  error
}

func (e *errReader) Read(p []byte) (int, error) {
	if len(e.data) > 0 {
		n := copy(p, e.data)
		e.data = e.data[n:]
		return n, nil
	}
	return 0, e.err
}

func (e *errReader) ReadByte() (byte, error) {
	if len(e.data) > 0 {
		b := e.data[0]
		e.data = e.data[1:]
		return b, nil
	}
	return 0, e.err
}

// errWriter always returns err from Write.
type errWriter struct{ err error }

func (e errWriter) Write([]byte) (int, error) { return 0, e.err }
