package coer_test

import (
	"bytes"
	"testing"

	"codello.dev/asn1"
	"codello.dev/asn1/coer"
	"codello.dev/asn1/oer"
)

func TestOverrideOptions(t *testing.T) {
	t.Parallel()
	if got, err := coer.Marshal(true, oer.WithTrueByte(0x01)); err != nil || !bytes.Equal(got, []byte{0x01}) {
		t.Errorf("Marshal(WithTrueByte(1)) = (% X, %v), want 01", got, err)
	}
	var v bool
	if err := coer.Unmarshal([]byte{0x01}, &v, oer.WithTrueByte(0)); err != nil || !v {
		t.Errorf("Unmarshal(WithTrueByte(0)) = (%t, %v), want true", v, err)
	}
}

// Each function uses the COER options.
func TestFunctions(t *testing.T) {
	t.Parallel()
	value := asn1.SetOf[bool]{true, false}
	want := []byte{0x01, 0x02, 0x00, 0xFF}
	for name, marshal := range map[string]func(*bytes.Buffer) error{
		"Marshal": func(b *bytes.Buffer) error {
			data, err := coer.Marshal(value)
			b.Write(data)
			return err
		},
		"MarshalWrite": func(b *bytes.Buffer) error { return coer.MarshalWrite(b, value) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got bytes.Buffer
			if err := marshal(&got); err != nil || !bytes.Equal(got.Bytes(), want) {
				t.Errorf("wrote (% X, %v), want % X", got.Bytes(), err, want)
			}
		})
	}
	for name, unmarshal := range map[string]func([]byte) error{
		"Unmarshal":       func(b []byte) error { return coer.Unmarshal(b, new(bool)) },
		"UnmarshalRead":   func(b []byte) error { return coer.UnmarshalRead(bytes.NewReader(b), new(bool)) },
		"UnmarshalDecode": func(b []byte) error { return coer.UnmarshalDecode(bytes.NewReader(b), new(bool)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := unmarshal([]byte{0xFF}); err != nil {
				t.Errorf("error = %v", err)
			}
			// BASIC-OER accepts all non-zero octets as TRUE.
			if err := unmarshal([]byte{0x01}); err == nil {
				t.Error("decoding of a BASIC-OER value succeeded, want error")
			}
		})
	}
}
