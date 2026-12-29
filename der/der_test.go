// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package der_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	stdasn1 "encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/der"
	"codello.dev/asn1/tlv"
)

// Subset of the X.509 certificate schema in RFC 5280, Section 4.1.
// A CHOICE or open type is represented as ber.RawValue.

type certificate struct {
	TBSCertificate     tbsCertificate
	SignatureAlgorithm algorithmIdentifier
	SignatureValue     asn1.BitString
}

type tbsCertificate struct {
	Version              int `asn1:"explicit,tag:0"` // DEFAULT v1
	SerialNumber         *big.Int
	Signature            algorithmIdentifier
	Issuer               name
	Validity             validity
	Subject              name
	SubjectPublicKeyInfo subjectPublicKeyInfo
	IssuerUniqueID       *asn1.BitString `asn1:"tag:1,optional"`
	SubjectUniqueID      *asn1.BitString `asn1:"tag:2,optional"`
	Extensions           []extension     `asn1:"explicit,tag:3,optional"`
}

func (tbsCertificate) ASN1Schema() *asn1.Schema {
	s := asn1.ReflectSchema[tbsCertificate]()
	s.Components[0].Default = 0
	return s
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters ber.RawValue `asn1:"optional"`
}

type name []asn1.SetOf[attributeTypeAndValue]

type attributeTypeAndValue struct {
	Type  asn1.ObjectIdentifier
	Value ber.RawValue
}

type validity struct {
	NotBefore ber.RawValue
	NotAfter  ber.RawValue
}

type subjectPublicKeyInfo struct {
	Algorithm        algorithmIdentifier
	SubjectPublicKey asn1.BitString
}

type extension struct {
	ExtnID    asn1.ObjectIdentifier
	Critical  bool // DEFAULT FALSE
	ExtnValue []byte
}

func (extension) ASN1Schema() *asn1.Schema {
	s := asn1.ReflectSchema[extension]()
	s.Components[1].Default = false
	return s
}

// testCertificates generates test X.509 certificates via crypto/x509.
var testCertificates = sync.OnceValues(func() (map[string][]byte, error) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	rawSubject, err := stdasn1.Marshal(pkix.RDNSequence{
		{{Type: stdasn1.ObjectIdentifier{2, 5, 4, 10}, Value: "Org"}},
		{
			{Type: stdasn1.ObjectIdentifier{2, 5, 4, 11}, Value: "Unit"},
			{Type: stdasn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Multi"},
		},
	})
	if err != nil {
		return nil, err
	}

	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA", Organization: []string{"Test"}, Country: []string{"DE"}},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	leaf := &x509.Certificate{
		SerialNumber: new(big.Int).Lsh(big.NewInt(1), 150),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Date(2026, 6, 1, 12, 30, 15, 0, time.UTC),
		NotAfter:     time.Date(2060, 6, 1, 12, 30, 15, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"example.com", "www.example.com"},
		IPAddresses:  []net.IP{net.IPv4(192, 0, 2, 1), net.ParseIP("2001:db8::1")},
	}
	multi := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		RawSubject:   rawSubject,
		NotBefore:    ca.NotBefore,
		NotAfter:     ca.NotAfter,
	}

	var errs []error
	create := func(tmpl, parent *x509.Certificate, pub, priv any) []byte {
		b, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
		errs = append(errs, err)
		return b
	}
	caCert, err := x509.ParseCertificate(create(ca, ca, rsaKey.Public(), rsaKey))
	if err != nil {
		return nil, err
	}
	certs := map[string][]byte{
		"RSA":            caCert.Raw,
		"ECDSA":          create(leaf, caCert, ecKey.Public(), rsaKey),
		"Ed25519":        create(ca, ca, edKey.Public(), edKey),
		"MultiValuedRDN": create(multi, caCert, edKey.Public(), rsaKey),
	}
	return certs, errors.Join(errs...)
})

func TestX509(t *testing.T) {
	t.Parallel()
	certs, err := testCertificates()
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range certs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want, err := x509.ParseCertificate(b)
			if err != nil {
				t.Fatal(err)
			}
			var cert certificate
			if err := der.Unmarshal(b, &cert); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if cert.TBSCertificate.SerialNumber.Cmp(want.SerialNumber) != 0 {
				t.Errorf("SerialNumber = %v, want %v", cert.TBSCertificate.SerialNumber, want.SerialNumber)
			}
			if got := len(cert.TBSCertificate.Extensions); got != len(want.Extensions) {
				t.Errorf("len(Extensions) = %d, want %d", got, len(want.Extensions))
			}
			checkTime(t, cert.TBSCertificate.Validity.NotBefore, want.NotBefore)
			checkTime(t, cert.TBSCertificate.Validity.NotAfter, want.NotAfter)
			// Marshal must sort the elements of each SET OF again.
			for _, rdn := range cert.TBSCertificate.Subject {
				slices.Reverse(rdn)
			}
			got, err := der.Marshal(&cert)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, b) {
				t.Errorf("Marshal() = %x, want %x", got, b)
			}
		})
	}
}

// checkTime decodes the UTCTime or GeneralizedTime in raw and compares it with want.
func checkTime(t *testing.T, raw ber.RawValue, want time.Time) {
	t.Helper()
	var got time.Time
	switch h, _, _ := raw.Header(); h.Tag {
	case asn1.TagUTCTime:
		var v asn1.UTCTime
		if err := der.Unmarshal(raw, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		got = time.Time(v)
	case asn1.TagGeneralizedTime:
		var v asn1.GeneralizedTime
		if err := der.Unmarshal(raw, &v); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		got = time.Time(v)
	default:
		t.Fatalf("time has tag %v", h.Tag)
	}
	if !got.Equal(want) {
		t.Errorf("time = %v, want %v", got, want)
	}
}

func TestUnmarshal_OverrideOptions(t *testing.T) {
	t.Parallel()
	indefinite := []byte{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00}
	if err := der.Unmarshal(indefinite, new([]int)); err == nil {
		t.Error("Unmarshal() of indefinite length succeeded, want error")
	}
	if err := der.Unmarshal(indefinite, new([]int), tlv.RequireDefiniteLength(false)); err != nil {
		t.Errorf("Unmarshal(RequireDefiniteLength(false)) error = %v", err)
	}
}

// Each function uses the DER options.
func TestFunctions(t *testing.T) {
	t.Parallel()
	value := asn1.SetOf[int]{2, 1}
	want := []byte{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}
	for name, marshal := range map[string]func(*bytes.Buffer) error{
		"MarshalWrite":  func(b *bytes.Buffer) error { return der.MarshalWrite(b, value) },
		"MarshalEncode": func(b *bytes.Buffer) error { return der.MarshalEncode(tlv.NewEncoder(b), value) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got bytes.Buffer
			if err := marshal(&got); err != nil || !bytes.Equal(got.Bytes(), want) {
				t.Errorf("wrote (% X, %v), want % X", got.Bytes(), err, want)
			}
		})
	}
	for name, unmarshal := range map[string]func(io.Reader) error{
		"UnmarshalRead":      func(r io.Reader) error { return der.UnmarshalRead(r, new(bool)) },
		"UnmarshalDecode":    func(r io.Reader) error { return der.UnmarshalDecode(tlv.NewDecoder(r), new(bool)) },
		"UnmarshalDecodeAll": func(r io.Reader) error { return der.UnmarshalDecodeAll(tlv.NewDecoder(r), new([]bool)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := unmarshal(bytes.NewReader([]byte{0x01, 0x01, 0xFF})); err != nil {
				t.Errorf("error = %v", err)
			}
			// BER accepts all non-zero octets as TRUE.
			if err := unmarshal(bytes.NewReader([]byte{0x01, 0x01, 0x01})); err == nil {
				t.Error("decoding of a BER value succeeded, want error")
			}
		})
	}
}
