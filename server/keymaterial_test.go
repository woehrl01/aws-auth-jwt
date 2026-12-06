package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func pemBlock(t *testing.T, typ string, der []byte, err error) []byte {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func pkcs8PEM(t *testing.T, key crypto.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	return pemBlock(t, "PRIVATE KEY", der, err)
}

func pkixPEM(t *testing.T, key crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	return pemBlock(t, "PUBLIC KEY", der, err)
}

func selfSignedPEM(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "legacy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return pemBlock(t, "CERTIFICATE", der, err)
}

func expectedKeyID(public []byte) string {
	sum := sha256.Sum256(public)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Keys imported from versions before 1.0.0 (cert-manager secrets, key files) and
// 1.0.x managed keys must keep their kid and stay RS256.
func TestKeyMaterialAcceptsLegacyFormats(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	pkcs1Public := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)})

	tests := []struct {
		name            string
		private, public []byte
		certificates    int
	}{
		{"pkcs1 + pkix", pkcs1, pkixPEM(t, &key.PublicKey), 0},
		{"pkcs8 + pkix", pkcs8PEM(t, key), pkixPEM(t, &key.PublicKey), 0},
		{"pkcs1 + pkcs1 public", pkcs1, pkcs1Public, 0},
		{"pkcs1 + certificate", pkcs1, selfSignedPEM(t, key), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := getKeyMaterialFromKeys(tt.private, tt.public)
			if err != nil {
				t.Fatal(err)
			}
			if m.private.algorithm != algRS256 || m.public.algorithm != algRS256 {
				t.Errorf("algorithm = %q/%q, want RS256", m.private.algorithm, m.public.algorithm)
			}
			if want := expectedKeyID(tt.public); m.public.keyID != want || m.private.keyID != want {
				t.Errorf("kid = %q/%q, want %q", m.private.keyID, m.public.keyID, want)
			}
			if len(m.public.certificates) != tt.certificates {
				t.Errorf("certificates = %d, want %d", len(m.public.certificates), tt.certificates)
			}
		})
	}
}

func TestKeyMaterialES256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	for name, private := range map[string][]byte{
		"pkcs8": pkcs8PEM(t, key),
		"sec1":  pemBlock(t, "EC PRIVATE KEY", sec1, err),
	} {
		t.Run(name, func(t *testing.T) {
			m, err := getKeyMaterialFromKeys(private, pkixPEM(t, &key.PublicKey))
			if err != nil {
				t.Fatal(err)
			}
			if m.private.algorithm != algES256 || m.public.algorithm != algES256 {
				t.Errorf("algorithm = %q/%q, want ES256", m.private.algorithm, m.public.algorithm)
			}
		})
	}
}

func TestKeyMaterialRejectsUnsupportedKeys(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa1, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa2, _ := rsa.GenerateKey(rand.Reader, 2048)

	tests := []struct {
		name            string
		private, public []byte
		want            string
	}{
		{"p384", pkcs8PEM(t, p384), pkixPEM(t, &p384.PublicKey), "unsupported"},
		{"ed25519", pkcs8PEM(t, edPrivate), pkixPEM(t, edPublic), "unsupported"},
		{"mismatched rsa", pkcs8PEM(t, rsa1), pkixPEM(t, &rsa2.PublicKey), "does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := getKeyMaterialFromKeys(tt.private, tt.public)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestWarnIfWeakKey(t *testing.T) {
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	tests := []struct {
		name            string
		private, public []byte
		warns           bool
	}{
		{"rsa-2048", pkcs8PEM(t, rsa2048), pkixPEM(t, &rsa2048.PublicKey), true},
		{"rsa-3072", pkcs8PEM(t, rsa3072), pkixPEM(t, &rsa3072.PublicKey), false},
		{"p256", pkcs8PEM(t, p256), pkixPEM(t, &p256.PublicKey), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)
			m, err := getKeyMaterialFromKeys(tt.private, tt.public)
			if err != nil {
				t.Fatal(err)
			}
			warnIfWeakKey(m, "test")
			if got := strings.Contains(logs.String(), "RSA-2048"); got != tt.warns {
				t.Errorf("warned = %v, want %v: %s", got, tt.warns, logs.String())
			}
		})
	}
}

func TestGenerateKeyPair(t *testing.T) {
	for _, tt := range []struct {
		algorithm, want string
		rsaBits         int
	}{
		{algRS256, algRS256, 3072},
		{"", algRS256, 3072},
		{algES256, algES256, 0},
	} {
		t.Run(tt.algorithm, func(t *testing.T) {
			private, public, err := generateKeyPair(tt.algorithm)
			if err != nil {
				t.Fatal(err)
			}
			m, err := getKeyMaterialFromKeys(private, public)
			if err != nil {
				t.Fatal(err)
			}
			if m.public.algorithm != tt.want {
				t.Errorf("algorithm = %q, want %q", m.public.algorithm, tt.want)
			}
			if k, ok := m.public.key.(*rsa.PublicKey); ok && k.N.BitLen() != tt.rsaBits {
				t.Errorf("RSA key has %d bits, want %d", k.N.BitLen(), tt.rsaBits)
			}
		})
	}
	if _, _, err := generateKeyPair("PS256"); err == nil {
		t.Error("expected an error for an unsupported algorithm")
	}
}
