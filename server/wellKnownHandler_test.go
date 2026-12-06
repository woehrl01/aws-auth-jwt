package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// testCertificateKeyPair returns a cert-manager style key pair: tls.key and a
// tls.crt that holds the leaf certificate followed by its issuer.
func testCertificateKeyPair(t *testing.T) (keyPEM, chainPEM []byte, chain [][]byte) {
	t.Helper()
	newCert := func(cn string, pub *rsa.PublicKey, parent *x509.Certificate, signer *rsa.PrivateKey) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  parent == nil,
		}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	caKey, err := rsa.GenerateKey(rand.Reader, rsaKeySize)
	if err != nil {
		t.Fatal(err)
	}
	ca := newCert("CA", &caKey.PublicKey, nil, caKey)
	key, err := rsa.GenerateKey(rand.Reader, rsaKeySize)
	if err != nil {
		t.Fatal(err)
	}
	leaf := newCert("AWS AUTH JWT", &key.PublicKey, ca, caKey)

	chain = [][]byte{leaf.Raw, ca.Raw}
	for _, der := range chain {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return keyPEM, chainPEM, chain
}

func serveJWKS(t *testing.T, keys keyProvider) jose.JSONWebKeySet {
	t.Helper()
	w := httptest.NewRecorder()
	(&wellKnownHandler{keys: keys}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", w.Code)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(w.Body.Bytes(), &set); err != nil {
		t.Fatalf("JWKS must be parseable by go-jose: %s\n%s", err, w.Body.String())
	}
	return set
}

func TestWellKnownHandlerJWKSIsValid(t *testing.T) {
	generatedPrivate, generatedPublic, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	generated, err := getKeyMaterialFromKeys(generatedPrivate, generatedPublic)
	if err != nil {
		t.Fatal(err)
	}

	certPrivate, certChain, chainDER := testCertificateKeyPair(t)
	imported, err := getKeyMaterialFromKeys(certPrivate, certChain)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		material *keyMaterial
		wantX5c  [][]byte
	}{
		{name: "generated public key has no x5c", material: generated},
		{name: "imported certificate chain is published as DER", material: imported, wantX5c: chainDER},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := serveJWKS(t, &staticKeyProvider{keys: tt.material})
			if len(set.Keys) != 1 {
				t.Fatalf("expected 1 key, got %d", len(set.Keys))
			}
			jwk := set.Keys[0]
			if !jwk.Valid() || !jwk.IsPublic() {
				t.Fatal("expected a valid public key")
			}
			if jwk.KeyID != tt.material.public.keyID || jwk.Algorithm != "RS256" || jwk.Use != "sig" {
				t.Fatalf("unexpected key metadata: kid=%s alg=%s use=%s", jwk.KeyID, jwk.Algorithm, jwk.Use)
			}
			pub, ok := jwk.Key.(*rsa.PublicKey)
			if !ok || !pub.Equal(tt.material.public.key) {
				t.Fatal("published key does not match the signing key")
			}
			if len(jwk.Certificates) != len(tt.wantX5c) {
				t.Fatalf("expected %d certificates in x5c, got %d", len(tt.wantX5c), len(jwk.Certificates))
			}
			for i, cert := range jwk.Certificates {
				if !bytes.Equal(cert.Raw, tt.wantX5c[i]) {
					t.Errorf("x5c[%d] does not match the certificate", i)
				}
			}
		})
	}
}

func TestWellKnownHandlerOmitsX5cForPublicKey(t *testing.T) {
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	material, err := getKeyMaterialFromKeys(private, public)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	(&wellKnownHandler{keys: &staticKeyProvider{keys: material}}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	var raw struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw.Keys[0]["x5c"]; ok {
		t.Fatal("x5c must be omitted for a bare public key")
	}
}

// A malformed certificate after a valid leaf must be rejected: it would be published
// in x5c and make strict consumers reject the whole JWKS.
func TestCertificateChainRejectsMalformedCertificate(t *testing.T) {
	keyPEM, chainPEM, _ := testCertificateKeyPair(t)
	broken := append(append([]byte{}, chainPEM...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})...)

	if _, err := getKeyMaterialFromKeys(keyPEM, chainPEM); err != nil {
		t.Fatalf("valid chain must be accepted: %s", err)
	}
	if _, err := getKeyMaterialFromKeys(keyPEM, broken); err == nil {
		t.Fatal("expected a chain with a malformed certificate to be rejected")
	}
}

type fixedKeys []*keyMaterialPublic

func (k fixedKeys) signingKey() (*keyMaterialPrivate, error) { return nil, nil }
func (k fixedKeys) verificationKeys() []*keyMaterialPublic   { return k }

// During an algorithm switch the JWKS holds keys of both types.
func TestWellKnownHandlerMixedKeyTypes(t *testing.T) {
	var keys fixedKeys
	for _, alg := range []string{algRS256, algES256} {
		private, public, err := generateKeyPair(alg)
		if err != nil {
			t.Fatal(err)
		}
		m, err := getKeyMaterialFromKeys(private, public)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, &m.public)
	}
	set := serveJWKS(t, keys)
	if len(set.Keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(set.Keys))
	}
	for i, want := range []string{algRS256, algES256} {
		key := set.Keys[i]
		if !key.Valid() || key.Algorithm != want || key.Use != "sig" || key.KeyID != keys[i].keyID {
			t.Errorf("key %d: alg %q use %q kid %q valid %v", i, key.Algorithm, key.Use, key.KeyID, key.Valid())
		}
	}
	if _, ok := set.Keys[1].Key.(*ecdsa.PublicKey); !ok {
		t.Errorf("ES256 key has type %T, want *ecdsa.PublicKey", set.Keys[1].Key)
	}
}
