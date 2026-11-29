package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
	log "github.com/sirupsen/logrus"
)

const rsaKeySize = 2048

func getPrivateKeysFromFile(privateKeyLocation string, publicKeyLocation string) ([]byte, []byte, error) {
	pemDataPrivate, err := os.ReadFile(privateKeyLocation)
	if err != nil {
		return nil, nil, err
	}
	log.Infof("Loaded private key from %s", privateKeyLocation)

	pemDataPublic, err := os.ReadFile(publicKeyLocation)
	if err != nil {
		return nil, nil, err
	}

	log.Infof("Loaded public key from %s", publicKeyLocation)
	return pemDataPrivate, pemDataPublic, nil
}

func getPrivateKeys() ([]byte, []byte, error) {
	if settings.hasCustomKeys() {
		return getPrivateKeysFromFile(settings.privateKeyFile, settings.publicKeyFile)
	}
	return getPrivateKeysGenerated()
}

// getPrivateKeysGenerated generates a fresh RSA key pair and returns it PEM encoded.
func getPrivateKeysGenerated() ([]byte, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, rsaKeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	pemDataPrivate := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	asn1Bytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to marshal public key: %w", err)
	}

	pemDataPublic := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: asn1Bytes,
	})

	log.Debug("generated private and public key")

	return pemDataPrivate, pemDataPublic, nil
}

type keyMaterial struct {
	public  keyMaterialPublic
	private keyMaterialPrivate
}

type keyMaterialPublic struct {
	pem   []byte
	key   *rsa.PublicKey
	keyID string
}

type keyMaterialPrivate struct {
	pem   []byte
	key   *rsa.PrivateKey
	keyID string
}

func getKeyMaterialFromKeys(pemDataPrivate []byte, pemDataPublic []byte) (*keyMaterial, error) {
	privateKey, err := jwt.ParseRSAPrivateKeyFromPEM(pemDataPrivate)
	if err != nil {
		return nil, fmt.Errorf("error parsing private key: %w", err)
	}

	publicKey, err := jwt.ParseRSAPublicKeyFromPEM(pemDataPublic)
	if err != nil {
		return nil, fmt.Errorf("error parsing public key: %w", err)
	}

	if !privateKey.PublicKey.Equal(publicKey) {
		return nil, fmt.Errorf("public key does not match private key")
	}

	thumbprint := sha256.Sum256(pemDataPublic)
	kid := base64.RawURLEncoding.EncodeToString(thumbprint[:])

	return &keyMaterial{
		private: keyMaterialPrivate{
			pem:   pemDataPrivate,
			key:   privateKey,
			keyID: kid,
		},
		public: keyMaterialPublic{
			pem:   pemDataPublic,
			key:   publicKey,
			keyID: kid,
		},
	}, nil
}

func getKeyMaterial() (*keyMaterial, error) {
	pemDataPrivate, pemDataPublic, err := getPrivateKeys()
	if err != nil {
		return nil, fmt.Errorf("could not get private keys: %w", err)
	}

	return getKeyMaterialFromKeys(pemDataPrivate, pemDataPublic)
}

// keyProvider supplies the key used to sign new tokens and the set of keys
// that are published on the JWKS endpoint for token verification.
type keyProvider interface {
	// signingKey returns the key that must be used to sign new tokens.
	signingKey() (*keyMaterialPrivate, error)
	// verificationKeys returns all public keys that tokens may currently be signed with.
	verificationKeys() []*keyMaterialPublic
}

// staticKeyProvider serves a single key pair for the lifetime of the process.
// It is used when key rotation is disabled (e.g. local development).
type staticKeyProvider struct {
	keys *keyMaterial
}

func (p *staticKeyProvider) signingKey() (*keyMaterialPrivate, error) {
	return &p.keys.private, nil
}

func (p *staticKeyProvider) verificationKeys() []*keyMaterialPublic {
	return []*keyMaterialPublic{&p.keys.public}
}
