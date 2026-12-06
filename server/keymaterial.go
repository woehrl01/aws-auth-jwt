package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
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

// rsaKeySize is the size of newly generated RSA keys.
const rsaKeySize = 3072

// Signing algorithms. The algorithm of a key is derived from its type, so keys
// stored by earlier versions need no migration.
const (
	algRS256 = "RS256"
	algES256 = "ES256"
)

// minRecommendedRSABits is the RSA key size below which a warning is logged:
// NIST (IR 8547) deprecates 112-bit security, i.e. RSA-2048, after 2030.
const minRecommendedRSABits = 3072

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
	return generateKeyPair(settings.signingAlgorithm)
}

// generateKeyPair generates a fresh key pair for algorithm and returns it PEM
// encoded: RSA-3072 (PKCS#1 private key) for RS256 or an empty algorithm, P-256
// (PKCS#8 private key) for ES256. The public key is PKIX encoded.
func generateKeyPair(algorithm string) ([]byte, []byte, error) {
	var key crypto.Signer
	var privateBlock *pem.Block
	switch algorithm {
	case "", algRS256:
		rsaKey, err := rsa.GenerateKey(rand.Reader, rsaKeySize)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate private key: %w", err)
		}
		key = rsaKey
		privateBlock = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}
	case algES256:
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate private key: %w", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(ecKey)
		if err != nil {
			return nil, nil, fmt.Errorf("unable to marshal private key: %w", err)
		}
		key = ecKey
		privateBlock = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	default:
		return nil, nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	asn1Bytes, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, fmt.Errorf("unable to marshal public key: %w", err)
	}
	pemDataPublic := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: asn1Bytes})

	log.Debugf("generated %s key pair", algorithm)
	return pem.EncodeToMemory(privateBlock), pemDataPublic, nil
}

type keyMaterial struct {
	public  keyMaterialPublic
	private keyMaterialPrivate
}

type keyMaterialPublic struct {
	pem       []byte
	key       crypto.PublicKey
	algorithm string
	keyID     string
	// certificates is the X.509 certificate chain (leaf first) if the
	// public material is a certificate chain, e.g. cert-manager's tls.crt. It is
	// empty for a bare PUBLIC KEY.
	certificates []*x509.Certificate
}

type keyMaterialPrivate struct {
	pem       []byte
	key       crypto.Signer
	algorithm string
	keyID     string
}

func getKeyMaterialFromKeys(pemDataPrivate []byte, pemDataPublic []byte) (*keyMaterial, error) {
	privateKey, err := parsePrivateKeyPEM(pemDataPrivate)
	if err != nil {
		return nil, fmt.Errorf("error parsing private key: %w", err)
	}

	publicKey, err := parsePublicKeyPEM(pemDataPublic)
	if err != nil {
		return nil, fmt.Errorf("error parsing public key: %w", err)
	}

	if !publicKeysEqual(privateKey.Public(), publicKey) {
		return nil, fmt.Errorf("public key does not match private key")
	}

	algorithm, err := signingAlgorithmFor(publicKey)
	if err != nil {
		return nil, err
	}

	certificates, err := certificateChain(pemDataPublic, publicKey)
	if err != nil {
		return nil, err
	}

	thumbprint := sha256.Sum256(pemDataPublic)
	kid := base64.RawURLEncoding.EncodeToString(thumbprint[:])

	return &keyMaterial{
		private: keyMaterialPrivate{
			pem:       pemDataPrivate,
			key:       privateKey,
			algorithm: algorithm,
			keyID:     kid,
		},
		public: keyMaterialPublic{
			pem:          pemDataPublic,
			key:          publicKey,
			algorithm:    algorithm,
			keyID:        kid,
			certificates: certificates,
		},
	}, nil
}

// parsePrivateKeyPEM accepts the RSA formats of earlier versions (PKCS#1, PKCS#8)
// and, as fallback, ECDSA keys (SEC1, PKCS#8). RSA is tried first so that every
// key accepted before is parsed exactly as before.
func parsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	rsaKey, rsaErr := jwt.ParseRSAPrivateKeyFromPEM(data)
	if rsaErr == nil {
		return rsaKey, nil
	}
	ecKey, ecErr := jwt.ParseECPrivateKeyFromPEM(data)
	if ecErr == nil {
		return ecKey, nil
	}
	return nil, fmt.Errorf("unsupported or invalid private key, expected RSA or ECDSA P-256 (RSA: %v; ECDSA: %v)", rsaErr, ecErr)
}

// parsePublicKeyPEM accepts PKIX, PKCS#1 and certificates for RSA and, as
// fallback, PKIX and certificates for ECDSA.
func parsePublicKeyPEM(data []byte) (crypto.PublicKey, error) {
	rsaKey, rsaErr := jwt.ParseRSAPublicKeyFromPEM(data)
	if rsaErr == nil {
		return rsaKey, nil
	}
	ecKey, ecErr := jwt.ParseECPublicKeyFromPEM(data)
	if ecErr == nil {
		return ecKey, nil
	}
	return nil, fmt.Errorf("unsupported or invalid public key, expected RSA or ECDSA P-256 (RSA: %v; ECDSA: %v)", rsaErr, ecErr)
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// signingAlgorithmFor returns the JWS algorithm tokens are signed with for pub.
func signingAlgorithmFor(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return algRS256, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return "", fmt.Errorf("unsupported curve %s, only P-256 (ES256) is supported", k.Curve.Params().Name)
		}
		return algES256, nil
	default:
		return "", fmt.Errorf("unsupported signing key type %T", pub)
	}
}

// warnIfWeakKey logs a warning if m is an RSA key below minRecommendedRSABits.
// Such keys keep working; source names where the key came from.
func warnIfWeakKey(m *keyMaterial, source string) {
	if k, ok := m.public.key.(*rsa.PublicKey); ok && k.N.BitLen() < minRecommendedRSABits {
		log.Warnf("signing key %s from %s is RSA-%d; NIST deprecates RSA keys below %d bits after 2030, replace or rotate it", m.public.keyID, source, k.N.BitLen(), minRecommendedRSABits)
	}
}

// certificateChain returns the certificates in pemData if it is
// an X.509 certificate chain whose leaf (first certificate) holds publicKey.
// It returns nil if pemData contains anything other than certificates, such as a
// bare PUBLIC KEY.
func certificateChain(pemData []byte, publicKey crypto.PublicKey) ([]*x509.Certificate, error) {
	var chain [][]byte
	for rest := pemData; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, nil
		}
		chain = append(chain, block.Bytes)
	}
	if len(chain) == 0 {
		return nil, nil
	}
	// every certificate is published in x5c, and strict consumers reject the whole
	// JWKS if any of them is malformed: validate all of them, not just the leaf
	certs := make([]*x509.Certificate, len(chain))
	for i, der := range chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("error parsing certificate %d of the chain: %w", i+1, err)
		}
		certs[i] = cert
	}
	if !publicKeysEqual(publicKey, certs[0].PublicKey) {
		return nil, fmt.Errorf("public key does not match the first certificate")
	}
	return certs, nil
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
