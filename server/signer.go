package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// signer creates RS256 signatures for JWTs and exposes the matching public key
// for the JWKS endpoint. The private key may live in memory (localSigner) or in
// an external key store such as AWS KMS (kmsSigner).
type signer interface {
	// keyID returns the kid used in the JWT header and in the JWKS.
	keyID() string
	// publicKey returns the RSA public key that verifies the signatures.
	publicKey() *rsa.PublicKey
	// publicKeyPEM returns the PEM encoded public key (published as x5c in the JWKS).
	publicKeyPEM() []byte
	// sign returns the RSASSA-PKCS1-v1_5 SHA-256 signature of the JWT signing input.
	sign(ctx context.Context, signingInput []byte) ([]byte, error)
}

// signJWT builds a RS256 JWT with the given claims, sets the kid header and
// signs it with the signer.
func signJWT(ctx context.Context, s signer, claims jwt.Claims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.keyID()

	signingInput, err := token.SigningString()
	if err != nil {
		return "", err
	}

	signature, err := s.sign(ctx, []byte(signingInput))
	if err != nil {
		return "", err
	}

	return strings.Join([]string{signingInput, jwt.EncodeSegment(signature)}, "."), nil
}

// localSigner signs with an RSA key held in memory (loaded from files or generated at start).
type localSigner struct {
	private *keyMaterialPrivate
	public  *keyMaterialPublic
}

func newLocalSigner(km *keyMaterial) *localSigner {
	return &localSigner{private: &km.private, public: &km.public}
}

func (s *localSigner) keyID() string {
	return s.private.keyID
}

func (s *localSigner) publicKey() *rsa.PublicKey {
	if s.public != nil {
		return s.public.key
	}
	return &s.private.key.PublicKey
}

func (s *localSigner) publicKeyPEM() []byte {
	if s.public != nil {
		return s.public.pem
	}
	return nil
}

func (s *localSigner) sign(_ context.Context, signingInput []byte) ([]byte, error) {
	digest := sha256.Sum256(signingInput)
	return rsa.SignPKCS1v15(rand.Reader, s.private.key, crypto.SHA256, digest[:])
}
