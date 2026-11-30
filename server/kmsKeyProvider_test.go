package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/golang-jwt/jwt/v5"
)

// fakeKMS implements kmsAPI with a local RSA key.
type fakeKMS struct {
	key       *rsa.PrivateKey
	usage     kmstypes.KeyUsageType
	algs      []kmstypes.SigningAlgorithmSpec
	signErr   error
	signedKey *rsa.PrivateKey // if set, signs with this key instead (simulates a replaced key)
	signCalls int
}

func newFakeKMS(t *testing.T) *fakeKMS {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeKMS{
		key:   key,
		usage: kmstypes.KeyUsageTypeSignVerify,
		algs:  []kmstypes.SigningAlgorithmSpec{kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256},
	}
}

func (f *fakeKMS) GetPublicKey(_ context.Context, _ *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	der, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	if err != nil {
		return nil, err
	}
	arn := "arn:aws:kms:eu-central-1:111111111111:key/test"
	return &kms.GetPublicKeyOutput{KeyId: &arn, PublicKey: der, KeyUsage: f.usage, SigningAlgorithms: f.algs}, nil
}

func (f *fakeKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	f.signCalls++
	if f.signErr != nil {
		return nil, f.signErr
	}
	if in.MessageType != kmstypes.MessageTypeDigest || in.SigningAlgorithm != kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256 {
		return nil, errors.New("unexpected sign input")
	}
	key := f.key
	if f.signedKey != nil {
		key = f.signedKey
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, in.Message)
	return &kms.SignOutput{Signature: sig}, err
}

func TestKMSKeyProviderSignsVerifiableTokens(t *testing.T) {
	api := newFakeKMS(t)
	p, err := newKMSKeyProvider(context.Background(), api, "alias/test")
	if err != nil {
		t.Fatal(err)
	}

	pub := p.verificationKeys()
	if len(pub) != 1 || pub[0].keyID != p.kid || len(pub[0].pem) == 0 {
		t.Fatalf("unexpected verification keys: %+v", pub)
	}

	priv, err := p.signingKey()
	if err != nil {
		t.Fatal(err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "x"})
	token.Header["kid"] = priv.keyID
	signed, err := signToken(token, priv)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := jwt.Parse(signed, func(tok *jwt.Token) (interface{}, error) {
		if tok.Header["kid"] != pub[0].keyID {
			t.Errorf("kid mismatch: %v", tok.Header["kid"])
		}
		return pub[0].key, nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !parsed.Valid {
		t.Fatalf("token does not verify: %v", err)
	}
}

func TestKMSKeyProviderRejectsWrongKeyUsage(t *testing.T) {
	api := newFakeKMS(t)
	api.usage = kmstypes.KeyUsageTypeEncryptDecrypt
	if _, err := newKMSKeyProvider(context.Background(), api, "k"); err == nil {
		t.Fatal("expected an error for an ENCRYPT_DECRYPT key")
	}
}

func TestKMSKeyProviderRejectsMissingAlgorithm(t *testing.T) {
	api := newFakeKMS(t)
	api.algs = []kmstypes.SigningAlgorithmSpec{kmstypes.SigningAlgorithmSpecRsassaPssSha256}
	if _, err := newKMSKeyProvider(context.Background(), api, "k"); err == nil {
		t.Fatal("expected an error without RSASSA_PKCS1_V1_5_SHA_256")
	}
}

func TestKMSKeyProviderRequiresKeyID(t *testing.T) {
	if _, err := newKMSKeyProvider(context.Background(), newFakeKMS(t), ""); err == nil {
		t.Fatal("expected an error for an empty key id")
	}
}

func TestKMSSignError(t *testing.T) {
	api := newFakeKMS(t)
	p, err := newKMSKeyProvider(context.Background(), api, "k")
	if err != nil {
		t.Fatal(err)
	}
	api.signErr = errors.New("AccessDeniedException")
	priv, _ := p.signingKey()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "x"})
	if _, err := signToken(token, priv); err == nil {
		t.Fatal("expected a sign error")
	}
}

func TestKMSSignatureOfReplacedKeyIsRefused(t *testing.T) {
	api := newFakeKMS(t)
	p, err := newKMSKeyProvider(context.Background(), api, "k")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	api.signedKey = other

	priv, _ := p.signingKey()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "x"})
	if _, err := signToken(token, priv); err == nil {
		t.Fatal("a signature the JWKS cannot verify must not be handed out")
	}
}

func TestKMSSignerRejectsOtherHashes(t *testing.T) {
	p, err := newKMSKeyProvider(context.Background(), newFakeKMS(t), "k")
	if err != nil {
		t.Fatal(err)
	}
	s := &kmsSigner{provider: p}
	if _, err := s.Sign(nil, make([]byte, 64), crypto.SHA512); err == nil {
		t.Fatal("expected an error for SHA-512")
	}
}
