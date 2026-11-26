package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/request"
	"github.com/aws/aws-sdk-go/service/kms"
	"github.com/golang-jwt/jwt/v5"
)

const fakeKMSKeyArn = "arn:aws:kms:eu-central-1:123456789012:key/00000000-0000-0000-0000-000000000000"

// fakeKMS emulates the KMS Sign/GetPublicKey API with a local RSA key.
type fakeKMS struct {
	key        *rsa.PrivateKey
	keyUsage   string
	algorithms []string
	signErr    error
	signCalls  int
	// tamper makes Sign return a signature of a different key
	tamper *rsa.PrivateKey
}

func newFakeKMS(t *testing.T) *fakeKMS {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeKMS{
		key:        key,
		keyUsage:   kms.KeyUsageTypeSignVerify,
		algorithms: []string{kms.SigningAlgorithmSpecRsassaPkcs1V15Sha256, kms.SigningAlgorithmSpecRsassaPssSha256},
	}
}

func (f *fakeKMS) GetPublicKeyWithContext(_ aws.Context, in *kms.GetPublicKeyInput, _ ...request.Option) (*kms.GetPublicKeyOutput, error) {
	der, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &kms.GetPublicKeyOutput{
		KeyId:             aws.String(fakeKMSKeyArn),
		KeySpec:           aws.String(kms.KeySpecRsa2048),
		KeyUsage:          aws.String(f.keyUsage),
		PublicKey:         der,
		SigningAlgorithms: aws.StringSlice(f.algorithms),
	}, nil
}

func (f *fakeKMS) SignWithContext(_ aws.Context, in *kms.SignInput, _ ...request.Option) (*kms.SignOutput, error) {
	f.signCalls++
	if f.signErr != nil {
		return nil, f.signErr
	}
	if aws.StringValue(in.KeyId) != fakeKMSKeyArn ||
		aws.StringValue(in.MessageType) != kms.MessageTypeRaw ||
		aws.StringValue(in.SigningAlgorithm) != kms.SigningAlgorithmSpecRsassaPkcs1V15Sha256 {
		return nil, errors.New("unexpected sign input")
	}
	key := f.key
	if f.tamper != nil {
		key = f.tamper
	}
	digest := sha256.Sum256(in.Message)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{KeyId: in.KeyId, Signature: sig, SigningAlgorithm: in.SigningAlgorithm}, nil
}

func TestKMSSigner_SignVerifiesWithPublicKey(t *testing.T) {
	fake := newFakeKMS(t)
	s, err := newKMSSigner(context.Background(), fake, "alias/test")
	if err != nil {
		t.Fatal(err)
	}

	der, _ := x509.MarshalPKIXPublicKey(&fake.key.PublicKey)
	thumbprint := sha256.Sum256(der)
	if s.keyID() != base64.RawURLEncoding.EncodeToString(thumbprint[:]) {
		t.Fatalf("unexpected kid %s", s.keyID())
	}

	token, err := signJWT(context.Background(), s, jwt.MapClaims{"sub": "test"})
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := jwt.Parse(token, func(*jwt.Token) (interface{}, error) { return &fake.key.PublicKey, nil }, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil {
		t.Fatalf("token does not verify: %s", err)
	}
	if parsed.Header["alg"] != "RS256" || parsed.Header["kid"] != s.keyID() {
		t.Fatalf("unexpected header %v", parsed.Header)
	}

	// JWKS published for the KMS signer verifies the token as well
	w := httptest.NewRecorder()
	(&wellKnownHandler{signer: s}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	pub := parseJWKSForTest(t, w.Body.Bytes(), s.keyID())
	if _, err := jwt.Parse(token, func(*jwt.Token) (interface{}, error) { return pub, nil }, jwt.WithValidMethods([]string{"RS256"})); err != nil {
		t.Fatalf("token does not verify against JWKS: %s", err)
	}
	if !strings.Contains(string(s.publicKeyPEM()), "BEGIN PUBLIC KEY") {
		t.Fatal("public key PEM missing")
	}
}

func TestKMSSigner_Errors(t *testing.T) {
	ctx := context.Background()

	if _, err := newKMSSigner(ctx, newFakeKMS(t), ""); err == nil {
		t.Error("expected error for empty key id")
	}

	fake := newFakeKMS(t)
	fake.keyUsage = kms.KeyUsageTypeEncryptDecrypt
	if _, err := newKMSSigner(ctx, fake, "alias/test"); err == nil {
		t.Error("expected error for ENCRYPT_DECRYPT key")
	}

	fake = newFakeKMS(t)
	fake.algorithms = []string{kms.SigningAlgorithmSpecRsassaPssSha256}
	if _, err := newKMSSigner(ctx, fake, "alias/test"); err == nil {
		t.Error("expected error for key without PKCS1 v1.5 SHA-256")
	}

	fake = newFakeKMS(t)
	s, _ := newKMSSigner(ctx, fake, "alias/test")
	fake.signErr = errors.New("throttled")
	if _, err := signJWT(ctx, s, jwt.MapClaims{"sub": "x"}); err == nil {
		t.Error("expected error when KMS Sign fails")
	}

	fake.signErr = nil
	fake.tamper, _ = rsa.GenerateKey(rand.Reader, 2048)
	if _, err := signJWT(ctx, s, jwt.MapClaims{"sub": "x"}); err == nil {
		t.Error("expected error when signature does not match the cached public key")
	}

	fake.tamper = nil
	if _, err := s.sign(ctx, make([]byte, kmsMaxRawMessageSize+1)); err == nil {
		t.Error("expected error for oversized signing input")
	}
}
