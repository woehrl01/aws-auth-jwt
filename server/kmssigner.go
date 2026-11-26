package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/request"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/kms"
	log "github.com/sirupsen/logrus"
)

// kmsMaxRawMessageSize is the largest message KMS signs with MessageType RAW.
const kmsMaxRawMessageSize = 4096

// kmsAPI is the subset of the KMS client used by the signer (allows a fake in tests).
type kmsAPI interface {
	SignWithContext(ctx aws.Context, input *kms.SignInput, opts ...request.Option) (*kms.SignOutput, error)
	GetPublicKeyWithContext(ctx aws.Context, input *kms.GetPublicKeyInput, opts ...request.Option) (*kms.GetPublicKeyOutput, error)
}

// kmsSigner signs JWTs with an asymmetric AWS KMS key (RSA, SIGN_VERIFY). The
// private key never leaves KMS; the public key is fetched once at start.
type kmsSigner struct {
	api    kmsAPI
	keyArn string
	kid    string
	pub    *rsa.PublicKey
	pem    []byte
}

func newKMSClient(region string) (kmsAPI, error) {
	cfg := aws.NewConfig()
	if region != "" {
		cfg = cfg.WithRegion(region)
	}
	sess, err := session.NewSession(cfg)
	if err != nil {
		return nil, err
	}
	return kms.New(sess), nil
}

func newKMSSigner(ctx context.Context, api kmsAPI, keyID string) (*kmsSigner, error) {
	if keyID == "" {
		return nil, errors.New("KMS_KEY_ID is required for SIGNER=kms")
	}

	out, err := api.GetPublicKeyWithContext(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("kms GetPublicKey failed: %w", err)
	}

	if aws.StringValue(out.KeyUsage) != kms.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("kms key usage is %q, expected %s", aws.StringValue(out.KeyUsage), kms.KeyUsageTypeSignVerify)
	}
	if !containsString(aws.StringValueSlice(out.SigningAlgorithms), kms.SigningAlgorithmSpecRsassaPkcs1V15Sha256) {
		return nil, fmt.Errorf("kms key does not support %s", kms.SigningAlgorithmSpecRsassaPkcs1V15Sha256)
	}

	parsed, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("could not parse kms public key: %w", err)
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("kms public key is not an RSA key")
	}

	thumbprint := sha256.Sum256(out.PublicKey)
	s := &kmsSigner{
		api:    api,
		keyArn: aws.StringValue(out.KeyId),
		kid:    base64.RawURLEncoding.EncodeToString(thumbprint[:]),
		pub:    pub,
		pem:    pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: out.PublicKey}),
	}
	if s.keyArn == "" {
		s.keyArn = keyID
	}

	log.Infof("Using KMS key %s for signing (kid %s)", s.keyArn, s.kid)
	return s, nil
}

func (s *kmsSigner) keyID() string {
	return s.kid
}

func (s *kmsSigner) publicKey() *rsa.PublicKey {
	return s.pub
}

func (s *kmsSigner) publicKeyPEM() []byte {
	return s.pem
}

func (s *kmsSigner) sign(ctx context.Context, signingInput []byte) ([]byte, error) {
	if len(signingInput) > kmsMaxRawMessageSize {
		return nil, fmt.Errorf("signing input of %d bytes exceeds the kms RAW limit of %d bytes", len(signingInput), kmsMaxRawMessageSize)
	}

	out, err := s.api.SignWithContext(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyArn),
		Message:          signingInput,
		MessageType:      aws.String(kms.MessageTypeRaw),
		SigningAlgorithm: aws.String(kms.SigningAlgorithmSpecRsassaPkcs1V15Sha256),
	})
	if err != nil {
		return nil, fmt.Errorf("kms Sign failed: %w", err)
	}

	// Never hand out a token the JWKS cannot verify (e.g. key rotated or replaced).
	digest := sha256.Sum256(signingInput)
	if err := rsa.VerifyPKCS1v15(s.pub, crypto.SHA256, digest[:], out.Signature); err != nil {
		return nil, fmt.Errorf("kms signature does not verify with the cached public key: %w", err)
	}

	return out.Signature, nil
}

func containsString(list []string, value string) bool {
	for _, v := range list {
		if v == value {
			return true
		}
	}
	return false
}
