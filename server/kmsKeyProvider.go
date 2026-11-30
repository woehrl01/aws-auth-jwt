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
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	log "github.com/sirupsen/logrus"
)

// kmsAPI is the subset of the KMS client used by the provider (allows a fake in tests).
type kmsAPI interface {
	Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error)
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
}

func newKMSClient(ctx context.Context, region string) (kmsAPI, error) {
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return kms.NewFromConfig(cfg), nil
}

// kmsKeyProvider signs with an asymmetric RSA key in AWS KMS (KeyUsage SIGN_VERIFY).
// The private key never leaves KMS. The public key is fetched once at start, so a
// replaced or rotated key needs a restart.
type kmsKeyProvider struct {
	api    kmsAPI
	keyArn string
	kid    string
	public *keyMaterialPublic
}

func newKMSKeyProvider(ctx context.Context, api kmsAPI, keyID string) (*kmsKeyProvider, error) {
	if keyID == "" {
		return nil, errors.New("KMS_KEY_ID is required")
	}

	out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("kms GetPublicKey failed: %w", err)
	}
	if out.KeyUsage != kmstypes.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("kms key usage is %q, expected %s", out.KeyUsage, kmstypes.KeyUsageTypeSignVerify)
	}
	supported := false
	for _, a := range out.SigningAlgorithms {
		if a == kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256 {
			supported = true
		}
	}
	if !supported {
		return nil, fmt.Errorf("kms key does not support %s", kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256)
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
	p := &kmsKeyProvider{
		api:    api,
		keyArn: aws.ToString(out.KeyId),
		kid:    base64.RawURLEncoding.EncodeToString(thumbprint[:]),
	}
	if p.keyArn == "" {
		p.keyArn = keyID
	}
	p.public = &keyMaterialPublic{
		pem:   pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: out.PublicKey}),
		key:   pub,
		keyID: p.kid,
	}

	log.Infof("Using KMS key %s for signing (kid %s)", p.keyArn, p.kid)
	return p, nil
}

func (p *kmsKeyProvider) signingKey() (*keyMaterialPrivate, error) {
	return &keyMaterialPrivate{keyID: p.kid, signer: &kmsSigner{provider: p}}, nil
}

func (p *kmsKeyProvider) verificationKeys() []*keyMaterialPublic {
	return []*keyMaterialPublic{p.public}
}

// kmsSigner is a crypto.Signer that asks KMS to sign a SHA-256 digest.
type kmsSigner struct {
	provider *kmsKeyProvider
}

func (s *kmsSigner) Public() crypto.PublicKey {
	return s.provider.public.key
}

func (s *kmsSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, errors.New("kms signer only supports RSASSA-PKCS1-v1_5 with SHA-256")
	}

	// Signing is called from a request handler without a context. Bound the call.
	ctx, cancel := context.WithTimeout(context.Background(), kmsSignTimeout)
	defer cancel()
	out, err := s.provider.api.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.provider.keyArn),
		Message:          digest,
		MessageType:      kmstypes.MessageTypeDigest,
		SigningAlgorithm: kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256,
	})
	if err != nil {
		return nil, fmt.Errorf("kms Sign failed: %w", err)
	}

	// Never hand out a token the JWKS cannot verify (e.g. the key was replaced).
	if err := rsa.VerifyPKCS1v15(s.provider.public.key, crypto.SHA256, digest, out.Signature); err != nil {
		return nil, fmt.Errorf("kms signature does not verify with the cached public key: %w", err)
	}
	return out.Signature, nil
}

// kmsSignTimeout bounds a single KMS Sign call.
const kmsSignTimeout = 5 * time.Second
