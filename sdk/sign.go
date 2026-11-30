package sdk

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// The server forwards the signed request to the global STS endpoint, so it must be
// signed for that host and us-east-1, whatever region the caller uses.
const (
	stsEndpoint  = "https://sts.amazonaws.com/"
	stsRegion    = "us-east-1"
	stsLoginBody = "Action=GetCallerIdentity&Version=2011-06-15"
)

// iamServerIDHeader binds a signed login request to a server (see IAM_SERVER_ID).
const iamServerIDHeader = "X-Vault-AWS-IAM-Server-ID"

// signedLoginData builds a signed, never executed sts:GetCallerIdentity request and
// returns its parts in the format of the login endpoint. If iamServerID is not empty,
// it is added as signed X-Vault-AWS-IAM-Server-ID header.
func signedLoginData(ctx context.Context, creds aws.Credentials, signingTime time.Time, iamServerID string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stsEndpoint, strings.NewReader(stsLoginBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if iamServerID != "" {
		// set before signing, so the header is part of the signature
		req.Header.Set(iamServerIDHeader, iamServerID)
	}

	payloadHash := sha256.Sum256([]byte(stsLoginBody))
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(payloadHash[:]), "sts", stsRegion, signingTime); err != nil {
		return nil, fmt.Errorf("aws-auth-jwt: sign STS request: %w", err)
	}

	headers, err := json.Marshal(req.Header)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"iam_http_request_method": req.Method,
		"iam_request_url":         base64.StdEncoding.EncodeToString([]byte(req.URL.String())),
		"iam_request_headers":     base64.StdEncoding.EncodeToString(headers),
		"iam_request_body":        base64.StdEncoding.EncodeToString([]byte(stsLoginBody)),
	}, nil
}
