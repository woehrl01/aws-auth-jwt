// Package awslogin builds the login payload for the /v1/auth/aws/login endpoint: a signed,
// but not executed, sts:GetCallerIdentity request. The format is the same as the one used by
// the Vault AWS auth method (port of GenerateLoginData from
// https://github.com/hashicorp/go-secure-stdlib/blob/main/awsutil/generate_credentials.go to AWS SDK v2).
package awslogin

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

const (
	// STSEndpoint is the global STS endpoint. The server forwards the signed request there,
	// so the request must be signed for this host.
	STSEndpoint = "https://sts.amazonaws.com/"
	// STSRegion is the signing region of the global STS endpoint.
	STSRegion = "us-east-1"
	// STSLoginBody is the body of the signed sts:GetCallerIdentity request.
	STSLoginBody = "Action=GetCallerIdentity&Version=2011-06-15"
	// IAMServerIDHeader binds a signed login request to a server (see IAM_SERVER_ID).
	IAMServerIDHeader = "X-Vault-AWS-IAM-Server-ID"
)

// GenerateLoginData signs an sts:GetCallerIdentity request with creds and returns its parts
// in the format expected by the login endpoint. If iamServerID is not empty, it is added as
// signed X-Vault-AWS-IAM-Server-ID header.
func GenerateLoginData(ctx context.Context, creds aws.Credentials, signingTime time.Time, iamServerID string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, STSEndpoint, strings.NewReader(STSLoginBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if iamServerID != "" {
		// set before signing, so the header is part of the signature
		req.Header.Set(IAMServerIDHeader, iamServerID)
	}

	payloadHash := sha256.Sum256([]byte(STSLoginBody))
	signer := v4.NewSigner()
	if err := signer.SignHTTP(ctx, creds, req, hex.EncodeToString(payloadHash[:]), "sts", STSRegion, signingTime); err != nil {
		return nil, fmt.Errorf("failed to sign STS request: %w", err)
	}

	headersJson, err := json.Marshal(req.Header)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"iam_http_request_method": req.Method,
		"iam_request_url":         base64.StdEncoding.EncodeToString([]byte(req.URL.String())),
		"iam_request_headers":     base64.StdEncoding.EncodeToString(headersJson),
		"iam_request_body":        base64.StdEncoding.EncodeToString([]byte(STSLoginBody)),
	}, nil
}
