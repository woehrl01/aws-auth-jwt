package sdk

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func decodeField(t *testing.T, data map[string]any, key string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(data[key].(string))
	if err != nil {
		t.Fatalf("%s is not valid base64: %v", key, err)
	}
	return string(raw)
}

func signedHeaders(t *testing.T, data map[string]any) http.Header {
	t.Helper()
	var headers http.Header
	if err := json.Unmarshal([]byte(decodeField(t, data, "iam_request_headers")), &headers); err != nil {
		t.Fatalf("headers are not valid JSON: %v", err)
	}
	return headers
}

func TestSignedLoginData(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret", SessionToken: "session-token"}
	signingTime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	data, err := signedLoginData(context.Background(), creds, signingTime, "")
	if err != nil {
		t.Fatalf("signedLoginData failed: %v", err)
	}

	if data["iam_http_request_method"] != http.MethodPost {
		t.Errorf("unexpected method: %v", data["iam_http_request_method"])
	}
	if got := decodeField(t, data, "iam_request_url"); got != stsEndpoint {
		t.Errorf("unexpected url: %s", got)
	}
	if got := decodeField(t, data, "iam_request_body"); got != stsLoginBody {
		t.Errorf("unexpected body: %s", got)
	}

	headers := signedHeaders(t, data)
	auth := headers.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260102/us-east-1/sts/aws4_request") {
		t.Errorf("unexpected Authorization header: %s", auth)
	}
	if !strings.Contains(auth, "SignedHeaders=") || !strings.Contains(auth, "host") {
		t.Errorf("Authorization header does not sign host: %s", auth)
	}
	if headers.Get("X-Amz-Date") != "20260102T030405Z" {
		t.Errorf("unexpected X-Amz-Date: %s", headers.Get("X-Amz-Date"))
	}
	if headers.Get("X-Amz-Security-Token") != "session-token" {
		t.Errorf("session token header missing")
	}
	if _, ok := headers[iamServerIDHeader]; ok {
		t.Errorf("server id header must not be set without a server id")
	}
}

func TestSignedLoginDataWithIAMServerID(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}

	data, err := signedLoginData(context.Background(), creds, time.Now(), "my-server")
	if err != nil {
		t.Fatalf("signedLoginData failed: %v", err)
	}

	headers := signedHeaders(t, data)
	if got := headers.Get(iamServerIDHeader); got != "my-server" {
		t.Errorf("unexpected server id header: %q", got)
	}
	signed := strings.ToLower(headers.Get("Authorization"))
	if !strings.Contains(signed, strings.ToLower(iamServerIDHeader)) {
		t.Errorf("server id header is not signed: %s", headers.Get("Authorization"))
	}
}
