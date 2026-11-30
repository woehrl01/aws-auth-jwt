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

// TestSignedLoginDataFixture pins the signature fixture in sdks/SPEC.md, which every SDK
// must reproduce byte for byte.
func TestSignedLoginDataFixture(t *testing.T) {
	creds := aws.Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		SessionToken:    "session-token-example",
	}
	signingTime := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		serverID string
		want     string
	}{
		{"", "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token, Signature=3a5b9da8903b824aa09753aefcc9ff57c5078b49102ded8da20c67a10d630365"},
		{"auth.example.com", "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-vault-aws-iam-server-id, Signature=faf96fdb677bbfcce8e840b6ef68c58944f6a5d4dd769583c2d3d5249ff0a38d"},
	} {
		data, err := signedLoginData(context.Background(), creds, signingTime, tc.serverID)
		if err != nil {
			t.Fatalf("signedLoginData(%q) failed: %v", tc.serverID, err)
		}
		headers := signedHeaders(t, data)
		if got := headers.Get("Authorization"); got != tc.want {
			t.Errorf("server id %q: Authorization =\n%s\nwant\n%s", tc.serverID, got, tc.want)
		}
		if got := headers.Get("X-Amz-Date"); got != "20261130T120000Z" {
			t.Errorf("X-Amz-Date = %s", got)
		}
		if got := data["iam_request_url"]; got != "aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8=" {
			t.Errorf("iam_request_url = %v", got)
		}
		if got := data["iam_request_body"]; got != "QWN0aW9uPUdldENhbGxlcklkZW50aXR5JlZlcnNpb249MjAxMS0wNi0xNQ==" {
			t.Errorf("iam_request_body = %v", got)
		}
	}
}
