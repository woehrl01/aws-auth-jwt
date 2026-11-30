package awslogin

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

func decodeField(t *testing.T, data map[string]interface{}, key string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(data[key].(string))
	if err != nil {
		t.Fatalf("%s is not valid base64: %v", key, err)
	}
	return string(raw)
}

func TestGenerateLoginData(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret", SessionToken: "session-token"}
	signingTime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	data, err := GenerateLoginData(context.Background(), creds, signingTime, "")
	if err != nil {
		t.Fatalf("GenerateLoginData failed: %v", err)
	}

	if data["iam_http_request_method"] != http.MethodPost {
		t.Errorf("unexpected method: %v", data["iam_http_request_method"])
	}
	if got := decodeField(t, data, "iam_request_url"); got != STSEndpoint {
		t.Errorf("unexpected url: %s", got)
	}
	if got := decodeField(t, data, "iam_request_body"); got != STSLoginBody {
		t.Errorf("unexpected body: %s", got)
	}

	var headers http.Header
	if err := json.Unmarshal([]byte(decodeField(t, data, "iam_request_headers")), &headers); err != nil {
		t.Fatalf("headers are not valid JSON: %v", err)
	}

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
	if _, ok := headers[IAMServerIDHeader]; ok {
		t.Errorf("server id header must not be set without a server id")
	}
}

func TestGenerateLoginDataWithIAMServerID(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}

	data, err := GenerateLoginData(context.Background(), creds, time.Now(), "my-server")
	if err != nil {
		t.Fatalf("GenerateLoginData failed: %v", err)
	}

	var headers http.Header
	if err := json.Unmarshal([]byte(decodeField(t, data, "iam_request_headers")), &headers); err != nil {
		t.Fatalf("headers are not valid JSON: %v", err)
	}
	if got := headers.Get(IAMServerIDHeader); got != "my-server" {
		t.Errorf("unexpected server id header: %q", got)
	}
	auth := headers.Get("Authorization")
	signed := auth[strings.Index(auth, "SignedHeaders=")+len("SignedHeaders="):]
	signed = signed[:strings.Index(signed, ",")]
	if !strings.Contains(";"+signed+";", ";x-vault-aws-iam-server-id;") {
		t.Errorf("server id header is not signed: %s", auth)
	}
}

// TestGenerateLoginDataFixture pins the signature fixture in sdks/SPEC.md, so this copy of
// the signer (used by the e2e tests) stays identical to the SDK's.
func TestGenerateLoginDataFixture(t *testing.T) {
	creds := aws.Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		SessionToken:    "session-token-example",
	}
	signingTime := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	for serverID, want := range map[string]string{
		"":                 "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token, Signature=3a5b9da8903b824aa09753aefcc9ff57c5078b49102ded8da20c67a10d630365",
		"auth.example.com": "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-vault-aws-iam-server-id, Signature=faf96fdb677bbfcce8e840b6ef68c58944f6a5d4dd769583c2d3d5249ff0a38d",
	} {
		data, err := GenerateLoginData(context.Background(), creds, signingTime, serverID)
		if err != nil {
			t.Fatalf("GenerateLoginData(%q) failed: %v", serverID, err)
		}
		var headers http.Header
		if err := json.Unmarshal([]byte(decodeField(t, data, "iam_request_headers")), &headers); err != nil {
			t.Fatal(err)
		}
		if got := headers.Get("Authorization"); got != want {
			t.Errorf("server id %q: Authorization =\n%s\nwant\n%s", serverID, got, want)
		}
	}
}
