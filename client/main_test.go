package main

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

	data, err := generateLoginData(context.Background(), creds, signingTime)
	if err != nil {
		t.Fatalf("generateLoginData failed: %v", err)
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
}
