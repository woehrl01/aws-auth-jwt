package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

	data, err := generateLoginData(context.Background(), creds, signingTime, "")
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
	if _, ok := headers[iamServerIDHeader]; ok {
		t.Errorf("server id header must not be set without a server id")
	}
}

func TestGenerateLoginDataWithIAMServerID(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}

	data, err := generateLoginData(context.Background(), creds, time.Now(), "my-server")
	if err != nil {
		t.Fatalf("generateLoginData failed: %v", err)
	}

	var headers http.Header
	if err := json.Unmarshal([]byte(decodeField(t, data, "iam_request_headers")), &headers); err != nil {
		t.Fatalf("headers are not valid JSON: %v", err)
	}
	if got := headers.Get(iamServerIDHeader); got != "my-server" {
		t.Errorf("unexpected server id header: %q", got)
	}
	auth := headers.Get("Authorization")
	signed := auth[strings.Index(auth, "SignedHeaders=")+len("SignedHeaders="):]
	signed = signed[:strings.Index(signed, ",")]
	if !strings.Contains(";"+signed+";", ";x-vault-aws-iam-server-id;") {
		t.Errorf("server id header is not signed: %s", auth)
	}
}

func TestDoLoginDoesNotSendVaultToken(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "secret-vault-token")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_PROFILE", "")

	var gotToken string
	var gotBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Vault-Token")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"auth":{"client_token":"jwt"}}`))
	}))
	defer server.Close()

	token, err := doLogin(context.Background(), &Config{Addr: server.URL, Role: "my-role", IAMServerID: "my-server"})
	if err != nil {
		t.Fatalf("doLogin failed: %v", err)
	}
	if token != "jwt" {
		t.Errorf("unexpected token: %s", token)
	}
	if gotToken != "" {
		t.Errorf("VAULT_TOKEN was sent: %q", gotToken)
	}
	if gotBody["role"] != "my-role" {
		t.Errorf("unexpected role: %v", gotBody["role"])
	}
	var headers http.Header
	if err := json.Unmarshal([]byte(decodeField(t, gotBody, "iam_request_headers")), &headers); err != nil {
		t.Fatalf("headers are not valid JSON: %v", err)
	}
	if headers.Get(iamServerIDHeader) != "my-server" {
		t.Errorf("server id header missing: %v", headers)
	}
}

func TestSendLogin(t *testing.T) {
	var gotMethod, gotPath, gotContentType string
	var gotBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotContentType = r.Method, r.URL.Path, r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		if gotBody["role"] == "denied" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"the-token"}}`))
	}))
	defer server.Close()

	token, err := sendLogin(context.Background(), server.URL+"/", map[string]interface{}{"role": "app"})
	if err != nil {
		t.Fatalf("sendLogin failed: %v", err)
	}
	if token != "the-token" {
		t.Errorf("unexpected token: %s", token)
	}
	if gotMethod != http.MethodPut || gotPath != "/v1/auth/aws/login" || gotContentType != "application/json" {
		t.Errorf("unexpected request: %s %s (%s)", gotMethod, gotPath, gotContentType)
	}
	if gotBody["role"] != "app" {
		t.Errorf("unexpected body: %v", gotBody)
	}

	if _, err := sendLogin(context.Background(), server.URL, map[string]interface{}{"role": "denied"}); err == nil {
		t.Errorf("expected error for unauthorized login")
	}
}
