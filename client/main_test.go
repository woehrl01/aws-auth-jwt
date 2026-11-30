package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/woehrl01/aws-auth-jwt/internal/awslogin"
)

func decodeField(t *testing.T, data map[string]interface{}, key string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(data[key].(string))
	if err != nil {
		t.Fatalf("%s is not valid base64: %v", key, err)
	}
	return string(raw)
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
	if headers.Get(awslogin.IAMServerIDHeader) != "my-server" {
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

	token, err := sendLogin(context.Background(), server.Client(), server.URL+"/", map[string]interface{}{"role": "app"})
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

	if _, err := sendLogin(context.Background(), server.Client(), server.URL, map[string]interface{}{"role": "denied"}); err == nil {
		t.Errorf("expected error for unauthorized login")
	}
}
