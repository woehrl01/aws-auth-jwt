package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/woehrl01/aws-auth-jwt/sdk"
)

var testCreds = sdk.WithCredentials(credentials.NewStaticCredentialsProvider("AKIDTEST", "secret", ""))

// server answers with the given statuses in order, then with the last one.
func server(t *testing.T, statuses ...int) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1)) - 1
		status := statuses[min(i, len(statuses)-1)]
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		fmt.Fprint(w, `{"auth":{"client_token":"a.e30.c"}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func TestLoginWithRetry(t *testing.T) {
	tests := []struct {
		name         string
		statuses     []int
		wantRequests int64
		wantErr      bool
		wantSleeps   []time.Duration
	}{
		{"retries temporary errors", []int{503, 429, 200}, 3, false, []time.Duration{time.Second, 2 * time.Second}},
		{"gives up after two retries", []int{503}, 3, true, []time.Duration{time.Second, 2 * time.Second}},
		{"does not retry client errors", []int{401}, 1, true, nil},
		{"succeeds at once", []int{200}, 1, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, requests := server(t, tt.statuses...)
			var sleeps []time.Duration
			tok, err := loginWithRetry(context.Background(), srv.URL, loginRetries,
				func(d time.Duration) { sleeps = append(sleeps, d) }, testCreds)

			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && tok.Value != "a.e30.c" {
				t.Errorf("token = %q", tok.Value)
			}
			if got := requests.Load(); got != tt.wantRequests {
				t.Errorf("%d requests, want %d", got, tt.wantRequests)
			}
			if fmt.Sprint(sleeps) != fmt.Sprint(tt.wantSleeps) {
				t.Errorf("sleeps = %v, want %v", sleeps, tt.wantSleeps)
			}
		})
	}
}

func TestLoginWithRetryNetworkError(t *testing.T) {
	srv, _ := server(t, 200)
	srv.Close()
	attempts := 0
	_, err := loginWithRetry(context.Background(), srv.URL, loginRetries,
		func(time.Duration) { attempts++ }, testCreds)
	if err == nil || attempts != 2 {
		t.Errorf("err = %v after %d retries, want an error after 2", err, attempts)
	}
}

func TestLoginWithRetryCredentialsError(t *testing.T) {
	srv, requests := server(t, 200)
	failing := sdk.WithCredentials(aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{}, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	}))
	retries := 0
	_, err := loginWithRetry(context.Background(), srv.URL, loginRetries, func(time.Duration) { retries++ }, failing)
	if !errors.Is(err, sdk.ErrCredentials) || retries != 0 || requests.Load() != 0 {
		t.Errorf("err = %v after %d retries, want ErrCredentials without retries", err, retries)
	}
}

func TestLoginOptionsRejectsInvalidClaims(t *testing.T) {
	for _, claim := range []string{"novalue", "=x"} {
		if _, err := loginOptions(&Config{Claims: []string{claim}}); err == nil {
			t.Errorf("%q: expected an error", claim)
		}
	}
	if _, err := loginOptions(&Config{Claims: []string{"a=b=c"}}); err != nil {
		t.Errorf("a=b=c: %v", err)
	}
}

// testLogin logs in with static credentials via client.
func testLogin(client *http.Client, addr string) (string, error) {
	tok, err := sdk.Login(context.Background(), addr, testCreds, sdk.WithHTTPClient(client))
	if err != nil {
		return "", err
	}
	return tok.Value, nil
}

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

	var gotToken string
	var gotBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Vault-Token")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"auth":{"client_token":"jwt"}}`))
	}))
	defer server.Close()

	token, err := doLogin(context.Background(), &Config{Addr: server.URL, Role: "my-role", IAMServerID: "my-server"}, testCreds)
	if err != nil {
		t.Fatalf("doLogin failed: %v", err)
	}
	if token != "jwt" {
		t.Errorf("unexpected token: %s", token)
	}
	if gotToken != "" {
		t.Errorf("VAULT_TOKEN was sent: %q", gotToken)
	}
	if gotBody["role"] != "my-role" || gotBody["audience"] != "my-role" {
		t.Errorf("unexpected role/audience: %v/%v", gotBody["role"], gotBody["audience"])
	}
	var headers http.Header
	if err := json.Unmarshal([]byte(decodeField(t, gotBody, "iam_request_headers")), &headers); err != nil {
		t.Fatalf("headers are not valid JSON: %v", err)
	}
	if headers.Get("X-Vault-AWS-IAM-Server-ID") != "my-server" {
		t.Errorf("server id header missing: %v", headers)
	}
}

func TestRetryable(t *testing.T) {
	refused := &url.Error{Op: "Put", URL: "https://auth.example.com", Err: errors.New("refusing to follow redirect from https to http")}
	dial := &url.Error{Op: "Put", URL: "https://auth.example.com", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}
	for err, want := range map[error]bool{
		refused:                                 false,
		dial:                                    true,
		&sdk.LoginError{StatusCode: 503}:        true,
		&sdk.LoginError{StatusCode: 401}:        false,
		fmt.Errorf("%w: x", sdk.ErrCredentials): false,
	} {
		if got := retryable(err); got != want {
			t.Errorf("retryable(%v) = %v, want %v", err, got, want)
		}
	}
}

func TestDoLoginKubernetesTokenFile(t *testing.T) {
	file := t.TempDir() + "/token"
	if err := os.WriteFile(file, []byte("sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_AUTH_JWT_KUBERNETES_TOKEN_FILE", file)

	var gotPath string
	var gotBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"auth":{"client_token":"jwt"}}`))
	}))
	defer server.Close()

	config, err := loadConfig([]string{"--addr", server.URL, "--role", "my-api"})
	if err != nil {
		t.Fatal(err)
	}
	if config.KubernetesTokenFile != file {
		t.Fatalf("token file from env not used: %q", config.KubernetesTokenFile)
	}
	if _, err := doLogin(context.Background(), config); err != nil {
		t.Fatalf("doLogin failed: %v", err)
	}
	if gotPath != "/v1/auth/kubernetes/login" || gotBody["jwt"] != "sa-token" || gotBody["audience"] != "my-api" {
		t.Errorf("unexpected request %s: %v", gotPath, gotBody)
	}
}
