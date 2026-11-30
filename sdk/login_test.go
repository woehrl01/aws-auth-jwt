package sdk

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func TestLoginRequest(t *testing.T) {
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	var gotMethod, gotContentType string
	srv := newFakeServer(t, func(w http.ResponseWriter, r *http.Request, n int64) {
		gotMethod, gotContentType = r.Method, r.Header.Get("Content-Type")
		writeToken(w, fakeJWT(exp, n))
	})

	tok, err := Login(context.Background(), srv.URL, testCreds,
		WithAudience("aud1"), WithClaims(map[string]string{"team": "x"}))
	if err != nil {
		t.Fatal(err)
	}

	if gotMethod != http.MethodPut || gotContentType != "application/json" || srv.paths[0] != loginPath {
		t.Errorf("unexpected request: %s %s (%s)", gotMethod, srv.paths[0], gotContentType)
	}
	body := srv.lastRequest()
	if body["audience"] != "aud1" || body["role"] != "aud1" {
		t.Errorf("audience/role = %v/%v, want aud1", body["audience"], body["role"])
	}
	if body["team"] != "x" {
		t.Errorf("claim team = %v, want x", body["team"])
	}
	for _, k := range []string{"iam_http_request_method", "iam_request_url", "iam_request_body", "iam_request_headers"} {
		if _, ok := body[k]; !ok {
			t.Errorf("%s missing", k)
		}
	}
	if tok.Value != fakeJWT(exp, 1) || !tok.Expiry.Equal(exp) || !tok.Valid() {
		t.Errorf("unexpected token %q, expiry %v", tok.Value, tok.Expiry)
	}
}

func TestLoginDefaultAudience(t *testing.T) {
	srv := newFakeServer(t, issue(time.Now, time.Hour))
	if _, err := Login(context.Background(), srv.URL, testCreds); err != nil {
		t.Fatal(err)
	}
	body := srv.lastRequest()
	if body["audience"] != DefaultAudience || body["role"] != DefaultAudience {
		t.Errorf("audience/role = %v/%v, want %s", body["audience"], body["role"], DefaultAudience)
	}
}

func TestLoginReservedClaim(t *testing.T) {
	srv := newFakeServer(t, issue(time.Now, time.Hour))
	for _, name := range []string{"role", "audience", "iam_request_url", ""} {
		_, err := Login(context.Background(), srv.URL, testCreds, WithClaims(map[string]string{name: "x"}))
		if err == nil {
			t.Errorf("claim %q: expected an error", name)
		}
	}
	if n := srv.logins.Load(); n != 0 {
		t.Errorf("%d requests sent, want 0", n)
	}
}

func TestLoginErrorMapping(t *testing.T) {
	tests := []struct {
		status    int
		body      string
		temporary bool
	}{
		{http.StatusBadRequest, "bad", false},
		{http.StatusUnauthorized, "", false},
		{http.StatusTooManyRequests, "slow down", true},
		{http.StatusServiceUnavailable, "no signing key available\n", true},
	}
	for _, tt := range tests {
		srv := newFakeServer(t, fail(tt.status, tt.body))
		_, err := Login(context.Background(), srv.URL, testCreds)
		var le *LoginError
		if !errors.As(err, &le) {
			t.Fatalf("%d: want *LoginError, got %v", tt.status, err)
		}
		if le.StatusCode != tt.status || le.Message != strings.TrimSpace(tt.body) || le.Temporary() != tt.temporary {
			t.Errorf("%d: unexpected error %+v (temporary %v)", tt.status, le, le.Temporary())
		}
	}
}

func TestLoginErrorEmptyBody(t *testing.T) {
	srv := newFakeServer(t, fail(http.StatusUnauthorized, ""))
	_, err := Login(context.Background(), srv.URL, testCreds)
	if err == nil || !strings.Contains(err.Error(), "401 Unauthorized") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoginBadResponse(t *testing.T) {
	bodies := map[string]string{
		"not json":    "<html>proxy error</html>",
		"empty token": `{"auth":{"client_token":""}}`,
		"no auth":     `{}`,
		"too large":   `{"auth":{"client_token":"` + strings.Repeat("a", maxResponseBytes) + `"}}`,
	}
	for name, body := range bodies {
		srv := newFakeServer(t, fail(http.StatusOK, body))
		if tok, err := Login(context.Background(), srv.URL, testCreds); err == nil {
			t.Errorf("%s: expected an error, got token of length %d", name, len(tok.Value))
		}
	}
}

func TestLoginURLJoin(t *testing.T) {
	srv := newFakeServer(t, issue(time.Now, time.Hour))
	for addr, want := range map[string]string{
		srv.URL:                       loginPath,
		srv.URL + "/":                 loginPath,
		srv.URL + "/prefix":           "/prefix" + loginPath,
		srv.URL + "/prefix/?x=1#frag": "/prefix" + loginPath,
	} {
		if _, err := Login(context.Background(), addr, testCreds); err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if got := srv.paths[len(srv.paths)-1]; got != want {
			t.Errorf("%s: path %s, want %s", addr, got, want)
		}
	}
	for _, addr := range []string{"", "auth.example.com", "ftp://auth.example.com", "https://"} {
		if _, err := Login(context.Background(), addr, testCreds); err == nil {
			t.Errorf("%q: expected an error", addr)
		}
	}
}

func TestLoginNoSecretsInError(t *testing.T) {
	srv := newFakeServer(t, fail(http.StatusInternalServerError, "upstream failed"))
	_, err := Login(context.Background(), srv.URL, testCreds)
	if err == nil {
		t.Fatal("expected an error")
	}
	if msg := err.Error(); strings.Contains(msg, testSecretKey) || strings.Contains(msg, testSessionToken) {
		t.Errorf("error leaks credentials: %s", msg)
	}

	// a transport error must not leak them either
	srv.Close()
	_, err = Login(context.Background(), srv.URL, testCreds)
	if err == nil {
		t.Fatal("expected an error")
	}
	if msg := err.Error(); strings.Contains(msg, testSecretKey) || strings.Contains(msg, testSessionToken) {
		t.Errorf("error leaks credentials: %s", msg)
	}
}

func TestLoginCredentialsError(t *testing.T) {
	srv := newFakeServer(t, issue(time.Now, time.Hour))
	failing := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{}, errors.New("no identity")
	})
	_, err := Login(context.Background(), srv.URL, WithCredentials(failing))
	if !errors.Is(err, ErrCredentials) || !strings.Contains(err.Error(), "no identity") {
		t.Errorf("want ErrCredentials wrapping the cause, got %v", err)
	}
	_, err = Login(context.Background(), srv.URL, WithAWSConfig(aws.Config{}))
	if !errors.Is(err, ErrCredentials) {
		t.Errorf("want ErrCredentials for a config without credentials, got %v", err)
	}
	if n := srv.logins.Load(); n != 0 {
		t.Errorf("%d requests sent, want 0", n)
	}
}

func TestParseExpiry(t *testing.T) {
	exp := time.Unix(1767323045, 0)
	if got := parseExpiry(fakeJWT(exp, 1)); !got.Equal(exp) {
		t.Errorf("exp = %v, want %v", got, exp)
	}
	for _, tok := range []string{"", "a.b", "a.!!!.c", "a." + "e30" + ".c", fakeJWT(time.Time{}, 1)} {
		if got := parseExpiry(tok); !got.IsZero() {
			t.Errorf("%q: exp = %v, want zero", tok, got)
		}
	}
}

func TestLoginTruncatedErrorBody(t *testing.T) {
	srv := newFakeServer(t, func(w http.ResponseWriter, _ *http.Request, _ int64) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("short"))
	})
	_, err := Login(context.Background(), srv.URL, testCreds)
	var le *LoginError
	if !errors.As(err, &le) || le.StatusCode != http.StatusServiceUnavailable || !le.Temporary() {
		t.Errorf("want a temporary 503 LoginError, got %v", err)
	}
}

func TestDefaultConfigRegionFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_DEFAULT_REGION", "")

	// assume role profiles need a region for the credential chain's STS client
	t.Setenv("AWS_REGION", "")
	cfg, err := loadDefaultConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Region != stsRegion {
		t.Errorf("region = %q, want the fallback %q", cfg.Region, stsRegion)
	}

	t.Setenv("AWS_REGION", "eu-central-1")
	cfg, err = loadDefaultConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Region != "eu-central-1" {
		t.Errorf("region = %q, want the configured eu-central-1", cfg.Region)
	}
}

func TestLoginRefusesHTTPSToHTTPRedirect(t *testing.T) {
	plain := newFakeServer(t, issue(time.Now, time.Hour))
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusPermanentRedirect)
	}))
	defer secure.Close()

	// the default client, trusting the test server's certificate
	trusting := func(s *settings) {
		s.httpClient.Transport = secure.Client().Transport
	}
	_, err := Login(context.Background(), secure.URL, testCreds, trusting)
	if err == nil || !strings.Contains(err.Error(), "refusing to follow redirect") {
		t.Errorf("want the redirect refused, got %v", err)
	}
	if n := plain.logins.Load(); n != 0 {
		t.Errorf("the signed login request was sent in plain text")
	}
}
