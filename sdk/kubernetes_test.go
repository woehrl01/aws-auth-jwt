package sdk

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTokenFile(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestKubernetesLogin(t *testing.T) {
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	var gotMethod string
	srv := newFakeServer(t, func(w http.ResponseWriter, r *http.Request, n int64) {
		gotMethod = r.Method
		writeToken(w, fakeJWT(exp, n))
	})
	file := writeTokenFile(t, "sa-token-1\n")

	tok, err := Login(context.Background(), srv.URL+"/prefix", WithKubernetesTokenFile(file),
		WithAudience("aud1"), WithClaims(map[string]string{"team": "x"}))
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPut || srv.paths[0] != "/prefix"+kubernetesLoginPath {
		t.Errorf("unexpected request: %s %s", gotMethod, srv.paths[0])
	}
	body := srv.lastRequest()
	if body["jwt"] != "sa-token-1" || body["audience"] != "aud1" || body["role"] != "aud1" || body["team"] != "x" {
		t.Errorf("unexpected body: %v", body)
	}
	for k := range body {
		if len(k) > 4 && k[:4] == "iam_" {
			t.Errorf("AWS field %s in a Kubernetes login", k)
		}
	}
	if !tok.Expiry.Equal(exp) {
		t.Errorf("unexpected token %q, expiry %v", tok.Value, tok.Expiry)
	}

	// the token file is read on every login, as the kubelet rotates it
	if err := os.WriteFile(file, []byte("sa-token-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Login(context.Background(), srv.URL, WithKubernetesTokenFile(file)); err != nil {
		t.Fatal(err)
	}
	if body := srv.lastRequest(); body["jwt"] != "sa-token-2" {
		t.Errorf("rotated token not used: %v", body["jwt"])
	}
}

func TestKubernetesLoginTokenFileErrors(t *testing.T) {
	srv := newFakeServer(t, issue(time.Now, time.Hour))
	for name, file := range map[string]string{
		"missing": filepath.Join(t.TempDir(), "missing"),
		"empty":   writeTokenFile(t, " \n"),
	} {
		_, err := Login(context.Background(), srv.URL, WithKubernetesTokenFile(file))
		if !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: want ErrCredentials, got %v", name, err)
		}
	}
	if srv.logins.Load() != 0 {
		t.Errorf("server contacted without a token")
	}
}

func TestKubernetesLoginReservedClaim(t *testing.T) {
	_, err := Login(context.Background(), "http://localhost", WithKubernetesTokenFile(writeTokenFile(t, "x")),
		WithClaims(map[string]string{"jwt": "other"}))
	if err == nil {
		t.Errorf("jwt must be a reserved claim name")
	}
}
