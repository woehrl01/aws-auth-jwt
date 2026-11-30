//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestEndpoints(t *testing.T) {
	tests := []struct {
		name         string
		method       string
		path         string
		wantStatus   int
		wantContains []string
	}{
		{name: "healthz", method: http.MethodGet, path: "/healthz", wantStatus: http.StatusOK},
		{name: "readyz", method: http.MethodGet, path: "/readyz", wantStatus: http.StatusOK},
		{name: "jwks", method: http.MethodGet, path: "/.well-known/jwks.json", wantStatus: http.StatusOK, wantContains: []string{`"alg":"RS256"`, `"kty":"RSA"`}},
		{name: "jwks rejects POST", method: http.MethodPost, path: "/.well-known/jwks.json", wantStatus: http.StatusNotFound},
		// The e2e issuer is not an https URL, so there is no discovery document.
		{name: "discovery without https issuer", method: http.MethodGet, path: "/.well-known/openid-configuration", wantStatus: http.StatusNotFound},
		{
			name: "metrics", method: http.MethodGet, path: "/metrics", wantStatus: http.StatusOK,
			wantContains: []string{"aws_auth_jwt_login_requests_total", "aws_auth_jwt_failed_login_total", "aws_auth_jwt_jwks_total", "aws_auth_jwt_signing_keys 1", "aws_auth_jwt_key_rotation_leader 1"},
		},
		{name: "unknown path", method: http.MethodGet, path: "/does-not-exist", wantStatus: http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := app.do(t, tt.method, tt.path, "", nil)
			if resp.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d, body: %s", resp.status, tt.wantStatus, resp.body)
			}
			for _, s := range tt.wantContains {
				if !strings.Contains(string(resp.body), s) {
					t.Errorf("body does not contain %q", s)
				}
			}
		})
	}
}

// TestFreshInstallBootstrapsKey checks that a fresh install without any key
// configuration creates its own signing key secret and signs with it.
func TestFreshInstallBootstrapsKey(t *testing.T) {
	keys := waitForKeys(t, appNamespace, 1, time.Minute)
	key := keys[0]
	if !strings.HasPrefix(key.name, releaseName+"-signing-key-") {
		t.Errorf("unexpected key secret name %q", key.name)
	}

	set := app.jwks(t)
	if got := set.kids(); len(got) != 1 || got[0] != key.kid {
		t.Fatalf("jwks kids = %v, want [%s]", got, key.kid)
	}
	// a generated key is a bare public key, so there is no certificate chain to publish
	if certs := set.Keys[0].Certificates; len(certs) != 0 {
		t.Errorf("generated key has x5c with %d certificates, want none", len(certs))
	}

	if _, kid := set.mustVerify(t, app.issueToken(t, developerCreds)); kid != key.kid {
		t.Errorf("token signed with kid %q, want %q", kid, key.kid)
	}
}
