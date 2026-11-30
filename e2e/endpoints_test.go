//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEndpoints(t *testing.T) {
	tests := []struct {
		name         string
		target       *target
		method       string
		path         string
		wantStatus   int
		wantContains []string
	}{
		{name: "healthz", target: &app, method: http.MethodGet, path: "/healthz", wantStatus: http.StatusOK},
		{name: "readyz", target: &app, method: http.MethodGet, path: "/readyz", wantStatus: http.StatusOK},
		{name: "jwks", target: &app, method: http.MethodGet, path: "/.well-known/jwks.json", wantStatus: http.StatusOK, wantContains: []string{`"alg":"RS256"`, `"kty":"RSA"`}},
		{name: "jwks rejects POST", target: &app, method: http.MethodPost, path: "/.well-known/jwks.json", wantStatus: http.StatusNotFound},
		{name: "discovery rejects POST", target: &app, method: http.MethodPost, path: "/.well-known/openid-configuration", wantStatus: http.StatusNotFound},
		{
			name: "metrics", target: &appMetrics, method: http.MethodGet, path: "/metrics", wantStatus: http.StatusOK,
			wantContains: []string{"aws_auth_jwt_login_requests_total", "aws_auth_jwt_failed_login_total", "aws_auth_jwt_jwks_total", "aws_auth_jwt_signing_keys 1", "aws_auth_jwt_key_rotation_leader 1"},
		},
		// metrics have their own listener, so exposing the API doesn't expose them
		{name: "no metrics on the API port", target: &app, method: http.MethodGet, path: "/metrics", wantStatus: http.StatusNotFound},
		{name: "only metrics on the metrics port", target: &appMetrics, method: http.MethodGet, path: "/.well-known/jwks.json", wantStatus: http.StatusNotFound},
		{name: "unknown path", target: &app, method: http.MethodGet, path: "/does-not-exist", wantStatus: http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := tt.target.do(t, tt.method, tt.path, "", nil)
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

// TestOIDCDiscovery checks the discovery document of the main release, whose
// issuer is an https URL. It is built from the configured issuer, so it does not
// matter that the issuer is not the address the test reaches the server at.
func TestOIDCDiscovery(t *testing.T) {
	resp := app.do(t, http.MethodGet, "/.well-known/openid-configuration", "", nil)
	if resp.status != http.StatusOK {
		t.Fatalf("status = %d, want %d, body: %s", resp.status, http.StatusOK, resp.body)
	}
	var doc struct {
		Issuer        string   `json:"issuer"`
		JWKSURI       string   `json:"jwks_uri"`
		ResponseTypes []string `json:"response_types_supported"`
		SubjectTypes  []string `json:"subject_types_supported"`
		SigningAlgs   []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.Unmarshal(resp.body, &doc); err != nil {
		t.Fatalf("decode discovery document: %v: %s", err, resp.body)
	}
	if doc.Issuer != issuer {
		t.Errorf("issuer = %q, want %q", doc.Issuer, issuer)
	}
	if want := issuer + "/.well-known/jwks.json"; doc.JWKSURI != want {
		t.Errorf("jwks_uri = %q, want %q", doc.JWKSURI, want)
	}
	if !slices.Equal(doc.SigningAlgs, []string{"RS256"}) {
		t.Errorf("id_token_signing_alg_values_supported = %v, want [RS256]", doc.SigningAlgs)
	}
	if !slices.Equal(doc.ResponseTypes, []string{"id_token"}) || !slices.Equal(doc.SubjectTypes, []string{"public"}) {
		t.Errorf("response_types_supported = %v, subject_types_supported = %v, want [id_token], [public]", doc.ResponseTypes, doc.SubjectTypes)
	}
	// the issued tokens carry the same issuer
	claims, _ := app.jwks(t).mustVerify(t, app.issueToken(t, developerCreds))
	if claims["iss"] != doc.Issuer {
		t.Errorf("token iss = %v, want %q", claims["iss"], doc.Issuer)
	}
}

// TestHelmTest runs the chart's test hook against the main release.
func TestHelmTest(t *testing.T) {
	if err := k.run(suiteCtx, "helm", "test", releaseName, "--namespace", appNamespace, "--timeout", "120s"); err != nil {
		t.Fatal(err)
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
