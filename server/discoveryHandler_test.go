package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestDiscoveryHandler(t *testing.T) {
	tests := []struct {
		issuer      string
		wantJWKSURI string
	}{
		{issuer: "https://auth.example.com", wantJWKSURI: "https://auth.example.com/.well-known/jwks.json"},
		{issuer: "https://auth.example.com/", wantJWKSURI: "https://auth.example.com/.well-known/jwks.json"},
		{issuer: "https://example.com/auth", wantJWKSURI: "https://example.com/auth/.well-known/jwks.json"},
	}
	for _, tt := range tests {
		t.Run(tt.issuer, func(t *testing.T) {
			w := httptest.NewRecorder()
			newDiscoveryHandler(tt.issuer, "RS256", fixedKeys(nil)).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", w.Code)
			}
			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q", ct)
			}
			var doc struct {
				Issuer   string   `json:"issuer"`
				JWKSURI  string   `json:"jwks_uri"`
				Response []string `json:"response_types_supported"`
				Subject  []string `json:"subject_types_supported"`
				Algs     []string `json:"id_token_signing_alg_values_supported"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			// The issuer must match the iss claim exactly, including a trailing slash.
			if doc.Issuer != tt.issuer {
				t.Errorf("issuer = %q, want %q", doc.Issuer, tt.issuer)
			}
			if doc.JWKSURI != tt.wantJWKSURI {
				t.Errorf("jwks_uri = %q, want %q", doc.JWKSURI, tt.wantJWKSURI)
			}
			if len(doc.Response) == 0 || len(doc.Subject) == 0 || len(doc.Algs) != 1 || doc.Algs[0] != "RS256" {
				t.Errorf("incomplete metadata: %s", w.Body.String())
			}
		})
	}
}

func TestDiscoveryHandlerNotFound(t *testing.T) {
	for _, issuer := range []string{
		"aws-auth-jwt",
		"http://auth.example.com",
		"https://",
		"https://auth.example.com?x=1",
		"https://auth.example.com#frag",
		"https://user@auth.example.com",
	} {
		t.Run(issuer, func(t *testing.T) {
			w := httptest.NewRecorder()
			newDiscoveryHandler(issuer, "RS256", fixedKeys(nil)).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
			if w.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", w.Code)
			}
		})
	}

	w := httptest.NewRecorder()
	newDiscoveryHandler("https://auth.example.com", "RS256", fixedKeys(nil)).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/.well-known/openid-configuration", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("POST status = %d, want 404", w.Code)
	}
}

func discoveryAlgorithms(t *testing.T, configured string, keys keyProvider) []string {
	t.Helper()
	w := httptest.NewRecorder()
	newDiscoveryHandler("https://auth.example.com", configured, keys).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var doc struct {
		Algs []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Algs
}

// Discovery lists every algorithm a published key signs with, not only the
// configured one: static or imported EC keys sign with ES256 under the default
// setting, and after switching back to RS256 the ES256 key signs until rotated.
func TestDiscoveryAdvertisesKeyAlgorithms(t *testing.T) {
	keyFor := func(alg string) *keyMaterialPublic {
		private, public, err := generateKeyPair(alg)
		if err != nil {
			t.Fatal(err)
		}
		m, err := getKeyMaterialFromKeys(private, public)
		if err != nil {
			t.Fatal(err)
		}
		return &m.public
	}
	rsaKey, ecKey := keyFor(algRS256), keyFor(algES256)

	tests := []struct {
		name       string
		configured string
		keys       fixedKeys
		want       []string
	}{
		{"default", "RS256", fixedKeys{rsaKey}, []string{"RS256"}},
		{"configured ES256 before rotation", "ES256", fixedKeys{rsaKey}, []string{"ES256", "RS256"}},
		{"static EC key, default setting", "RS256", fixedKeys{ecKey}, []string{"RS256", "ES256"}},
		{"switched back to RS256", "RS256", fixedKeys{ecKey, rsaKey}, []string{"RS256", "ES256"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := discoveryAlgorithms(t, tt.configured, tt.keys); !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
