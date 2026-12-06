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
			newDiscoveryHandler(tt.issuer, advertisedAlgorithms("RS256")).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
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
			newDiscoveryHandler(issuer, advertisedAlgorithms("RS256")).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
			if w.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", w.Code)
			}
		})
	}

	w := httptest.NewRecorder()
	newDiscoveryHandler("https://auth.example.com", advertisedAlgorithms("RS256")).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/.well-known/openid-configuration", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("POST status = %d, want 404", w.Code)
	}
}

func TestAdvertisedAlgorithms(t *testing.T) {
	if got := advertisedAlgorithms("RS256"); !slices.Equal(got, []string{"RS256"}) {
		t.Errorf("RS256: got %v", got)
	}
	// imported and static RSA keys can still sign after switching to ES256
	if got := advertisedAlgorithms("ES256"); !slices.Equal(got, []string{"ES256", "RS256"}) {
		t.Errorf("ES256: got %v", got)
	}
}
