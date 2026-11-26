package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The local signer must produce exactly the token the previous implementation
// (jwt.SignedString with the RSA key) produced.
func TestLocalSigner_SameOutputAsLibrary(t *testing.T) {
	private, public, _ := getPrivateKeysGenerated()
	keys, _ := getKeyMaterialFromKeys(private, public)

	claims := jwt.MapClaims{"sub": "arn:aws:iam::123456789012:role/x", "iat": 1, "exp": 2, "kid": keys.private.keyID}

	legacy := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	legacy.Header["kid"] = keys.private.keyID
	want, err := legacy.SignedString(keys.private.key)
	if err != nil {
		t.Fatal(err)
	}

	got, err := signJWT(context.Background(), newLocalSigner(keys), claims)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("token differs from library output\n got: %s\nwant: %s", got, want)
	}

	// Signer without public key material (as used by the login handler fallback)
	got, _ = signJWT(context.Background(), &localSigner{private: &keys.private}, claims)
	if got != want {
		t.Fatalf("fallback signer token differs from library output")
	}
}

func TestWellKnownHandler_LocalSigner(t *testing.T) {
	private, public, _ := getPrivateKeysGenerated()
	keys, _ := getKeyMaterialFromKeys(private, public)
	s := newLocalSigner(keys)

	w := httptest.NewRecorder()
	(&wellKnownHandler{signer: s}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", w.Code)
	}

	pub := parseJWKSForTest(t, w.Body.Bytes(), s.keyID())
	if pub.N.Cmp(keys.public.key.N) != 0 || pub.E != keys.public.key.E {
		t.Fatal("JWKS key does not match the public key")
	}

	token, _ := signJWT(context.Background(), s, jwt.MapClaims{"sub": "x"})
	if _, err := jwt.Parse(token, func(*jwt.Token) (interface{}, error) { return pub, nil }, jwt.WithValidMethods([]string{"RS256"})); err != nil {
		t.Fatalf("token does not verify against JWKS: %s", err)
	}

	w = httptest.NewRecorder()
	(&wellKnownHandler{signer: s}).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/.well-known/jwks.json", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unexpected status %d", w.Code)
	}
}

func TestLoginHandler_TokenVerifiesWithKid(t *testing.T) {
	oldSettings := settings
	defer func() { settings = oldSettings }()
	settings.tokenExpirationDuration = time.Hour

	private, public, _ := getPrivateKeysGenerated()
	keys, _ := getKeyMaterialFromKeys(private, public)
	s := newLocalSigner(keys)

	h := &loginHandler{
		signer:    s,
		validator: &mockValidator{},
		upstream: &mockUpstream{response: UpstreamResponse{
			LoginSucceeded: true,
			Success:        &UpstreamResponseSuccess{RoleArn: "arn:aws:iam::123456789012:role/r"},
		}},
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/v1/auth/aws/login", strings.NewReader(`{"user":"john.doe"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", w.Code)
	}

	var secret struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &secret); err != nil {
		t.Fatal(err)
	}

	token, err := jwt.Parse(secret.Auth.ClientToken, func(*jwt.Token) (interface{}, error) { return keys.public.key, nil }, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil {
		t.Fatalf("token does not verify: %s", err)
	}
	if token.Header["kid"] != s.keyID() {
		t.Fatalf("unexpected kid %v", token.Header["kid"])
	}
	if token.Claims.(jwt.MapClaims)["foo"] != "bar" {
		t.Fatal("policy claim missing")
	}
}
