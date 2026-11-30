//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"github.com/woehrl01/aws-auth-jwt/internal/awslogin"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

var httpClient = &http.Client{Timeout: 30 * time.Second}

// target is an aws-auth-jwt endpoint, either a Service or a single pod.
type target struct {
	url string
}

type response struct {
	status int
	body   []byte
}

func (tg target) do(t *testing.T, method, path, contentType string, body []byte) response {
	t.Helper()
	resp, err := tg.request(t, method, path, contentType, body)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (tg target) request(t *testing.T, method, path, contentType string, body []byte) (response, error) {
	req, err := http.NewRequestWithContext(t.Context(), method, tg.url+path, bytes.NewReader(body))
	if err != nil {
		return response{}, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return response{}, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return response{}, err
	}
	return response{status: resp.StatusCode, body: b}, nil
}

func (tg target) login(t *testing.T, payload map[string]any) response {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return tg.do(t, http.MethodPut, "/v1/auth/aws/login", "application/json", b)
}

// issueToken logs in with creds and returns the issued JWT.
func (tg target) issueToken(t *testing.T, creds aws.Credentials) string {
	t.Helper()
	token, err := tg.tryIssueToken(t, creds)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// tryIssueToken is like issueToken, but returns an error instead of failing the test.
func (tg target) tryIssueToken(t *testing.T, creds aws.Credentials) (string, error) {
	b, err := json.Marshal(loginRequest(t, creds, nil))
	if err != nil {
		return "", err
	}
	resp, err := tg.request(t, http.MethodPut, "/v1/auth/aws/login", "application/json", b)
	if err != nil {
		return "", err
	}
	if resp.status != http.StatusOK {
		return "", fmt.Errorf("login: status %d, body: %s", resp.status, resp.body)
	}
	var secret loginResponse
	if err := json.Unmarshal(resp.body, &secret); err != nil || secret.Auth.ClientToken == "" {
		return "", fmt.Errorf("response has no client token: %s", resp.body)
	}
	return secret.Auth.ClientToken, nil
}

func (tg target) jwks(t *testing.T) jwks {
	t.Helper()
	set, err := tg.tryJWKS(t)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// tryJWKS fetches and strictly parses the JWKS like a relying party using
// go-jose would: a single malformed key (e.g. an invalid x5c) fails the whole set.
func (tg target) tryJWKS(t *testing.T) (jwks, error) {
	return tg.fetchJWKS(t, false)
}

// tryLegacyJWKS is like tryJWKS, but ignores x5c, which releases up to v0.10.3
// filled with base64 PEM instead of DER and go-jose therefore rejects.
func (tg target) tryLegacyJWKS(t *testing.T) (jwks, error) {
	return tg.fetchJWKS(t, true)
}

func (tg target) fetchJWKS(t *testing.T, dropX5c bool) (jwks, error) {
	resp, err := tg.request(t, http.MethodGet, "/.well-known/jwks.json", "", nil)
	if err != nil {
		return jwks{}, err
	}
	if resp.status != http.StatusOK {
		return jwks{}, fmt.Errorf("jwks: status %d: %s", resp.status, resp.body)
	}
	body := resp.body
	if dropX5c {
		var raw struct {
			Keys []map[string]any `json:"keys"`
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			return jwks{}, fmt.Errorf("decode jwks: %w", err)
		}
		for _, key := range raw.Keys {
			delete(key, "x5c")
		}
		if body, err = json.Marshal(raw); err != nil {
			return jwks{}, err
		}
	}
	var set jwks
	if err := json.Unmarshal(body, &set.JSONWebKeySet); err != nil {
		return jwks{}, fmt.Errorf("decode jwks with go-jose: %w: %s", err, resp.body)
	}
	for _, key := range set.Keys {
		if _, ok := key.Key.(*rsa.PublicKey); !ok || !key.Valid() || key.Algorithm != "RS256" || key.Use != "sig" || key.KeyID == "" {
			return jwks{}, fmt.Errorf("unexpected key in jwks: kid %q alg %q use %q type %T", key.KeyID, key.Algorithm, key.Use, key.Key)
		}
	}
	return set, nil
}

// loginRequest builds a signed sts:GetCallerIdentity login payload, the same
// way the client does, merged with additional fields.
func loginRequest(t *testing.T, creds aws.Credentials, extra map[string]any) map[string]any {
	t.Helper()
	return loginRequestWithServerID(t, creds, "", extra)
}

// loginRequestWithServerID is like loginRequest, but also signs the
// X-Vault-AWS-IAM-Server-ID header with the given value, if not empty.
func loginRequestWithServerID(t *testing.T, creds aws.Credentials, serverID string, extra map[string]any) map[string]any {
	t.Helper()
	data, err := awslogin.GenerateLoginData(context.Background(), creds, time.Now(), serverID)
	if err != nil {
		t.Fatalf("generate login data: %v", err)
	}
	for k, v := range extra {
		data[k] = v
	}
	return data
}

// loginResponse is the (Vault compatible) response of the login endpoint.
type loginResponse struct {
	Auth struct {
		ClientToken string `json:"client_token"`
	} `json:"auth"`
}

func clientToken(t *testing.T, resp response) string {
	t.Helper()
	var secret loginResponse
	if err := json.Unmarshal(resp.body, &secret); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if secret.Auth.ClientToken == "" {
		t.Fatalf("response has no client token: %s", resp.body)
	}
	return secret.Auth.ClientToken
}

// jwks is a key set as parsed by go-jose.
type jwks struct {
	jose.JSONWebKeySet
}

func (s jwks) kids() []string {
	var kids []string
	for _, k := range s.Keys {
		kids = append(kids, k.KeyID)
	}
	return kids
}

func (s jwks) has(kid string) bool {
	return len(s.Key(kid)) > 0
}

// verify validates the JWT signature against the key set and returns its claims and key id.
func (s jwks) verify(token string) (jwt.MapClaims, string, error) {
	return s.verifyIssuer(token, issuer)
}

// verifyIssuer is verify for a release with another issuer than the suite's.
func (s jwks) verifyIssuer(token, iss string) (jwt.MapClaims, string, error) {
	claims := jwt.MapClaims{}
	var kid string
	_, err := jwt.ParseWithClaims(token, claims, func(tok *jwt.Token) (any, error) {
		kid, _ = tok.Header["kid"].(string)
		keys := s.Key(kid)
		if len(keys) != 1 {
			return nil, fmt.Errorf("kid %q found %d times in JWKS %v", kid, len(keys), s.kids())
		}
		return keys[0].Key, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(iss), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	return claims, kid, err
}

// mustVerify validates the JWT against the key set and returns its claims and key id.
func (s jwks) mustVerify(t *testing.T, token string) (jwt.MapClaims, string) {
	t.Helper()
	claims, kid, err := s.verify(token)
	if err != nil {
		t.Fatalf("verify token: %v", err)
	}
	return claims, kid
}
