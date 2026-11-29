//go:build e2e

package e2e

import (
	"bytes"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/golang-jwt/jwt/v5"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-secure-stdlib/awsutil"
	vault "github.com/hashicorp/vault/api"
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
func (tg target) issueToken(t *testing.T, creds *credentials.Credentials) string {
	t.Helper()
	token, err := tg.tryIssueToken(t, creds)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// tryIssueToken is like issueToken, but returns an error instead of failing the test.
func (tg target) tryIssueToken(t *testing.T, creds *credentials.Credentials) (string, error) {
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
	var secret vault.Secret
	if err := json.Unmarshal(resp.body, &secret); err != nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return "", fmt.Errorf("response has no client token: %s", resp.body)
	}
	return secret.Auth.ClientToken, nil
}

func (tg target) jwks(t *testing.T) jwks {
	t.Helper()
	resp := tg.do(t, http.MethodGet, "/.well-known/jwks.json", "", nil)
	if resp.status != http.StatusOK {
		t.Fatalf("jwks: status %d: %s", resp.status, resp.body)
	}
	var set jwks
	if err := json.Unmarshal(resp.body, &set); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	return set
}

// loginRequest builds a signed sts:GetCallerIdentity login payload, the same
// way the Vault AWS auth client does, merged with additional fields.
func loginRequest(t *testing.T, creds *credentials.Credentials, extra map[string]any) map[string]any {
	t.Helper()
	data, err := awsutil.GenerateLoginData(creds, "", awsRegion, hclog.NewNullLogger())
	if err != nil {
		t.Fatalf("generate login data: %v", err)
	}
	for k, v := range extra {
		data[k] = v
	}
	return data
}

func clientToken(t *testing.T, resp response) string {
	t.Helper()
	var secret vault.Secret
	if err := json.Unmarshal(resp.body, &secret); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if secret.Auth == nil || secret.Auth.ClientToken == "" {
		t.Fatalf("response has no client token: %s", resp.body)
	}
	return secret.Auth.ClientToken
}

type jwk struct {
	Kty string   `json:"kty"`
	Kid string   `json:"kid"`
	Alg string   `json:"alg"`
	Use string   `json:"use"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	X5c []string `json:"x5c"`
}

type jwks struct {
	Keys []jwk `json:"keys"`
}

func (s jwks) kids() []string {
	var kids []string
	for _, k := range s.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

func (s jwks) has(kid string) bool {
	for _, k := range s.Keys {
		if k.Kid == kid {
			return true
		}
	}
	return false
}

// verify validates the JWT signature against the key set and returns its claims and key id.
func (s jwks) verify(token string) (jwt.MapClaims, string, error) {
	keys := map[string]*rsa.PublicKey{}
	for _, k := range s.Keys {
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, "", fmt.Errorf("decode n: %w", err)
		}
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, "", fmt.Errorf("decode e: %w", err)
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}

	claims := jwt.MapClaims{}
	var kid string
	_, err := jwt.ParseWithClaims(token, claims, func(tok *jwt.Token) (any, error) {
		kid, _ = tok.Header["kid"].(string)
		if key, ok := keys[kid]; ok {
			return key, nil
		}
		return nil, fmt.Errorf("kid %q not in JWKS %v", kid, s.kids())
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(issuer), jwt.WithExpirationRequired())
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
