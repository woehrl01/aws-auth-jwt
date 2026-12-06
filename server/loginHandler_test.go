package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/open-policy-agent/opa/v1/rego"
	log "github.com/sirupsen/logrus"
)

// captureLogs redirects the global logger into a buffer for the duration of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := log.StandardLogger().Out
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &buf
}

var testUpstreamSuccess = UpstreamResponse{
	LoginSucceeded: true,
	Success: &UpstreamResponseSuccess{
		DisplayName: "John Doe",
		RoleArn:     "arn:aws:iam::123456789012:role/role-name",
		AccountId:   "123456789012",
		UserId:      "AIDAJQABLZS4A3QDU576Q",
	},
}

func newTestKeys(t *testing.T) *keyMaterial {
	t.Helper()
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := getKeyMaterialFromKeys(private, public)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func doLoginRequest(h http.Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// parseIssuedToken decodes the login response and verifies the token with keys.
func parseIssuedToken(t *testing.T, w *httptest.ResponseRecorder, keys *keyMaterial) (*jwt.Token, jwt.MapClaims) {
	t.Helper()
	var resp struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not valid JSON: %v: %s", err, w.Body.String())
	}
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(resp.Auth.ClientToken, claims, func(token *jwt.Token) (interface{}, error) {
		return keys.public.key, nil
	}, jwt.WithValidMethods([]string{keys.public.algorithm}))
	if err != nil {
		t.Fatalf("issued token is invalid: %v", err)
	}
	return token, claims
}

func TestLoginHandler_ServeHTTP(t *testing.T) {
	captureLogs(t)
	keys := newTestKeys(t)

	h := &loginHandler{
		upstream:  &mockUpstream{},
		validator: &mockValidator{},
		keys:      &staticKeyProvider{keys: keys},
	}

	t.Run("Test with valid input", func(t *testing.T) {
		h.upstream = &mockUpstream{response: testUpstreamSuccess}

		w := doLoginRequest(h, `{"user": "john.doe"}`)
		if w.Result().StatusCode != http.StatusOK {
			t.Errorf("Unexpected status code: %d", w.Result().StatusCode)
		}
	})

	t.Run("Test with invalid input (invalid method)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Result().StatusCode != http.StatusNotFound {
			t.Errorf("Unexpected status code: %d", w.Result().StatusCode)
		}
	})

	t.Run("Test with invalid input (invalid content type)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/login", strings.NewReader(`{"user": "jane.doe"}`))
		req.Header.Set("Content-Type", "text/plain")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Result().StatusCode != http.StatusNotFound {
			t.Errorf("Unexpected status code: %d", w.Result().StatusCode)
		}
	})

	t.Run("Test with invalid input (invalid JSON)", func(t *testing.T) {
		w := doLoginRequest(h, `invalid JSON`)
		if w.Result().StatusCode != http.StatusBadRequest {
			t.Errorf("Unexpected status code: %d", w.Result().StatusCode)
		}
	})

	t.Run("Test with invalid input (denied by validator)", func(t *testing.T) {
		w := doLoginRequest(h, `{"user": "jane.doe"}`)
		if w.Result().StatusCode != http.StatusUnauthorized {
			t.Errorf("Unexpected status code: %d", w.Result().StatusCode)
		}
	})

	t.Run("Test with invalid input (failed upstream login)", func(t *testing.T) {
		h.upstream = &mockUpstream{
			response: UpstreamResponse{
				LoginSucceeded: false,
				Error: &UpstreamResponseError{
					ErrorMessage: "invalid credentials",
				},
			},
		}
		w := doLoginRequest(h, `{"user": "john.doe"}`)
		if w.Result().StatusCode != http.StatusUnauthorized {
			t.Errorf("Unexpected status code: %d", w.Result().StatusCode)
		}
	})
}

func TestLoginHandlerIssuedToken(t *testing.T) {
	captureLogs(t)
	keys := newTestKeys(t)
	settings.issuer = "test-issuer"
	settings.tokenExpirationDuration = 2 * time.Hour
	t.Cleanup(func() { initSettings() })

	// the policy tries to override reserved claims; the server values must win
	validator := NewAccessValidatorInternal(rego.Module("test.rego", `
		package awsauthjwt.authz

		allow if { input.audience == "my-audience" }
		claims := {
			"sub": "evil", "iss": "evil", "aud": "evil", "exp": 1, "iat": 1, "nbf": 1, "kid": "evil",
			"jti": "evil", "client_id": "evil", "account_id": "evil", "custom": "value",
		}
	`))

	h := &loginHandler{
		upstream:  &mockUpstream{response: testUpstreamSuccess},
		validator: validator,
		keys:      &staticKeyProvider{keys: keys},
	}

	cases := []struct {
		name string
		body string
	}{
		{"audience only", `{"audience": "my-audience"}`},
		{"role only", `{"role": "my-audience"}`},
		{"audience and role equal", `{"audience": "my-audience", "role": "my-audience"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := time.Now().Unix()
			w := doLoginRequest(h, tc.body)
			if w.Code != http.StatusOK {
				t.Fatalf("Unexpected status code: %d: %s", w.Code, w.Body.String())
			}
			token, claims := parseIssuedToken(t, w, keys)

			if token.Header["kid"] != keys.private.keyID {
				t.Errorf("unexpected kid header: %v", token.Header["kid"])
			}
			if token.Header["typ"] != "at+jwt" {
				t.Errorf("unexpected typ header: %v", token.Header["typ"])
			}
			if _, ok := claims["azp"]; ok {
				t.Errorf("azp unexpectedly present: %v", claims["azp"])
			}
			if jti, _ := claims["jti"].(string); jti == "" || jti == "evil" {
				t.Errorf("unexpected jti: %v", claims["jti"])
			}
			want := map[string]interface{}{
				"sub":          testUpstreamSuccess.Success.RoleArn,
				"iss":          "test-issuer",
				"aud":          "my-audience",
				"client_id":    testUpstreamSuccess.Success.RoleArn,
				"kid":          keys.private.keyID,
				"account_id":   testUpstreamSuccess.Success.AccountId,
				"user_id":      testUpstreamSuccess.Success.UserId,
				"display_name": testUpstreamSuccess.Success.DisplayName,
				"custom":       "value",
			}
			for k, v := range want {
				if claims[k] != v {
					t.Errorf("claim %s = %v, want %v", k, claims[k], v)
				}
			}
			iat := int64(claims["iat"].(float64))
			exp := int64(claims["exp"].(float64))
			nbf := int64(claims["nbf"].(float64))
			if iat < before || iat > time.Now().Unix() || nbf != iat {
				t.Errorf("unexpected iat/nbf: %d/%d", iat, nbf)
			}
			if exp != iat+int64((2*time.Hour).Seconds()) {
				t.Errorf("unexpected exp: %d (iat %d)", exp, iat)
			}
		})
	}

	t.Run("policy sees the effective audience", func(t *testing.T) {
		w := doLoginRequest(h, `{"role": "other"}`)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("Unexpected status code: %d", w.Code)
		}
	})

	t.Run("default audience", func(t *testing.T) {
		h := &loginHandler{
			upstream:  &mockUpstream{response: testUpstreamSuccess},
			validator: &mockValidator{},
			keys:      &staticKeyProvider{keys: keys},
		}
		w := doLoginRequest(h, `{}`)
		if w.Code != http.StatusOK {
			t.Fatalf("Unexpected status code: %d", w.Code)
		}
		_, claims := parseIssuedToken(t, w, keys)
		if claims["aud"] != "generic" {
			t.Errorf("unexpected aud: %v", claims["aud"])
		}
	})
}

func TestLoginHandlerUniqueJti(t *testing.T) {
	captureLogs(t)
	keys := newTestKeys(t)
	h := &loginHandler{
		upstream:  &mockUpstream{response: testUpstreamSuccess},
		validator: &mockValidator{},
		keys:      &staticKeyProvider{keys: keys},
	}
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		w := doLoginRequest(h, `{}`)
		if w.Code != http.StatusOK {
			t.Fatalf("Unexpected status code: %d", w.Code)
		}
		_, claims := parseIssuedToken(t, w, keys)
		jti, _ := claims["jti"].(string)
		if jti == "" || seen[jti] {
			t.Fatalf("jti %q is empty or repeated", jti)
		}
		seen[jti] = true
	}
}

func TestLoginHandlerBadRequests(t *testing.T) {
	captureLogs(t)
	keys := newTestKeys(t)

	cases := []struct {
		name string
		body string
	}{
		{"audience and role differ", `{"audience": "a", "role": "b"}`},
		{"audience not a string", `{"audience": 1}`},
		{"role not a string", `{"role": {"a": "b"}}`},
		{"audience is a list", `{"audience": ["a"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &mockUpstream{response: testUpstreamSuccess}
			h := &loginHandler{
				upstream:  upstream,
				validator: &mockValidator{},
				keys:      &staticKeyProvider{keys: keys},
			}
			w := doLoginRequest(h, tc.body)
			if w.Code != http.StatusBadRequest {
				t.Errorf("Unexpected status code: %d", w.Code)
			}
			if upstream.calls != 0 {
				t.Errorf("upstream must not be called for invalid requests")
			}
		})
	}
}

func TestLoginHandlerSigningFailure(t *testing.T) {
	captureLogs(t)
	keys := newTestKeys(t)
	// a private key without the private parts makes SignedString fail
	broken := *keys
	broken.private.key = &rsa.PrivateKey{PublicKey: *keys.public.key.(*rsa.PublicKey)}

	h := &loginHandler{
		upstream:  &mockUpstream{response: testUpstreamSuccess},
		validator: &mockValidator{},
		keys:      &staticKeyProvider{keys: &broken},
	}
	w := doLoginRequest(h, `{}`)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("Unexpected status code: %d", w.Code)
	}
}

// Tokens are signed with the algorithm of the signing key, here ES256.
func TestLoginHandlerSignsWithKeyAlgorithm(t *testing.T) {
	captureLogs(t)
	private, public, err := generateKeyPair(algES256)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := getKeyMaterialFromKeys(private, public)
	if err != nil {
		t.Fatal(err)
	}
	h := &loginHandler{
		upstream:  &mockUpstream{response: testUpstreamSuccess},
		validator: &mockValidator{},
		keys:      &staticKeyProvider{keys: keys},
	}
	w := doLoginRequest(h, `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	token, _ := parseIssuedToken(t, w, keys)
	if token.Header["alg"] != "ES256" || token.Header["kid"] != keys.public.keyID {
		t.Errorf("header = %v, want alg ES256 and kid %s", token.Header, keys.public.keyID)
	}
}

func TestLoginHandlerUpstreamTimeout(t *testing.T) {
	captureLogs(t)
	upstream := &mockUpstream{response: testUpstreamSuccess}
	h := &loginHandler{
		upstream:  upstream,
		validator: &mockValidator{},
		keys:      &staticKeyProvider{keys: newTestKeys(t)},
	}
	doLoginRequest(h, `{}`)
	deadline, ok := upstream.deadline, upstream.hasDeadline
	if !ok {
		t.Fatalf("upstream login must have a deadline")
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > upstreamLoginTimeout {
		t.Errorf("unexpected upstream deadline: %s", remaining)
	}
}

func TestLoginHandlerRedactsSignedRequest(t *testing.T) {
	buf := captureLogs(t)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() { log.SetLevel(log.InfoLevel) })

	h := &loginHandler{
		upstream:  &mockUpstream{response: testUpstreamSuccess},
		validator: &mockValidator{},
		keys:      &staticKeyProvider{keys: newTestKeys(t)},
	}
	doLoginRequest(h, `{"iam_request_headers": "SECRET-HEADERS", "iam_request_body": "SECRET-BODY", "role": "visible-role"}`)
	logs := buf.String()
	if strings.Contains(logs, "SECRET-") {
		t.Errorf("signed request leaked into logs: %s", logs)
	}
	if !strings.Contains(logs, "visible-role") {
		t.Errorf("expected non-sensitive request data in debug logs: %s", logs)
	}
}

func TestLoginHandlerLogLevels(t *testing.T) {
	buf := captureLogs(t)
	h := &loginHandler{
		upstream: &mockUpstream{response: UpstreamResponse{
			Error: &UpstreamResponseError{ErrorMessage: "rejected by sts"},
		}},
		validator: &mockValidator{},
		keys:      &staticKeyProvider{keys: newTestKeys(t)},
	}
	doLoginRequest(h, `{}`)
	if strings.Contains(buf.String(), "level=error") {
		t.Errorf("client caused failures must not be logged as errors: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "level=warn") {
		t.Errorf("expected a warning: %s", buf.String())
	}
}

func TestBoundedLabels(t *testing.T) {
	labels := newBoundedLabels(2)
	for _, tc := range []struct{ in, want string }{
		{"a", "a"}, {"b", "b"}, {"c", otherLabel}, {"a", "a"}, {"d", otherLabel}, {"b", "b"},
	} {
		if got := labels.value(tc.in); got != tc.want {
			t.Errorf("value(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

type mockUpstream struct {
	response    UpstreamResponse
	calls       int
	deadline    time.Time
	hasDeadline bool
}

func (m *mockUpstream) executeUpstreamLogin(ctx context.Context, requestData map[string]interface{}) UpstreamResponse {
	m.calls++
	m.deadline, m.hasDeadline = ctx.Deadline()
	return m.response
}

type mockValidator struct{}

func (m *mockValidator) Precheck(requestData map[string]interface{}, audience string, req *precheckRequest) bool {
	return requestData["precheck"] != "deny"
}

func (m *mockValidator) HasAccess(requestData map[string]interface{}, audience string, id *identity) ValidatorResult {
	if requestData["user"] == "jane.doe" {
		return Deny()
	} else {
		return Allow(map[string]interface{}{"foo": "bar"})
	}
}
