package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	log "github.com/sirupsen/logrus"
)

func TestTenantFromNamespace(t *testing.T) {
	re := regexp.MustCompile(`^p([0-9]{1,12})$`)

	testCases := []struct {
		namespace string
		tenant    string
		ok        bool
	}{
		{"p12345", "12345", true},
		{"p1", "1", true},
		{"p123456789012", "123456789012", true},
		{"p12345\n", "", false},
		{"p12345\nfoo", "", false},
		{`p12345"`, "", false},
		{`"p12345"`, "", false},
		{`p1001"}},{"term"`, "", false},
		{`1001"}},{"term":{"plenty_id":"2"`, "", false},
		{"pabc", "", false},
		{"p", "", false},
		{"", "", false},
		{"p1234567890123", "", false},
		{"P12345", "", false},
		{"p12345 ", "", false},
		{" p12345", "", false},
		{"xp12345", "", false},
		{"p-12345", "", false},
		{"kube-system", "", false},
	}

	for _, tc := range testCases {
		tenant, ok := tenantFromNamespace(re, tc.namespace)
		if ok != tc.ok || tenant != tc.tenant {
			t.Errorf("namespace %q: got (%q, %v), want (%q, %v)", tc.namespace, tenant, ok, tc.tenant, tc.ok)
		}
	}

	// A regex without anchors must still match the whole namespace
	tenant, ok := tenantFromNamespace(regexp.MustCompile(`p([0-9]+)`), "xp12345y")
	if ok || tenant != "" {
		t.Errorf("unanchored regex matched a partial namespace: %q", tenant)
	}
}

func TestNewK8sLoginConfig(t *testing.T) {
	base := Settings{
		issuer:                  "aws-auth-jwt",
		tokenExpirationDuration: time.Hour,
		k8sOIDCIssuer:           "https://oidc.eks.eu-central-1.amazonaws.com/id/ABC/",
		k8sTokenAudience:        "plenty-token-svc",
		k8sJWTAudience:          "generic",
		k8sNamespaceRegex:       `^p([0-9]{1,12})$`,
		k8sTenantClaim:          "plenty_id",
	}

	cfg, err := newK8sLoginConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.oidcIssuer != "https://oidc.eks.eu-central-1.amazonaws.com/id/ABC" || cfg.ttl != time.Hour {
		t.Errorf("unexpected config %+v", cfg)
	}

	s := base
	s.k8sTokenTTL = 10 * time.Minute
	if cfg, _ := newK8sLoginConfig(s); cfg.ttl != 10*time.Minute {
		t.Errorf("K8S_TOKEN_TTL not used: %s", cfg.ttl)
	}

	invalid := map[string]func(*Settings){
		"invalid regex":    func(s *Settings) { s.k8sNamespaceRegex = "^p([0-9]$" },
		"no capture group": func(s *Settings) { s.k8sNamespaceRegex = "^p[0-9]+$" },
		"reserved claim":   func(s *Settings) { s.k8sTenantClaim = "sub" },
		"empty claim":      func(s *Settings) { s.k8sTenantClaim = "" },
		"invalid issuer":   func(s *Settings) { s.k8sOIDCIssuer = "not a url" },
		"empty audience":   func(s *Settings) { s.k8sTokenAudience = "" },
		"zero ttl":         func(s *Settings) { s.tokenExpirationDuration = 0 },
	}
	for name, mutate := range invalid {
		s := base
		mutate(&s)
		if _, err := newK8sLoginConfig(s); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

// testOIDCServer serves a JWKS for service account tokens, either at
// <issuer>/keys (EKS) or only via the discovery document.
type testOIDCServer struct {
	*httptest.Server
	mu            sync.Mutex
	keys          map[string]*rsa.PublicKey
	discoveryOnly bool
	jwksRequests  int
}

func newTestOIDCServer(t *testing.T, discoveryOnly bool) *testOIDCServer {
	t.Helper()
	o := &testOIDCServer{keys: map[string]*rsa.PublicKey{}, discoveryOnly: discoveryOnly}
	mux := http.NewServeMux()
	jwks := func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.jwksRequests++
		var keys []map[string]string
		for kid, key := range o.keys {
			keys = append(keys, map[string]string{
				"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			})
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"keys": keys})
	}
	if discoveryOnly {
		mux.HandleFunc("/openid/v1/jwks", jwks)
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]string{"issuer": o.URL, "jwks_uri": o.URL + "/openid/v1/jwks"})
		})
	} else {
		mux.HandleFunc("/keys", jwks)
	}
	o.Server = httptest.NewServer(mux)
	t.Cleanup(o.Close)
	return o
}

func (o *testOIDCServer) addKey(kid string, key *rsa.PublicKey) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.keys[kid] = key
}

func saClaims(issuer, namespace, sa string, now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": issuer,
		"aud": []string{"plenty-token-svc"},
		"sub": "system:serviceaccount:" + namespace + ":" + sa,
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"kubernetes.io": map[string]interface{}{
			"namespace":      namespace,
			"serviceaccount": map[string]interface{}{"name": sa, "uid": "4b6a1a32-0000-0000-0000-000000000000"},
			"pod":            map[string]interface{}{"name": "web-0", "uid": "1b6a1a32-0000-0000-0000-000000000000"},
		},
	}
}

func signSAToken(t *testing.T, key *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

type k8sTestEnv struct {
	oidc    *testOIDCServer
	saKey   *rsa.PrivateKey
	kms     *fakeKMS
	signer  *kmsSigner
	handler *k8sLoginHandler
	now     time.Time
}

func newK8sTestEnv(t *testing.T, discoveryOnly bool) *k8sTestEnv {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)

	env := &k8sTestEnv{oidc: newTestOIDCServer(t, discoveryOnly), kms: newFakeKMS(t), now: time.Now()}

	var err error
	env.saKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	env.oidc.addKey("sa-key-1", &env.saKey.PublicKey)

	env.signer, err = newKMSSigner(context.Background(), env.kms, "alias/opensearch-jwt-test")
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := newK8sLoginConfig(Settings{
		issuer:                  "plenty-token-svc",
		tokenExpirationDuration: time.Hour,
		k8sOIDCIssuer:           env.oidc.URL,
		k8sTokenAudience:        "plenty-token-svc",
		k8sJWTAudience:          "opensearch-114",
		k8sNamespaceRegex:       `^p([0-9]{1,12})$`,
		k8sTenantClaim:          "plenty_id",
		k8sRoles:                "tenant_reader",
		k8sTokenTTL:             10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.handler = newK8sLoginHandler(cfg, env.signer, env.oidc.Client())
	env.handler.now = func() time.Time { return env.now }
	env.handler.keys.now = func() time.Time { return env.now }
	return env
}

func (env *k8sTestEnv) login(t *testing.T, authorization string) *httptest.ResponseRecorder {
	t.Helper()
	// The body and query try to choose a different tenant; both must be ignored.
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/k8s/login?plenty_id=999&namespace=p999",
		strings.NewReader(`{"plenty_id":"999","namespace":"p999","roles":"all_access","aud":"other"}`))
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	env.handler.ServeHTTP(w, req)
	return w
}

func TestK8sLogin_Success(t *testing.T) {
	env := newK8sTestEnv(t, false)

	saToken := signSAToken(t, env.saKey, "sa-key-1", saClaims(env.oidc.URL, "p12345", "web", env.now))
	w := env.login(t, "Bearer "+saToken)
	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), saToken) {
		t.Fatal("response contains the service account token")
	}

	var resp k8sLoginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}

	// Verify against the JWKS the service publishes for its signer
	jwks := httptest.NewRecorder()
	(&wellKnownHandler{signer: env.signer}).ServeHTTP(jwks, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	pub := parseJWKSForTest(t, jwks.Body.Bytes(), env.signer.keyID())

	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(resp.Token, claims, func(*jwt.Token) (interface{}, error) { return pub, nil },
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("plenty-token-svc"), jwt.WithAudience("opensearch-114"))
	if err != nil {
		t.Fatalf("token does not verify against JWKS: %s", err)
	}
	if token.Header["kid"] != env.signer.keyID() || token.Header["alg"] != "RS256" {
		t.Fatalf("unexpected header %v", token.Header)
	}

	want := map[string]interface{}{
		"sub":       "system:serviceaccount:p12345:web",
		"iss":       "plenty-token-svc",
		"aud":       "opensearch-114",
		"plenty_id": "12345",
		"roles":     "tenant_reader",
		"iat":       float64(env.now.Unix()),
		"nbf":       float64(env.now.Unix()),
		"exp":       float64(env.now.Add(10 * time.Minute).Unix()),
	}
	for k, v := range want {
		if claims[k] != v {
			t.Errorf("claim %s: got %v, want %v", k, claims[k], v)
		}
	}
	if len(claims) != len(want) {
		t.Errorf("unexpected claims: %v", claims)
	}
	if resp.Expires != env.now.Add(10*time.Minute).Unix() {
		t.Errorf("unexpected expires %d", resp.Expires)
	}

	// A second login within half of the TTL reuses the token (no extra KMS call)
	env.now = env.now.Add(2 * time.Minute)
	w = env.login(t, "Bearer "+saToken)
	var resp2 k8sLoginResponse
	json.Unmarshal(w.Body.Bytes(), &resp2)
	if w.Code != http.StatusOK || resp2.Token != resp.Token || env.kms.signCalls != 1 {
		t.Fatalf("expected cached token, status %d, sign calls %d", w.Code, env.kms.signCalls)
	}

	// After half of the TTL a new token is signed
	env.now = env.now.Add(4 * time.Minute)
	w = env.login(t, "Bearer "+saToken)
	json.Unmarshal(w.Body.Bytes(), &resp2)
	if w.Code != http.StatusOK || resp2.Token == resp.Token || env.kms.signCalls != 2 {
		t.Fatalf("expected new token, status %d, sign calls %d", w.Code, env.kms.signCalls)
	}
}

func TestK8sLogin_DiscoveryFallback(t *testing.T) {
	env := newK8sTestEnv(t, true)

	saToken := signSAToken(t, env.saKey, "sa-key-1", saClaims(env.oidc.URL, "p42", "default", env.now))
	if w := env.login(t, "Bearer "+saToken); w.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", w.Code, w.Body.String())
	}
}

func TestK8sLogin_UnknownKidRefetch(t *testing.T) {
	env := newK8sTestEnv(t, false)

	saToken := signSAToken(t, env.saKey, "sa-key-1", saClaims(env.oidc.URL, "p1", "web", env.now))
	if w := env.login(t, "Bearer "+saToken); w.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", w.Code)
	}
	if env.oidc.jwksRequests != 1 {
		t.Fatalf("expected 1 JWKS request, got %d", env.oidc.jwksRequests)
	}

	// Key rotation: a token with a new kid triggers one refetch
	rotated, _ := rsa.GenerateKey(rand.Reader, 2048)
	env.oidc.addKey("sa-key-2", &rotated.PublicKey)
	env.now = env.now.Add(time.Minute)
	saToken = signSAToken(t, rotated, "sa-key-2", saClaims(env.oidc.URL, "p2", "web", env.now))
	if w := env.login(t, "Bearer "+saToken); w.Code != http.StatusOK {
		t.Fatalf("unexpected status after rotation %d", w.Code)
	}
	if env.oidc.jwksRequests != 2 {
		t.Fatalf("expected 2 JWKS requests, got %d", env.oidc.jwksRequests)
	}

	// Unknown kids do not cause a fetch on every request
	unknown := signSAToken(t, rotated, "sa-key-unknown", saClaims(env.oidc.URL, "p2", "web", env.now))
	for i := 0; i < 3; i++ {
		if w := env.login(t, "Bearer "+unknown); w.Code != http.StatusUnauthorized {
			t.Fatalf("unexpected status for unknown kid %d", w.Code)
		}
	}
	if env.oidc.jwksRequests != 2 {
		t.Fatalf("expected no refetch within the minimum interval, got %d requests", env.oidc.jwksRequests)
	}
}

func TestK8sLogin_Rejected(t *testing.T) {
	env := newK8sTestEnv(t, false)
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	valid := func() jwt.MapClaims { return saClaims(env.oidc.URL, "p12345", "web", env.now) }

	testCases := []struct {
		name          string
		authorization func() string
		status        int
	}{
		{"missing authorization", func() string { return "" }, http.StatusUnauthorized},
		{"basic auth", func() string { return "Basic dXNlcjpwYXNz" }, http.StatusUnauthorized},
		{"empty bearer", func() string { return "Bearer " }, http.StatusUnauthorized},
		{"garbage", func() string { return "Bearer not.a.jwt" }, http.StatusUnauthorized},
		{"wrong audience", func() string {
			c := valid()
			c["aud"] = []string{"sts.amazonaws.com"}
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", c)
		}, http.StatusUnauthorized},
		{"expired", func() string {
			c := valid()
			c["iat"] = env.now.Add(-2 * time.Hour).Unix()
			c["nbf"] = env.now.Add(-2 * time.Hour).Unix()
			c["exp"] = env.now.Add(-time.Hour).Unix()
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", c)
		}, http.StatusUnauthorized},
		{"not yet valid", func() string {
			c := valid()
			c["nbf"] = env.now.Add(time.Hour).Unix()
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", c)
		}, http.StatusUnauthorized},
		{"no exp", func() string {
			c := valid()
			delete(c, "exp")
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", c)
		}, http.StatusUnauthorized},
		{"wrong issuer", func() string {
			c := valid()
			c["iss"] = "https://oidc.eks.eu-central-1.amazonaws.com/id/OTHER"
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", c)
		}, http.StatusUnauthorized},
		{"bad signature", func() string {
			return "Bearer " + signSAToken(t, otherKey, "sa-key-1", valid())
		}, http.StatusUnauthorized},
		{"tampered payload", func() string {
			parts := strings.Split(signSAToken(t, env.saKey, "sa-key-1", valid()), ".")
			c := valid()
			c["kubernetes.io"].(map[string]interface{})["namespace"] = "p999"
			c["sub"] = "system:serviceaccount:p999:web"
			payload, _ := json.Marshal(c)
			return "Bearer " + parts[0] + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + parts[2]
		}, http.StatusUnauthorized},
		{"hs256", func() string {
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, valid())
			token.Header["kid"] = "sa-key-1"
			signed, _ := token.SignedString([]byte("secret"))
			return "Bearer " + signed
		}, http.StatusUnauthorized},
		{"no kid", func() string {
			signed, _ := jwt.NewWithClaims(jwt.SigningMethodRS256, valid()).SignedString(env.saKey)
			return "Bearer " + signed
		}, http.StatusUnauthorized},
		{"missing kubernetes.io claim", func() string {
			c := valid()
			delete(c, "kubernetes.io")
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", c)
		}, http.StatusUnauthorized},
		{"sub does not match namespace", func() string {
			c := valid()
			c["sub"] = "system:serviceaccount:p1:web"
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", c)
		}, http.StatusUnauthorized},
		{"namespace not matching", func() string {
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", saClaims(env.oidc.URL, "pabc", "web", env.now))
		}, http.StatusForbidden},
		{"system namespace", func() string {
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", saClaims(env.oidc.URL, "kube-system", "default", env.now))
		}, http.StatusForbidden},
		{"namespace too long", func() string {
			return "Bearer " + signSAToken(t, env.saKey, "sa-key-1", saClaims(env.oidc.URL, "p1234567890123", "web", env.now))
		}, http.StatusForbidden},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			w := env.login(t, tc.authorization())
			if w.Code != tc.status {
				t.Fatalf("unexpected status %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if strings.Contains(w.Body.String(), `"token":`) {
				t.Fatalf("rejected request returned a token: %s", w.Body.String())
			}
		})
	}
	if env.kms.signCalls != 0 {
		t.Fatalf("rejected requests must not sign, got %d sign calls", env.kms.signCalls)
	}

	// Only POST is accepted
	w := httptest.NewRecorder()
	env.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/auth/k8s/login", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unexpected status for GET %d", w.Code)
	}
}

func TestK8sLogin_SigningFailure(t *testing.T) {
	env := newK8sTestEnv(t, false)
	env.kms.signErr = errors.New("throttled")

	saToken := signSAToken(t, env.saKey, "sa-key-1", saClaims(env.oidc.URL, "p12345", "web", env.now))
	if w := env.login(t, "Bearer "+saToken); w.Code != http.StatusInternalServerError {
		t.Fatalf("unexpected status %d", w.Code)
	}
}
