package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/time/rate"
)

const testK8sAudience = "aws-auth-jwt"

// testCluster mimics the service account token issuer of a cluster.
type testCluster struct {
	name   string
	issuer string
	key    *ecdsa.PrivateKey
	kid    string
}

func newTestCluster(t *testing.T, name, issuer string) *testCluster {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testCluster{name: name, issuer: issuer, key: key, kid: name + "-key-1"}
}

func (c *testCluster) jwks() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &c.key.PublicKey, KeyID: c.kid, Algorithm: string(jose.ES256), Use: "sig"}}}
}

func (c *testCluster) jwksJSON(t *testing.T) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(c.jwks())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// saToken describes a service account token to sign.
type saToken struct {
	claims  map[string]any
	key     *ecdsa.PrivateKey
	kid     string
	headers map[jose.HeaderKey]any
}

// token returns the claims of a pod bound token for payments/payments-sa, issued now
// for 10 minutes.
func (c *testCluster) token(now time.Time) *saToken {
	return &saToken{
		key: c.key,
		kid: c.kid,
		claims: map[string]any{
			"iss": c.issuer,
			"sub": "system:serviceaccount:payments:payments-sa",
			"aud": []string{testK8sAudience},
			"iat": now.Unix(),
			"nbf": now.Unix(),
			"exp": now.Add(10 * time.Minute).Unix(),
			"kubernetes.io": map[string]any{
				"namespace":      "payments",
				"serviceaccount": map[string]any{"name": "payments-sa", "uid": "sa-uid"},
				"pod":            map[string]any{"name": "payments-7d9", "uid": "pod-uid"},
				"node":           map[string]any{"name": "node-1", "uid": "node-uid"},
			},
		},
	}
}

func (s *saToken) with(name string, value any) *saToken {
	if value == nil {
		delete(s.claims, name)
	} else {
		s.claims[name] = value
	}
	return s
}

func (s *saToken) sign(t *testing.T) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if s.kid != "" {
		opts = opts.WithHeader("kid", s.kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: s.key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := josejwt.Signed(signer).Claims(s.claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// newTestVerifier returns a verifier that gets the keys of the clusters without
// discovery. Issuers of other clusters have no keys.
func newTestVerifier(t *testing.T, clusters ...*testCluster) *kubernetesVerifier {
	t.Helper()
	return &kubernetesVerifier{
		audience: testK8sAudience,
		maxTTL:   defaultMaxTokenTTL,
		now:      time.Now,
		keys: newIssuerKeySets(func(_ context.Context, issuer string) (*jose.JSONWebKeySet, error) {
			for _, c := range clusters {
				if c.issuer == issuer {
					set := c.jwks()
					return &set, nil
				}
			}
			return nil, errors.New("unknown issuer")
		}),
	}
}

// parseAndVerify runs both steps, like the handler does if the precheck allows it.
func parseAndVerify(v *kubernetesVerifier, raw string) (*kubernetesIdentity, error) {
	u, err := v.parse(raw)
	if err != nil {
		return nil, err
	}
	return v.verify(context.Background(), u)
}

func TestKubernetesAuthSettings(t *testing.T) {
	valid := kubernetesAuthSettings{enabled: true, audience: testK8sAudience, maxTokenTTL: time.Hour}
	cases := []struct {
		name    string
		modify  func(s *kubernetesAuthSettings)
		wantErr string
	}{
		{"valid", func(*kubernetesAuthSettings) {}, ""},
		{"no audience", func(s *kubernetesAuthSettings) { s.audience = "" }, "must not be empty"},
		{"api server audience", func(s *kubernetesAuthSettings) { s.audience = "https://kubernetes.default.svc.cluster.local" }, "API server audience"},
		{"short api server audience", func(s *kubernetesAuthSettings) { s.audience = "kubernetes" }, "API server audience"},
		{"issuer as audience", func(s *kubernetesAuthSettings) { s.audience = "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE" }, "API server audience or issuer"},
		{"invalid ttl", func(s *kubernetesAuthSettings) { s.maxTokenTTL = 0 }, "must be positive"},
		{"missing ca file", func(s *kubernetesAuthSettings) { s.caFile = filepath.Join(t.TempDir(), "missing") }, "KUBERNETES_AUTH_CA_FILE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := valid
			tc.modify(&s)
			_, err := newKubernetesVerifier(s)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestKubernetesAuthSettingsFromEnv(t *testing.T) {
	t.Setenv("KUBERNETES_AUTH_ENABLED", "true")
	t.Setenv("KUBERNETES_AUTH_AUDIENCE", "my-auth")
	t.Setenv("KUBERNETES_AUTH_MAX_TOKEN_TTL", "15m")
	t.Setenv("KUBERNETES_AUTH_CA_FILE", "/etc/ca.crt")
	initSettings()
	t.Cleanup(func() {
		os.Unsetenv("KUBERNETES_AUTH_ENABLED")
		initSettings()
	})
	want := kubernetesAuthSettings{enabled: true, audience: "my-auth", maxTokenTTL: 15 * time.Minute, caFile: "/etc/ca.crt"}
	if settings.kubernetesAuth != want {
		t.Errorf("settings = %+v, want %+v", settings.kubernetesAuth, want)
	}
}

func TestCheckIssuer(t *testing.T) {
	for issuer, valid := range map[string]bool{
		"https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE":                true,
		"https://container.googleapis.com/v1/projects/p/locations/l/clusters/c": true,
		"https://remote-control-plane:6443":                                     true,
		"http://a.example.com":                                                  false,
		"https://user:pass@a.example.com":                                       false,
		"https://a.example.com?x=1":                                             false,
		"https://a.example.com?":                                                false,
		"https://a.example.com#x":                                               false,
		"https:a.example.com":                                                   false,
		"kubernetes.default.svc":                                                false,
		"":                                                                      false,
		"https://" + strings.Repeat("a", maxIssuerLength):                       false,
	} {
		if err := checkIssuer(issuer); (err == nil) != valid {
			t.Errorf("checkIssuer(%q) = %v, want valid=%v", issuer, err, valid)
		}
	}
}

func TestKubernetesVerifierParse(t *testing.T) {
	a := newTestCluster(t, "cluster-a", "https://a.example.com")
	fetched := false
	v := &kubernetesVerifier{audience: testK8sAudience, maxTTL: time.Hour, now: time.Now,
		keys: newIssuerKeySets(func(context.Context, string) (*jose.JSONWebKeySet, error) {
			fetched = true
			return nil, errors.New("unexpected")
		})}

	u, err := v.parse(a.token(time.Now()).sign(t))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]interface{}{"kubernetes": map[string]interface{}{"issuer": a.issuer, "namespace": "payments", "service_account": "payments-sa"}}
	if got, _ := json.Marshal(u.precheckInput()); string(got) != mustJSON(t, want) {
		t.Errorf("precheck input = %s", got)
	}
	if fetched {
		t.Errorf("parse fetched keys")
	}

	for name, raw := range map[string]string{
		"garbage":       "not-a-jwt",
		"http issuer":   a.token(time.Now()).with("iss", "http://a.example.com").sign(t),
		"no issuer":     a.token(time.Now()).with("iss", nil).sign(t),
		"unsigned":      unsignedToken(a.token(time.Now()).claims),
		"issuer number": a.token(time.Now()).with("iss", 1).sign(t),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := v.parse(raw); !errors.Is(err, errInvalidToken) {
				t.Fatalf("error = %v, want errInvalidToken", err)
			}
		})
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func unsignedToken(claims map[string]any) string {
	header := `{"alg":"none","typ":"JWT"}`
	payload, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
}

func TestKubernetesVerifierVerify(t *testing.T) {
	captureLogs(t)
	a := newTestCluster(t, "cluster-a", "https://a.example.com")
	b := newTestCluster(t, "cluster-b", "https://b.example.com")
	v := newTestVerifier(t, a, b)
	now := time.Now()

	t.Run("pod bound token", func(t *testing.T) {
		id, err := parseAndVerify(v, a.token(now).sign(t))
		if err != nil {
			t.Fatal(err)
		}
		want := kubernetesIdentity{
			issuer: a.issuer, namespace: "payments", serviceAccount: "payments-sa",
			serviceAccountUID: "sa-uid", podName: "payments-7d9", podUID: "pod-uid", nodeName: "node-1",
			expiry: time.Unix(now.Add(10*time.Minute).Unix(), 0),
		}
		if *id != want {
			t.Errorf("identity = %+v, want %+v", *id, want)
		}
	})

	t.Run("token of the second cluster", func(t *testing.T) {
		id, err := parseAndVerify(v, b.token(now).sign(t))
		if err != nil {
			t.Fatal(err)
		}
		if id.issuer != b.issuer {
			t.Errorf("issuer = %s, want %s", id.issuer, b.issuer)
		}
	})

	t.Run("token without pod binding", func(t *testing.T) {
		tok := a.token(now)
		tok.claims["kubernetes.io"] = map[string]any{
			"namespace":      "payments",
			"serviceaccount": map[string]any{"name": "payments-sa", "uid": "sa-uid"},
		}
		id, err := parseAndVerify(v, tok.sign(t))
		if err != nil {
			t.Fatal(err)
		}
		if id.podName != "" || id.podUID != "" || id.nodeName != "" {
			t.Errorf("unexpected pod binding: %+v", id)
		}
	})

	t.Run("token without kid", func(t *testing.T) {
		tok := a.token(now)
		tok.kid = ""
		if _, err := parseAndVerify(v, tok.sign(t)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("issuer without keys", func(t *testing.T) {
		if _, err := parseAndVerify(v, a.token(now).with("iss", "https://evil.example.com").sign(t)); !errors.Is(err, errKeysUnavailable) {
			t.Fatalf("error = %v, want errKeysUnavailable", err)
		}
	})

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rejected := []struct {
		name  string
		token *saToken
	}{
		// a token claiming to be from cluster b, signed with a key of cluster a
		{"key of another cluster", func() *saToken { tok := a.token(now).with("iss", b.issuer); tok.kid = b.kid; return tok }()},
		{"unknown key", func() *saToken { tok := a.token(now); tok.key = other; return tok }()},
		{"unknown kid", func() *saToken { tok := a.token(now); tok.key, tok.kid = other, "unknown"; return tok }()},
		{"wrong audience", a.token(now).with("aud", []string{"other"})},
		{"api server audience", a.token(now).with("aud", []string{"https://kubernetes.default.svc.cluster.local"})},
		{"additional audience", a.token(now).with("aud", []string{testK8sAudience, "https://kubernetes.default.svc.cluster.local"})},
		{"no audience", a.token(now).with("aud", nil)},
		{"expired", a.token(now.Add(-20 * time.Minute))},
		{"not yet valid", a.token(now.Add(5 * time.Minute))},
		{"lifetime too long", a.token(now).with("exp", now.Add(2*time.Hour).Unix())},
		{"no exp", a.token(now).with("exp", nil)},
		{"no iat", a.token(now).with("iat", nil)},
		{"subject mismatch", a.token(now).with("sub", "system:serviceaccount:kube-system:admin")},
		{"not a service account token", a.token(now).with("kubernetes.io", nil)},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseAndVerify(v, tc.token.sign(t))
			if !errors.Is(err, errInvalidToken) {
				t.Fatalf("error = %v, want errInvalidToken", err)
			}
		})
	}

	t.Run("max token ttl", func(t *testing.T) {
		short := newTestVerifier(t, a)
		short.maxTTL = 5 * time.Minute
		if _, err := parseAndVerify(short, a.token(now).sign(t)); !errors.Is(err, errInvalidToken) {
			t.Fatalf("10m token accepted with max token TTL 5m: %v", err)
		}
	})
}

func TestIssuerKeySets(t *testing.T) {
	var fetches atomic.Int64
	sets := newIssuerKeySets(func(context.Context, string) (*jose.JSONWebKeySet, error) {
		fetches.Add(1)
		return nil, errors.New("down")
	})

	t.Run("cached per issuer", func(t *testing.T) {
		s1, err := sets.get("https://a.example.com")
		if err != nil {
			t.Fatal(err)
		}
		s2, _ := sets.get("https://a.example.com")
		if s1 != s2 {
			t.Errorf("key set not cached")
		}
	})

	t.Run("new issuers are rate limited", func(t *testing.T) {
		limited := newIssuerKeySets(sets.fetch)
		var err error
		for i := range newIssuerBurst + 1 {
			if _, err = limited.get(fmt.Sprintf("https://%d.example.com", i)); err != nil {
				break
			}
		}
		if !errors.Is(err, errKeysUnavailable) {
			t.Fatalf("error = %v, want errKeysUnavailable after %d new issuers", err, newIssuerBurst)
		}
		// known issuers are not limited
		if _, err := limited.get("https://0.example.com"); err != nil {
			t.Errorf("known issuer limited: %v", err)
		}
	})

	t.Run("least recently used issuers are evicted", func(t *testing.T) {
		lru := newIssuerKeySets(sets.fetch)
		lru.limiter = rate.NewLimiter(rate.Inf, 0)
		first, _ := lru.get("https://0.example.com")
		for i := 1; i <= maxIssuers; i++ {
			if _, err := lru.get(fmt.Sprintf("https://%d.example.com", i)); err != nil {
				t.Fatal(err)
			}
		}
		if lru.lru.Len() != maxIssuers {
			t.Errorf("%d issuers cached, want %d", lru.lru.Len(), maxIssuers)
		}
		if again, _ := lru.get("https://0.example.com"); again == first {
			t.Errorf("oldest issuer not evicted")
		}
	})

	if fetches.Load() != 0 {
		t.Errorf("get must not fetch, the first keys() call does")
	}
}

// jwksServer serves discovery and JWKS documents over TLS.
type jwksServer struct {
	*httptest.Server
	jwks    atomic.Pointer[jose.JSONWebKeySet]
	fail    atomic.Bool
	fetches atomic.Int64
	issuer  string
}

func newJWKSServer(t *testing.T) *jwksServer {
	t.Helper()
	s := &jwksServer{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": s.issuer, "jwks_uri": s.URL + "/openid/v1/jwks"})
		case "/openid/v1/jwks":
			s.fetches.Add(1)
			// like the Kubernetes API server
			if !strings.Contains(r.Header.Get("Accept"), "application/jwk-set+json") {
				http.Error(w, "not acceptable", http.StatusNotAcceptable)
				return
			}
			w.Header().Set("Content-Type", "application/jwk-set+json")
			if s.fail.Load() {
				http.Error(w, "down", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(s.jwks.Load())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	s.issuer = s.URL
	return s
}

func (s *jwksServer) caFile(t *testing.T) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "ca.crt")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestKubernetesVerifierDiscovery(t *testing.T) {
	captureLogs(t)
	discoveryAllowLoopback = true
	t.Cleanup(func() { discoveryAllowLoopback = false })

	srv := newJWKSServer(t)
	c := newTestCluster(t, "remote", srv.issuer)
	set := c.jwks()
	srv.jwks.Store(&set)

	newVerifier := func(t *testing.T, caFile string) *kubernetesVerifier {
		t.Helper()
		v, err := newKubernetesVerifier(kubernetesAuthSettings{enabled: true, audience: testK8sAudience, maxTokenTTL: time.Hour, caFile: caFile})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := newVerifier(t, srv.caFile(t))
	now := time.Now()
	for range 2 {
		if _, err := parseAndVerify(v, c.token(now).sign(t)); err != nil {
			t.Fatal(err)
		}
	}
	if n := srv.fetches.Load(); n != 1 {
		t.Errorf("JWKS fetched %d times, want 1 (cached)", n)
	}

	t.Run("untrusted TLS certificate", func(t *testing.T) {
		if _, err := parseAndVerify(newVerifier(t, ""), c.token(now).sign(t)); !errors.Is(err, errKeysUnavailable) {
			t.Fatalf("error = %v, want errKeysUnavailable", err)
		}
	})

	t.Run("loopback is refused", func(t *testing.T) {
		discoveryAllowLoopback = false
		defer func() { discoveryAllowLoopback = true }()
		_, err := parseAndVerify(newVerifier(t, srv.caFile(t)), c.token(now).sign(t))
		if !errors.Is(err, errKeysUnavailable) || !strings.Contains(err.Error(), "refusing to connect") {
			t.Fatalf("error = %v, want a refused connection", err)
		}
	})

	t.Run("discovery issuer mismatch", func(t *testing.T) {
		srv2 := newJWKSServer(t)
		srv2.issuer = "https://someone-else.example.com"
		srv2.jwks.Store(&set)
		c2 := newTestCluster(t, "remote2", srv2.URL)
		if _, err := parseAndVerify(newVerifier(t, srv2.caFile(t)), c2.token(now).sign(t)); !errors.Is(err, errKeysUnavailable) {
			t.Fatalf("error = %v, want errKeysUnavailable", err)
		}
	})
}

func TestBlockedIP(t *testing.T) {
	for ip, blocked := range map[string]bool{
		"169.254.169.254": true, // cloud metadata
		"fe80::1":         true,
		"127.0.0.1":       true,
		"::1":             true,
		"0.0.0.0":         true,
		"224.0.0.1":       true,
		"10.0.0.1":        false,
		"172.18.0.2":      false,
		"52.94.236.248":   false,
	} {
		if got := blockedIP(net.ParseIP(ip), false); got != blocked {
			t.Errorf("blockedIP(%s) = %v, want %v", ip, got, blocked)
		}
	}
	if blockedIP(net.ParseIP("127.0.0.1"), true) {
		t.Errorf("loopback blocked although allowed")
	}
}

// testClock is a clock safe for use by the refresh goroutines.
type testClock struct{ ns atomic.Int64 }

func newTestClock() *testClock {
	c := &testClock{}
	c.ns.Store(time.Now().UnixNano())
	return c
}
func (c *testClock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *testClock) add(d time.Duration) { c.ns.Add(int64(d)) }

func TestRemoteKeySetRefresh(t *testing.T) {
	captureLogs(t)
	key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	setOf := func(keys map[string]*ecdsa.PrivateKey) *jose.JSONWebKeySet {
		set := &jose.JSONWebKeySet{}
		for kid, k := range keys {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid, Algorithm: string(jose.ES256)})
		}
		return set
	}

	var current atomic.Pointer[jose.JSONWebKeySet]
	var fetchErr atomic.Pointer[error]
	var fetches atomic.Int64
	current.Store(setOf(map[string]*ecdsa.PrivateKey{"k1": key1}))
	clock := newTestClock()
	s := newRemoteKeySet("c", func(context.Context) (*jose.JSONWebKeySet, error) {
		fetches.Add(1)
		if e := fetchErr.Load(); e != nil {
			return nil, *e
		}
		return current.Load(), nil
	})
	s.now = clock.now
	ctx := context.Background()

	if keys, err := s.keys(ctx, "k1"); err != nil || len(keys) != 1 {
		t.Fatalf("keys(k1) = %v, %v", keys, err)
	}

	// the cluster rotated its key: an unknown kid triggers a refresh
	current.Store(setOf(map[string]*ecdsa.PrivateKey{"k1": key1, "k2": key2}))
	clock.add(jwksMinRefreshInterval)
	if keys, err := s.keys(ctx, "k2"); err != nil || len(keys) != 1 {
		t.Fatalf("keys(k2) after rotation = %v, %v", keys, err)
	}
	if fetches.Load() != 2 {
		t.Errorf("fetches = %d, want 2", fetches.Load())
	}

	// unknown kids don't trigger more than one refresh per interval
	for range 5 {
		if keys, _ := s.keys(ctx, "k3"); len(keys) != 0 {
			t.Fatalf("unexpected keys for unknown kid")
		}
	}
	if fetches.Load() != 2 {
		t.Errorf("fetches = %d, want 2 (rate limited)", fetches.Load())
	}

	// a failed refresh keeps the previous keys
	err := errors.New("down")
	fetchErr.Store(&err)
	clock.add(jwksMaxAge)
	if keys, err := s.keys(ctx, "k2"); err != nil || len(keys) != 1 {
		t.Fatalf("keys(k2) with failing refresh = %v, %v", keys, err)
	}
	s.waitRefresh()
	if fetches.Load() != 3 {
		t.Errorf("fetches = %d, want 3 (stale keys are refreshed)", fetches.Load())
	}

	// a key removed by the cluster is no longer accepted after the next refresh
	fetchErr.Store(nil)
	current.Store(setOf(map[string]*ecdsa.PrivateKey{"k2": key2}))
	clock.add(jwksMaxAge)
	_, _ = s.keys(ctx, "k1") // stale keys are used while the refresh runs
	s.waitRefresh()
	if keys, _ := s.keys(ctx, "k1"); len(keys) != 0 {
		t.Errorf("removed key k1 still accepted")
	}

	t.Run("never fetched", func(t *testing.T) {
		s := newRemoteKeySet("c", func(context.Context) (*jose.JSONWebKeySet, error) { return nil, errors.New("down") })
		if _, err := s.keys(ctx, "k1"); !errors.Is(err, errKeysUnavailable) {
			t.Fatalf("error = %v, want errKeysUnavailable", err)
		}
	})
}

// TestRemoteKeySetRefreshDoesNotBlockCachedKeys checks that a slow refresh, e.g.
// triggered by a token with an unknown kid during an outage of the issuer, doesn't
// delay logins whose keys are cached, and that waiters share one fetch.
func TestRemoteKeySetRefreshDoesNotBlockCachedKeys(t *testing.T) {
	captureLogs(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256)}}}
	release := make(chan struct{})
	var fetches atomic.Int64
	s := newRemoteKeySet("c", func(context.Context) (*jose.JSONWebKeySet, error) {
		if fetches.Add(1) > 1 {
			<-release
		}
		return set, nil
	})
	clock := newTestClock()
	s.now = clock.now
	if _, err := s.keys(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
	clock.add(jwksMinRefreshInterval)

	// unknown kids: wait for the (blocked) refresh
	waiting := make(chan error, 3)
	for range 3 {
		go func() {
			_, err := s.keys(context.Background(), "unknown")
			waiting <- err
		}()
	}
	// a cancelled caller stops waiting
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.keys(cancelled, "unknown"); !errors.Is(err, errKeysUnavailable) {
		t.Errorf("cancelled wait: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if keys, err := s.keys(context.Background(), "k1"); err != nil || len(keys) != 1 {
			t.Errorf("keys(k1) = %v, %v", keys, err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cached key lookup blocked by a running refresh")
	}

	close(release)
	for range 3 {
		if err := <-waiting; err != nil {
			t.Errorf("waiter: %v", err)
		}
	}
	if n := fetches.Load(); n != 2 {
		t.Errorf("fetches = %d, want 2 (one shared refresh)", n)
	}
}

func TestKubernetesIdentityToIdentity(t *testing.T) {
	expiry := time.Now().Add(5 * time.Minute)
	issuer := "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE"
	id := (&kubernetesIdentity{
		issuer: issuer, namespace: "payments", serviceAccount: "payments-sa",
		serviceAccountUID: "sa-uid", podName: "pod", podUID: "pod-uid", nodeName: "node", expiry: expiry,
	}).toIdentity()
	if id.method != "kubernetes" || id.subject != issuer+"#system:serviceaccount:payments:payments-sa" || !id.notAfter.Equal(expiry) {
		t.Errorf("unexpected identity: %+v", id)
	}
	claims := id.claims["kubernetes"].(map[string]interface{})
	if claims["issuer"] != issuer || claims["pod_name"] != "pod" || claims["service_account_uid"] != "sa-uid" {
		t.Errorf("unexpected claims: %v", claims)
	}
	if _, ok := claims["node_name"]; ok {
		t.Errorf("node name must not end up in the token: %v", claims)
	}
	input := id.policyInput["kubernetes"].(map[string]interface{})
	if input["issuer"] != issuer || input["node_name"] != "node" || input["namespace"] != "payments" {
		t.Errorf("unexpected policy input: %v", input)
	}

	unbound := (&kubernetesIdentity{issuer: issuer, namespace: "n", serviceAccount: "s"}).toIdentity()
	if _, ok := unbound.claims["kubernetes"].(map[string]interface{})["pod_name"]; ok {
		t.Errorf("empty pod name must be omitted")
	}
}
