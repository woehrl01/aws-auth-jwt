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

func (c *testCluster) config(t *testing.T) kubernetesClusterConfig {
	return kubernetesClusterConfig{Name: c.name, Issuer: c.issuer, JWKS: c.jwksJSON(t)}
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

func newTestVerifier(t *testing.T, clusters ...*testCluster) *kubernetesVerifier {
	t.Helper()
	cfg := &kubernetesAuthConfig{Audience: testK8sAudience}
	for _, c := range clusters {
		cfg.Clusters = append(cfg.Clusters, c.config(t))
	}
	v, err := newKubernetesVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestKubernetesVerifierConfig(t *testing.T) {
	a := newTestCluster(t, "a", "https://a.example.com")
	b := newTestCluster(t, "b", "https://b.example.com")
	jwksA := a.jwksJSON(t)
	jwksAString, _ := json.Marshal(string(jwksA))
	privateJWKS, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: a.key, KeyID: "private"}}})

	cases := []struct {
		name    string
		cfg     kubernetesAuthConfig
		wantErr string
	}{
		{"valid", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{a.config(t), b.config(t)}}, ""},
		{"jwks as string", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "x", JWKS: jwksAString}}}, ""},
		{"discovery", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "https://a.example.com"}}}, ""},
		{"jwks url", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "a", JWKSURL: "https://a.example.com/keys"}}}, ""},
		{"no audience", kubernetesAuthConfig{Clusters: []kubernetesClusterConfig{a.config(t)}}, "audience is required"},
		{"api server audience", kubernetesAuthConfig{Audience: "https://kubernetes.default.svc.cluster.local", Clusters: []kubernetesClusterConfig{a.config(t)}}, "API server audience"},
		{"audience is issuer", kubernetesAuthConfig{Audience: a.issuer, Clusters: []kubernetesClusterConfig{a.config(t)}}, "is the cluster's issuer"},
		{"no clusters", kubernetesAuthConfig{Audience: testK8sAudience}, "at least one cluster"},
		{"invalid ttl", kubernetesAuthConfig{Audience: testK8sAudience, MaxTokenTTL: "-1m", Clusters: []kubernetesClusterConfig{a.config(t)}}, "maxTokenTTL"},
		{"invalid name", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "prod:eu", Issuer: "x", JWKS: jwksA}}}, "DNS label"},
		{"duplicate name", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{a.config(t), {Name: "a", Issuer: "other", JWKS: jwksA}}}, "duplicate name"},
		{"duplicate issuer", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{a.config(t), {Name: "b", Issuer: a.issuer, JWKS: jwksA}}}, "unique service account issuer"},
		{"no issuer", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", JWKS: jwksA}}}, "issuer is required"},
		{"two key sources", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "x", JWKS: jwksA, JWKSURL: "https://x/keys"}}}, "only one of"},
		{"discovery needs https", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "http://a.example.com"}}}, "not an https URL"},
		{"jwks url needs https", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "a", JWKSURL: "http://a.example.com/keys"}}}, "not an https URL"},
		{"invalid jwks", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "x", JWKS: json.RawMessage(`{"keys": []}`)}}}, "no keys"},
		{"private key in jwks", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "x", JWKS: privateJWKS}}}, "not a valid public key"},
		{"in cluster outside kubernetes", kubernetesAuthConfig{Audience: testK8sAudience, Clusters: []kubernetesClusterConfig{{Name: "a", Issuer: "x", InCluster: true}}}, "requires running inside Kubernetes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "in cluster outside kubernetes" && os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
				t.Skip("running inside Kubernetes")
			}
			_, err := newKubernetesVerifier(&tc.cfg)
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

func TestLoadKubernetesAuthConfig(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte(`
audience: aws-auth-jwt
maxTokenTTL: 15m
clusters:
  - name: prod-eu
    issuer: https://oidc.eks.eu-central-1.amazonaws.com/id/ABC
  - name: onprem
    issuer: https://k8s.onprem.example.com
    jwks: |
      {"keys": []}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadKubernetesAuthConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audience != "aws-auth-jwt" || cfg.MaxTokenTTL != "15m" || len(cfg.Clusters) != 2 || cfg.Clusters[1].Name != "onprem" || len(cfg.Clusters[1].JWKS) == 0 {
		t.Errorf("unexpected config: %+v", cfg)
	}

	if err := os.WriteFile(file, []byte("audience: a\nclustres: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKubernetesAuthConfig(file); err == nil {
		t.Errorf("unknown fields must be rejected")
	}
}

func TestKubernetesVerifierVerify(t *testing.T) {
	a := newTestCluster(t, "cluster-a", "https://a.example.com")
	b := newTestCluster(t, "cluster-b", "https://b.example.com")
	v := newTestVerifier(t, a, b)
	now := time.Now()

	t.Run("pod bound token", func(t *testing.T) {
		id, err := v.verify(context.Background(), a.token(now).sign(t))
		if err != nil {
			t.Fatal(err)
		}
		want := kubernetesIdentity{
			cluster: "cluster-a", issuer: a.issuer, namespace: "payments", serviceAccount: "payments-sa",
			serviceAccountUID: "sa-uid", podName: "payments-7d9", podUID: "pod-uid", nodeName: "node-1",
			expiry: time.Unix(now.Add(10*time.Minute).Unix(), 0),
		}
		if *id != want {
			t.Errorf("identity = %+v, want %+v", *id, want)
		}
	})

	t.Run("token of the second cluster", func(t *testing.T) {
		id, err := v.verify(context.Background(), b.token(now).sign(t))
		if err != nil {
			t.Fatal(err)
		}
		if id.cluster != "cluster-b" {
			t.Errorf("cluster = %s, want cluster-b", id.cluster)
		}
	})

	t.Run("token without pod binding", func(t *testing.T) {
		tok := a.token(now)
		tok.claims["kubernetes.io"] = map[string]any{
			"namespace":      "payments",
			"serviceaccount": map[string]any{"name": "payments-sa", "uid": "sa-uid"},
		}
		id, err := v.verify(context.Background(), tok.sign(t))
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
		if _, err := v.verify(context.Background(), tok.sign(t)); err != nil {
			t.Fatal(err)
		}
	})

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rejected := []struct {
		name  string
		token *saToken
	}{
		{"untrusted issuer", a.token(now).with("iss", "https://evil.example.com")},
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
			_, err := v.verify(context.Background(), tc.token.sign(t))
			if !errors.Is(err, errInvalidToken) {
				t.Fatalf("error = %v, want errInvalidToken", err)
			}
		})
	}

	t.Run("unsigned token", func(t *testing.T) {
		header := `{"alg":"none","typ":"JWT"}`
		payload, _ := json.Marshal(a.token(now).claims)
		raw := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
		if _, err := v.verify(context.Background(), raw); !errors.Is(err, errInvalidToken) {
			t.Fatalf("error = %v, want errInvalidToken", err)
		}
	})

	t.Run("garbage", func(t *testing.T) {
		if _, err := v.verify(context.Background(), "not-a-jwt"); !errors.Is(err, errInvalidToken) {
			t.Fatalf("error = %v, want errInvalidToken", err)
		}
	})

	t.Run("max token ttl", func(t *testing.T) {
		cfg := &kubernetesAuthConfig{Audience: testK8sAudience, MaxTokenTTL: "5m", Clusters: []kubernetesClusterConfig{a.config(t)}}
		short, err := newKubernetesVerifier(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := short.verify(context.Background(), a.token(now).sign(t)); !errors.Is(err, errInvalidToken) {
			t.Fatalf("10m token accepted with maxTokenTTL 5m: %v", err)
		}
	})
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
	srv := newJWKSServer(t)
	c := newTestCluster(t, "remote", srv.issuer)
	set := c.jwks()
	srv.jwks.Store(&set)

	v, err := newKubernetesVerifier(&kubernetesAuthConfig{
		Audience: testK8sAudience,
		Clusters: []kubernetesClusterConfig{{Name: "remote", Issuer: srv.issuer, CAFile: srv.caFile(t)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := v.verify(context.Background(), c.token(now).sign(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.verify(context.Background(), c.token(now).sign(t)); err != nil {
		t.Fatal(err)
	}
	if n := srv.fetches.Load(); n != 1 {
		t.Errorf("JWKS fetched %d times, want 1 (cached)", n)
	}

	t.Run("untrusted TLS certificate", func(t *testing.T) {
		v, err := newKubernetesVerifier(&kubernetesAuthConfig{
			Audience: testK8sAudience,
			Clusters: []kubernetesClusterConfig{{Name: "remote", Issuer: srv.issuer}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.verify(context.Background(), c.token(now).sign(t)); !errors.Is(err, errKeysUnavailable) {
			t.Fatalf("error = %v, want errKeysUnavailable", err)
		}
	})

	t.Run("discovery issuer mismatch", func(t *testing.T) {
		srv2 := newJWKSServer(t)
		srv2.issuer = "https://someone-else.example.com"
		srv2.jwks.Store(&set)
		c2 := newTestCluster(t, "remote2", srv2.URL)
		v, err := newKubernetesVerifier(&kubernetesAuthConfig{
			Audience: testK8sAudience,
			Clusters: []kubernetesClusterConfig{{Name: "remote2", Issuer: srv2.URL, CAFile: srv2.caFile(t)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.verify(context.Background(), c2.token(now).sign(t)); !errors.Is(err, errKeysUnavailable) {
			t.Fatalf("error = %v, want errKeysUnavailable", err)
		}
	})
}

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
	clock := time.Now()
	s := newRemoteKeySet("c", func(context.Context) (*jose.JSONWebKeySet, error) {
		fetches.Add(1)
		if e := fetchErr.Load(); e != nil {
			return nil, *e
		}
		return current.Load(), nil
	})
	s.now = func() time.Time { return clock }
	ctx := context.Background()

	if keys, err := s.keys(ctx, "k1"); err != nil || len(keys) != 1 {
		t.Fatalf("keys(k1) = %v, %v", keys, err)
	}

	// the cluster rotated its key: an unknown kid triggers a refresh
	current.Store(setOf(map[string]*ecdsa.PrivateKey{"k1": key1, "k2": key2}))
	clock = clock.Add(jwksMinRefreshInterval)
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
	clock = clock.Add(jwksMaxAge)
	if keys, err := s.keys(ctx, "k2"); err != nil || len(keys) != 1 {
		t.Fatalf("keys(k2) with failing refresh = %v, %v", keys, err)
	}

	// a key removed by the cluster is no longer accepted after the next refresh
	fetchErr.Store(nil)
	current.Store(setOf(map[string]*ecdsa.PrivateKey{"k2": key2}))
	clock = clock.Add(jwksMaxAge)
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

func TestKubernetesIdentityToIdentity(t *testing.T) {
	expiry := time.Now().Add(5 * time.Minute)
	id := (&kubernetesIdentity{
		cluster: "prod-eu", issuer: "https://a", namespace: "payments", serviceAccount: "payments-sa",
		serviceAccountUID: "sa-uid", podName: "pod", podUID: "pod-uid", nodeName: "node", expiry: expiry,
	}).toIdentity()
	if id.method != "kubernetes" || id.subject != "k8s:prod-eu:payments:payments-sa" || !id.notAfter.Equal(expiry) {
		t.Errorf("unexpected identity: %+v", id)
	}
	claims := id.claims["kubernetes"].(map[string]interface{})
	if claims["cluster"] != "prod-eu" || claims["pod_name"] != "pod" || claims["service_account_uid"] != "sa-uid" {
		t.Errorf("unexpected claims: %v", claims)
	}
	if _, ok := claims["node_name"]; ok {
		t.Errorf("node name must not end up in the token: %v", claims)
	}
	input := id.policyInput["kubernetes"].(map[string]interface{})
	if input["issuer"] != "https://a" || input["node_name"] != "node" || input["namespace"] != "payments" {
		t.Errorf("unexpected policy input: %v", input)
	}

	unbound := (&kubernetesIdentity{cluster: "c", namespace: "n", serviceAccount: "s"}).toIdentity()
	if _, ok := unbound.claims["kubernetes"].(map[string]interface{})["pod_name"]; ok {
		t.Errorf("empty pod name must be omitted")
	}
}
