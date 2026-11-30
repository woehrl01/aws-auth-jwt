package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"
)

// Kubernetes login: a workload in any trusted cluster exchanges a projected service
// account token, bound to this service's audience, for a token issued by this server.
// Service account tokens are verified offline against the JWKS of the cluster that
// issued them, so the server needs no credentials for, and no connection to, the API
// servers of remote clusters.

const authMethodKubernetes = "kubernetes"

var kubernetesJWKSRefreshTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "aws_auth_jwt_kubernetes_jwks_refresh_total",
	Help: "The total number of JWKS refreshes of trusted Kubernetes clusters",
}, []string{"cluster", "result"})

const (
	defaultMaxTokenTTL = 1 * time.Hour
	// jwksMaxAge is how long fetched cluster keys are used without refreshing them.
	jwksMaxAge = 1 * time.Hour
	// jwksMinRefreshInterval rate limits refreshes, which are also triggered by tokens
	// with an unknown key id, i.e. by clients.
	jwksMinRefreshInterval = 10 * time.Second
	jwksFetchTimeout       = 10 * time.Second
	// tokenLeeway is the allowed clock skew between this server and the clusters.
	tokenLeeway = 1 * time.Minute
	// maxJWKSBytes caps discovery and JWKS responses.
	maxJWKSBytes = 1 << 20
)

// tokenAlgorithms are the signature algorithms Kubernetes signs service account tokens with.
var tokenAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512}

// clusterNamePattern is a DNS-1123 label, so a cluster name never contains ":", the
// separator of the subject.
var clusterNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// apiServerAudiences are default audiences of Kubernetes API servers. A token for one
// of them grants access to the cluster API and must never be sent to this service.
var apiServerAudiences = []string{"https://kubernetes.default.svc", "https://kubernetes.default.svc.cluster.local", "kubernetes", "api"}

var (
	// errInvalidToken wraps every rejection caused by the presented token.
	errInvalidToken = errors.New("invalid service account token")
	// errKeysUnavailable means the keys of the token's cluster could not be fetched.
	errKeysUnavailable = errors.New("keys of the cluster are unavailable")
)

// kubernetesAuthConfig is the content of KUBERNETES_AUTH_CONFIG_FILE.
type kubernetesAuthConfig struct {
	// Audience the presented service account tokens must be issued for, and only for.
	Audience string `json:"audience"`
	// MaxTokenTTL is the longest accepted lifetime (exp - iat) of a presented token.
	MaxTokenTTL string                    `json:"maxTokenTTL,omitempty"`
	Clusters    []kubernetesClusterConfig `json:"clusters"`
}

type kubernetesClusterConfig struct {
	// Name identifies the cluster in the policy input and the issued token.
	Name string `json:"name"`
	// Issuer is the service account issuer of the cluster (the iss claim of its tokens).
	Issuer string `json:"issuer"`
	// Exactly one of the following key sources may be set. Without any, the JWKS is
	// discovered via <issuer>/.well-known/openid-configuration.

	// JWKSURL is fetched instead of using discovery.
	JWKSURL string `json:"jwksURL,omitempty"`
	// JWKS is a static key set, as JSON object or string.
	JWKS json.RawMessage `json:"jwks,omitempty"`
	// InCluster fetches the JWKS from the API server of the cluster the server runs
	// in, authenticated with its own service account.
	InCluster bool `json:"inCluster,omitempty"`

	// CAFile is a PEM bundle trusted in addition to the system roots when fetching
	// discovery and JWKS documents.
	CAFile string `json:"caFile,omitempty"`
}

func loadKubernetesAuthConfig(file string) (*kubernetesAuthConfig, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var cfg kubernetesAuthConfig
	if err := yaml.UnmarshalStrict(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	return &cfg, nil
}

type kubernetesVerifier struct {
	audience string
	maxTTL   time.Duration
	// clusters by issuer
	clusters map[string]*trustedCluster
	now      func() time.Time
}

type trustedCluster struct {
	name   string
	issuer string
	keys   keySet
}

type keySet interface {
	// keys returns the verification keys with the key id, or all keys if kid is empty.
	keys(ctx context.Context, kid string) ([]jose.JSONWebKey, error)
}

func newKubernetesVerifier(cfg *kubernetesAuthConfig) (*kubernetesVerifier, error) {
	v := &kubernetesVerifier{
		audience: cfg.Audience,
		maxTTL:   defaultMaxTokenTTL,
		clusters: map[string]*trustedCluster{},
		now:      time.Now,
	}
	if v.audience == "" {
		return nil, errors.New("audience is required")
	}
	if cfg.MaxTokenTTL != "" {
		d, err := time.ParseDuration(cfg.MaxTokenTTL)
		if err != nil {
			return nil, fmt.Errorf("invalid maxTokenTTL: %w", err)
		}
		if d <= 0 {
			return nil, errors.New("maxTokenTTL must be positive")
		}
		v.maxTTL = d
	}
	if len(cfg.Clusters) == 0 {
		return nil, errors.New("at least one cluster is required")
	}
	if slices.Contains(apiServerAudiences, v.audience) {
		return nil, fmt.Errorf("audience %q is an API server audience, use a dedicated audience such as \"aws-auth-jwt\"", v.audience)
	}

	names := map[string]bool{}
	for i, c := range cfg.Clusters {
		if !clusterNamePattern.MatchString(c.Name) {
			return nil, fmt.Errorf("clusters[%d]: name %q must be a lowercase DNS label", i, c.Name)
		}
		if names[c.Name] {
			return nil, fmt.Errorf("clusters[%d]: duplicate name %q", i, c.Name)
		}
		names[c.Name] = true
		if c.Issuer == "" {
			return nil, fmt.Errorf("cluster %s: issuer is required", c.Name)
		}
		// Tokens are attributed to a cluster by their issuer. Clusters sharing an issuer
		// (e.g. the kubeadm default) can't be told apart and must be given unique ones.
		if other, ok := v.clusters[c.Issuer]; ok {
			return nil, fmt.Errorf("cluster %s: issuer %q is also used by cluster %s, every cluster needs a unique service account issuer", c.Name, c.Issuer, other.name)
		}
		// the API server audience defaults to the issuer
		if c.Issuer == v.audience {
			return nil, fmt.Errorf("cluster %s: audience %q is the cluster's issuer, i.e. an API server audience, use a dedicated audience such as \"aws-auth-jwt\"", c.Name, v.audience)
		}
		keys, err := newKeySet(c)
		if err != nil {
			return nil, fmt.Errorf("cluster %s: %w", c.Name, err)
		}
		v.clusters[c.Issuer] = &trustedCluster{name: c.Name, issuer: c.Issuer, keys: keys}
	}
	return v, nil
}

func newKeySet(c kubernetesClusterConfig) (keySet, error) {
	sources := 0
	for _, set := range []bool{len(c.JWKS) > 0, c.JWKSURL != "", c.InCluster} {
		if set {
			sources++
		}
	}
	if sources > 1 {
		return nil, errors.New("only one of jwks, jwksURL and inCluster may be set")
	}

	if len(c.JWKS) > 0 {
		if c.CAFile != "" {
			return nil, errors.New("caFile can't be used with a static jwks")
		}
		set, err := parseStaticJWKS(c.JWKS)
		if err != nil {
			return nil, fmt.Errorf("invalid jwks: %w", err)
		}
		return &staticKeySet{set: set}, nil
	}

	if c.InCluster {
		if c.CAFile != "" {
			return nil, errors.New("caFile can't be used with inCluster")
		}
		config, err := rest.InClusterConfig()
		if err != nil {
			return nil, fmt.Errorf("inCluster requires running inside Kubernetes: %w", err)
		}
		client, err := rest.HTTPClientFor(config)
		if err != nil {
			return nil, err
		}
		jwksURL := strings.TrimRight(config.Host, "/") + "/openid/v1/jwks"
		return newRemoteKeySet(c.Name, func(ctx context.Context) (*jose.JSONWebKeySet, error) {
			return fetchJWKS(ctx, client, jwksURL)
		}), nil
	}

	client, err := httpClientWithCA(c.CAFile)
	if err != nil {
		return nil, err
	}
	if c.JWKSURL != "" {
		if err := requireHTTPS(c.JWKSURL); err != nil {
			return nil, fmt.Errorf("jwksURL: %w", err)
		}
		return newRemoteKeySet(c.Name, func(ctx context.Context) (*jose.JSONWebKeySet, error) {
			return fetchJWKS(ctx, client, c.JWKSURL)
		}), nil
	}
	if err := requireHTTPS(c.Issuer); err != nil {
		return nil, fmt.Errorf("issuer can't be used for discovery, set jwks or jwksURL: %w", err)
	}
	issuer := c.Issuer
	return newRemoteKeySet(c.Name, func(ctx context.Context) (*jose.JSONWebKeySet, error) {
		return discoverJWKS(ctx, client, issuer)
	}), nil
}

func requireHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%q is not an https URL", raw)
	}
	return nil
}

func httpClientWithCA(caFile string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("caFile: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("caFile %s contains no certificate", caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: transport,
		// a redirect must not downgrade to plain http
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("refusing redirect to a non-https URL")
			}
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}, nil
}

func parseStaticJWKS(raw json.RawMessage) (*jose.JSONWebKeySet, error) {
	// accept the key set as JSON object or as string containing it
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		raw = json.RawMessage(s)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	if err := checkKeySet(&set); err != nil {
		return nil, err
	}
	return &set, nil
}

// checkKeySet rejects empty key sets and key sets with private or invalid keys.
func checkKeySet(set *jose.JSONWebKeySet) error {
	if len(set.Keys) == 0 {
		return errors.New("key set contains no keys")
	}
	for _, k := range set.Keys {
		if !k.Valid() || !k.IsPublic() {
			return fmt.Errorf("key %q is not a valid public key", k.KeyID)
		}
	}
	return nil
}

// signingKeys returns the keys with the key id (all keys if kid is empty) usable
// for signature verification.
func signingKeys(set *jose.JSONWebKeySet, kid string) []jose.JSONWebKey {
	candidates := set.Keys
	if kid != "" {
		candidates = set.Key(kid)
	}
	var keys []jose.JSONWebKey
	for _, k := range candidates {
		if k.Use == "" || k.Use == "sig" {
			keys = append(keys, k)
		}
	}
	return keys
}

type staticKeySet struct {
	set *jose.JSONWebKeySet
}

func (s *staticKeySet) keys(_ context.Context, kid string) ([]jose.JSONWebKey, error) {
	return signingKeys(s.set, kid), nil
}

// remoteKeySet caches a fetched JWKS. It is refreshed when it is older than
// jwksMaxAge or a token has an unknown key id, at most every jwksMinRefreshInterval.
// If a refresh fails, the previously fetched keys are used.
type remoteKeySet struct {
	cluster string
	fetch   func(ctx context.Context) (*jose.JSONWebKeySet, error)
	now     func() time.Time

	mu          sync.Mutex
	set         *jose.JSONWebKeySet
	fetchedAt   time.Time
	lastAttempt time.Time
	lastErr     error
}

func newRemoteKeySet(cluster string, fetch func(ctx context.Context) (*jose.JSONWebKeySet, error)) *remoteKeySet {
	return &remoteKeySet{cluster: cluster, fetch: fetch, now: time.Now}
}

func (s *remoteKeySet) keys(ctx context.Context, kid string) ([]jose.JSONWebKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	if s.set != nil && now.Sub(s.fetchedAt) < jwksMaxAge {
		if keys := signingKeys(s.set, kid); len(keys) > 0 {
			return keys, nil
		}
	}
	if s.lastAttempt.IsZero() || now.Sub(s.lastAttempt) >= jwksMinRefreshInterval {
		s.refresh(ctx, now)
	}
	if s.set == nil {
		return nil, fmt.Errorf("%w: %v", errKeysUnavailable, s.lastErr)
	}
	return signingKeys(s.set, kid), nil
}

func (s *remoteKeySet) refresh(ctx context.Context, now time.Time) {
	s.lastAttempt = now
	// not bound to the client's request: a cancelled login must not fail the refresh
	// for every other login waiting for it
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jwksFetchTimeout)
	defer cancel()
	set, err := s.fetch(ctx)
	if err == nil {
		err = checkKeySet(set)
	}
	if err != nil {
		s.lastErr = err
		kubernetesJWKSRefreshTotal.WithLabelValues(s.cluster, "error").Inc()
		log.WithField("cluster", s.cluster).Errorf("Could not refresh the cluster's service account keys: %s", err)
		return
	}
	s.set, s.fetchedAt, s.lastErr = set, now, nil
	kubernetesJWKSRefreshTotal.WithLabelValues(s.cluster, "success").Inc()
	log.WithField("cluster", s.cluster).Debugf("Refreshed service account keys, %d keys", len(set.Keys))
}

func discoverJWKS(ctx context.Context, client *http.Client, issuer string) (*jose.JSONWebKeySet, error) {
	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getJSON(ctx, client, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", &discovery); err != nil {
		return nil, err
	}
	if discovery.Issuer != issuer {
		return nil, fmt.Errorf("discovery document is for issuer %q", discovery.Issuer)
	}
	if err := requireHTTPS(discovery.JWKSURI); err != nil {
		return nil, fmt.Errorf("discovery document: jwks_uri: %w", err)
	}
	return fetchJWKS(ctx, client, discovery.JWKSURI)
}

func fetchJWKS(ctx context.Context, client *http.Client, url string) (*jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	if err := getJSON(ctx, client, url, &set); err != nil {
		return nil, err
	}
	return &set, nil
}

func getJSON(ctx context.Context, client *http.Client, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	// the API server serves its JWKS only as application/jwk-set+json
	req.Header.Set("Accept", "application/json, application/jwk-set+json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	if len(body) > maxJWKSBytes {
		return fmt.Errorf("GET %s: response too large", url)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	return nil
}

// kubernetesIdentity is the verified identity of a service account token.
type kubernetesIdentity struct {
	cluster           string
	issuer            string
	namespace         string
	serviceAccount    string
	serviceAccountUID string
	podName           string
	podUID            string
	nodeName          string
	expiry            time.Time
}

type serviceAccountClaims struct {
	Kubernetes struct {
		Namespace      string `json:"namespace"`
		ServiceAccount struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"serviceaccount"`
		Pod *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"pod"`
		Node *struct {
			Name string `json:"name"`
		} `json:"node"`
	} `json:"kubernetes.io"`
}

func invalidToken(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errInvalidToken, fmt.Sprintf(format, args...))
}

// verify verifies a service account token of a trusted cluster. Errors wrap
// errInvalidToken or errKeysUnavailable.
func (v *kubernetesVerifier) verify(ctx context.Context, raw string) (*kubernetesIdentity, error) {
	token, err := josejwt.ParseSigned(raw, tokenAlgorithms)
	if err != nil {
		return nil, invalidToken("%s", err)
	}
	if len(token.Headers) != 1 {
		return nil, invalidToken("unexpected number of signatures")
	}

	// the issuer only selects the keys, the claims are verified below
	var unverified josejwt.Claims
	if err := token.UnsafeClaimsWithoutVerification(&unverified); err != nil {
		return nil, invalidToken("%s", err)
	}
	cluster, ok := v.clusters[unverified.Issuer]
	if !ok {
		return nil, invalidToken("issuer %q is not trusted", unverified.Issuer)
	}

	keys, err := cluster.keys.keys(ctx, token.Headers[0].KeyID)
	if err != nil {
		return nil, err
	}
	var claims josejwt.Claims
	var private serviceAccountClaims
	verified := false
	for _, key := range keys {
		if token.Claims(key.Key, &claims, &private) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, invalidToken("signature not valid for any key of cluster %s (kid %q)", cluster.name, token.Headers[0].KeyID)
	}

	now := v.now()
	if err := claims.ValidateWithLeeway(josejwt.Expected{Issuer: cluster.issuer, Time: now}, tokenLeeway); err != nil {
		return nil, invalidToken("%s", err)
	}
	// Only accept tokens issued for this service and nothing else: a token that is
	// also valid for the API server or another service must not be sent here.
	if len(claims.Audience) != 1 || claims.Audience[0] != v.audience {
		return nil, invalidToken("audience must be exactly [%q], got %q", v.audience, []string(claims.Audience))
	}
	if claims.Expiry == nil || claims.IssuedAt == nil {
		return nil, invalidToken("exp and iat are required")
	}
	expiry := claims.Expiry.Time()
	if ttl := expiry.Sub(claims.IssuedAt.Time()); ttl > v.maxTTL {
		return nil, invalidToken("lifetime %s exceeds the maximum of %s, request a shorter expirationSeconds", ttl, v.maxTTL)
	}

	k8s := private.Kubernetes
	if k8s.Namespace == "" || k8s.ServiceAccount.Name == "" {
		return nil, invalidToken("not a service account token")
	}
	if want := "system:serviceaccount:" + k8s.Namespace + ":" + k8s.ServiceAccount.Name; claims.Subject != want {
		return nil, invalidToken("subject %q does not match the service account %q", claims.Subject, want)
	}

	id := &kubernetesIdentity{
		cluster:           cluster.name,
		issuer:            cluster.issuer,
		namespace:         k8s.Namespace,
		serviceAccount:    k8s.ServiceAccount.Name,
		serviceAccountUID: k8s.ServiceAccount.UID,
		expiry:            expiry,
	}
	if k8s.Pod != nil {
		id.podName, id.podUID = k8s.Pod.Name, k8s.Pod.UID
	}
	if k8s.Node != nil {
		id.nodeName = k8s.Node.Name
	}
	return id, nil
}

// toIdentity maps the service account to the identity a token is issued for. The
// subject contains the cluster name, as namespaces and service accounts of different
// clusters may have the same names.
func (k *kubernetesIdentity) toIdentity() *identity {
	tokenClaims := map[string]interface{}{
		"cluster":         k.cluster,
		"namespace":       k.namespace,
		"service_account": k.serviceAccount,
	}
	policyInput := map[string]interface{}{
		"cluster":         k.cluster,
		"issuer":          k.issuer,
		"namespace":       k.namespace,
		"service_account": k.serviceAccount,
	}
	for name, value := range map[string]string{
		"service_account_uid": k.serviceAccountUID,
		"pod_name":            k.podName,
		"pod_uid":             k.podUID,
	} {
		if value != "" {
			tokenClaims[name] = value
			policyInput[name] = value
		}
	}
	if k.nodeName != "" {
		policyInput["node_name"] = k.nodeName
	}
	return &identity{
		method:      authMethodKubernetes,
		subject:     "k8s:" + k.cluster + ":" + k.namespace + ":" + k.serviceAccount,
		claims:      map[string]interface{}{"kubernetes": tokenClaims},
		policyInput: map[string]interface{}{"kubernetes": policyInput},
		notAfter:    k.expiry,
	}
}
