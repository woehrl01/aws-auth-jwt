package main

import (
	"container/list"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

// Kubernetes login: a workload of any cluster exchanges a projected service account
// token, bound to this service's audience, for a token issued by this server.
//
// Which issuers (clusters) are trusted is decided by the policy, like AWS accounts
// for the AWS login: the precheck rule sees the token's claimed issuer before the
// server contacts it, the allow rule sees the verified service account. Tokens are
// verified offline against the JWKS found via OIDC discovery of their issuer, so the
// server needs no credentials for the clusters.

const authMethodKubernetes = "kubernetes"

var kubernetesJWKSRefreshTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "aws_auth_jwt_kubernetes_jwks_refresh_total",
	Help: "The total number of JWKS refreshes of Kubernetes service account issuers",
}, []string{"issuer", "result"})

// issuerLabels caps the issuer label values: the policy may trust issuer patterns.
var issuerLabels = newBoundedLabels(maxAudienceLabels)

const (
	defaultKubernetesAudience = "aws-auth-jwt"
	defaultMaxTokenTTL        = 1 * time.Hour
	// jwksMaxAge is how long fetched keys are used without refreshing them.
	jwksMaxAge = 1 * time.Hour
	// jwksMinRefreshInterval rate limits refreshes of an issuer, which are also
	// triggered by tokens with an unknown key id, i.e. by clients.
	jwksMinRefreshInterval = 10 * time.Second
	jwksFetchTimeout       = 10 * time.Second
	// tokenLeeway is the allowed clock skew between this server and the clusters.
	tokenLeeway = 1 * time.Minute
	// maxJWKSBytes caps discovery and JWKS responses.
	maxJWKSBytes = 1 << 20
	// maxIssuers caps the number of issuers whose keys are cached.
	maxIssuers = 100
	// maxIssuerLength caps the length of an issuer URL.
	maxIssuerLength = 512
)

// newIssuerRate limits the discovery of issuers that are not cached yet, so a
// permissive precheck can't be used to make the server fetch many URLs.
var newIssuerRate, newIssuerBurst = rate.Every(time.Second), 10

// tokenAlgorithms are the signature algorithms Kubernetes signs service account tokens with.
var tokenAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512}

// apiServerAudiences are default audiences of Kubernetes API servers. A token for one
// of them grants access to the cluster API and must never be sent to this service.
var apiServerAudiences = []string{"https://kubernetes.default.svc", "https://kubernetes.default.svc.cluster.local", "kubernetes", "api"}

var (
	// errInvalidToken wraps every rejection caused by the presented token.
	errInvalidToken = errors.New("invalid service account token")
	// errKeysUnavailable means the keys of the token's issuer could not be fetched.
	errKeysUnavailable = errors.New("keys of the issuer are unavailable")
)

// kubernetesAuthSettings configures the Kubernetes login.
type kubernetesAuthSettings struct {
	enabled bool
	// audience the presented service account tokens must be issued for, and only for.
	audience string
	// maxTokenTTL is the longest accepted lifetime (exp - iat) of a presented token.
	maxTokenTTL time.Duration
	// caFile is a PEM bundle trusted in addition to the system roots for discovery.
	caFile string
}

func (s *kubernetesAuthSettings) validate() error {
	if s.audience == "" {
		return errors.New("KUBERNETES_AUTH_AUDIENCE must not be empty")
	}
	if slices.Contains(apiServerAudiences, s.audience) || strings.Contains(s.audience, "://") {
		return fmt.Errorf("KUBERNETES_AUTH_AUDIENCE %q looks like an API server audience or issuer, use a dedicated audience such as %q", s.audience, defaultKubernetesAudience)
	}
	if s.maxTokenTTL <= 0 {
		return errors.New("KUBERNETES_AUTH_MAX_TOKEN_TTL must be positive")
	}
	return nil
}

type kubernetesVerifier struct {
	audience string
	maxTTL   time.Duration
	keys     *issuerKeySets
	now      func() time.Time
}

func newKubernetesVerifier(s kubernetesAuthSettings) (*kubernetesVerifier, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	client, err := discoveryClient(s.caFile, discoveryAllowLoopback)
	if err != nil {
		return nil, err
	}
	return &kubernetesVerifier{
		audience: s.audience,
		maxTTL:   s.maxTokenTTL,
		keys: newIssuerKeySets(func(ctx context.Context, issuer string) (*jose.JSONWebKeySet, error) {
			return discoverJWKS(ctx, client, issuer)
		}),
		now: time.Now,
	}, nil
}

// discoveryAllowLoopback lets tests discover issuers served by httptest.
var discoveryAllowLoopback = false

// blockedIP reports addresses discovery must never connect to: loopback (unless
// allowed, for tests), link-local (e.g. the cloud metadata endpoint), multicast and
// unspecified ones.
func blockedIP(ip net.IP, allowLoopback bool) bool {
	return (ip.IsLoopback() && !allowLoopback) || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// discoveryClient returns the HTTP client for discovery and JWKS requests. The
// address check runs on the resolved IP of every connection, so it also covers
// redirects and DNS names pointing to blocked addresses.
func discoveryClient(caFile string, allowLoopback bool) (*http.Client, error) {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip == nil || blockedIP(ip, allowLoopback) {
				return fmt.Errorf("refusing to connect to %s", address)
			}
			return nil
		},
	}
	transport := &http.Transport{
		// no proxy: the address check must apply to the issuer itself
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: jwksFetchTimeout,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("KUBERNETES_AUTH_CA_FILE: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("KUBERNETES_AUTH_CA_FILE %s contains no certificate", caFile)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Transport: transport,
		Timeout:   jwksFetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("refusing redirect to a non-https URL")
			}
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}, nil
}

// checkIssuer accepts https URLs without credentials, query and fragment, the form
// OIDC requires for issuers.
func checkIssuer(issuer string) error {
	if len(issuer) > maxIssuerLength {
		return errors.New("issuer too long")
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("issuer %q is not an https URL", issuer)
	}
	return nil
}

// issuerKeySets caches the key sets of the most recently used issuers.
type issuerKeySets struct {
	fetch   func(ctx context.Context, issuer string) (*jose.JSONWebKeySet, error)
	limiter *rate.Limiter

	mu    sync.Mutex
	lru   *list.List // of *remoteKeySet, most recently used first
	byIss map[string]*list.Element
}

func newIssuerKeySets(fetch func(ctx context.Context, issuer string) (*jose.JSONWebKeySet, error)) *issuerKeySets {
	return &issuerKeySets{
		fetch:   fetch,
		limiter: rate.NewLimiter(newIssuerRate, newIssuerBurst),
		lru:     list.New(),
		byIss:   map[string]*list.Element{},
	}
}

func (c *issuerKeySets) get(issuer string) (*remoteKeySet, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byIss[issuer]; ok {
		c.lru.MoveToFront(e)
		return e.Value.(*remoteKeySet), nil
	}
	if !c.limiter.Allow() {
		return nil, fmt.Errorf("%w: too many new issuers", errKeysUnavailable)
	}
	fetch := c.fetch
	s := newRemoteKeySet(issuer, func(ctx context.Context) (*jose.JSONWebKeySet, error) {
		return fetch(ctx, issuer)
	})
	c.byIss[issuer] = c.lru.PushFront(s)
	if c.lru.Len() > maxIssuers {
		oldest := c.lru.Back()
		c.lru.Remove(oldest)
		delete(c.byIss, oldest.Value.(*remoteKeySet).issuer)
	}
	return s, nil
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

// remoteKeySet caches the JWKS of an issuer. It is refreshed when it is older than
// jwksMaxAge or a token has an unknown key id, at most every jwksMinRefreshInterval.
// If a refresh fails, the previously fetched keys are used.
//
// The fetch runs without holding the lock: lookups of cached keys never wait for
// the network. Only callers that need the result (the key id is unknown, or no keys
// were fetched yet) wait for the running refresh, which all of them share.
type remoteKeySet struct {
	issuer string
	fetch  func(ctx context.Context) (*jose.JSONWebKeySet, error)
	now    func() time.Time

	mu          sync.Mutex
	set         *jose.JSONWebKeySet
	fetchedAt   time.Time
	lastAttempt time.Time
	lastErr     error
	// refreshing is closed when the running refresh finishes, nil if none runs.
	refreshing chan struct{}
}

func newRemoteKeySet(issuer string, fetch func(ctx context.Context) (*jose.JSONWebKeySet, error)) *remoteKeySet {
	return &remoteKeySet{issuer: issuer, fetch: fetch, now: time.Now}
}

func (s *remoteKeySet) keys(ctx context.Context, kid string) ([]jose.JSONWebKey, error) {
	s.mu.Lock()
	now := s.now()
	var cached []jose.JSONWebKey
	if s.set != nil {
		cached = signingKeys(s.set, kid)
	}
	fresh := s.set != nil && now.Sub(s.fetchedAt) < jwksMaxAge
	if len(cached) > 0 && fresh {
		s.mu.Unlock()
		return cached, nil
	}
	if s.refreshing == nil && (s.lastAttempt.IsZero() || now.Sub(s.lastAttempt) >= jwksMinRefreshInterval) {
		s.lastAttempt = now
		s.refreshing = make(chan struct{})
		// not bound to the client's request: a cancelled login must not fail the
		// refresh for every other login waiting for it
		go s.refresh(context.WithoutCancel(ctx), s.refreshing)
	}
	refreshing := s.refreshing
	s.mu.Unlock()

	// stale keys with the key id are used while the refresh runs in the background
	if len(cached) > 0 {
		return cached, nil
	}
	if refreshing != nil {
		select {
		case <-refreshing:
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", errKeysUnavailable, ctx.Err())
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.set == nil {
		return nil, fmt.Errorf("%w: %v", errKeysUnavailable, s.lastErr)
	}
	return signingKeys(s.set, kid), nil
}

// waitRefresh waits for the running refresh, if any. For tests.
func (s *remoteKeySet) waitRefresh() {
	s.mu.Lock()
	refreshing := s.refreshing
	s.mu.Unlock()
	if refreshing != nil {
		<-refreshing
	}
}

func (s *remoteKeySet) refresh(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, jwksFetchTimeout)
	defer cancel()
	set, err := s.fetch(ctx)
	if err == nil {
		err = checkKeySet(set)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	defer close(done)
	s.refreshing = nil
	label := issuerLabels.value(s.issuer)
	if err != nil {
		s.lastErr = err
		kubernetesJWKSRefreshTotal.WithLabelValues(label, "error").Inc()
		log.WithField("issuer", s.issuer).Warnf("Could not refresh the issuer's service account keys: %s", err)
		return
	}
	s.set, s.fetchedAt, s.lastErr = set, s.now(), nil
	kubernetesJWKSRefreshTotal.WithLabelValues(label, "success").Inc()
	log.WithField("issuer", s.issuer).Debugf("Refreshed service account keys, %d keys", len(set.Keys))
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
	if u, err := url.Parse(discovery.JWKSURI); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("discovery document: jwks_uri %q is not an https URL", discovery.JWKSURI)
	}
	var set jose.JSONWebKeySet
	if err := getJSON(ctx, client, discovery.JWKSURI, &set); err != nil {
		return nil, err
	}
	return &set, nil
}

func getJSON(ctx context.Context, client *http.Client, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	// the Kubernetes API server serves its JWKS only as application/jwk-set+json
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

// unverifiedServiceAccount is what a token claims before it is verified. It is only
// used for the policy's precheck.
type unverifiedServiceAccount struct {
	token          *josejwt.JSONWebToken
	issuer         string
	namespace      string
	serviceAccount string
}

func (u *unverifiedServiceAccount) precheckInput() map[string]interface{} {
	return map[string]interface{}{
		"kubernetes": map[string]interface{}{
			"issuer":          u.issuer,
			"namespace":       u.namespace,
			"service_account": u.serviceAccount,
		},
	}
}

// kubernetesIdentity is the verified identity of a service account token.
type kubernetesIdentity struct {
	issuer            string
	namespace         string
	serviceAccount    string
	serviceAccountUID string
	podName           string
	podUID            string
	nodeName          string
	expiry            time.Time
}

func invalidToken(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errInvalidToken, fmt.Sprintf(format, args...))
}

// parse parses the token and returns its unverified claims. It contacts nothing.
func (v *kubernetesVerifier) parse(raw string) (*unverifiedServiceAccount, error) {
	token, err := josejwt.ParseSigned(raw, tokenAlgorithms)
	if err != nil {
		return nil, invalidToken("%s", err)
	}
	if len(token.Headers) != 1 {
		return nil, invalidToken("unexpected number of signatures")
	}
	var claims josejwt.Claims
	var private serviceAccountClaims
	if err := token.UnsafeClaimsWithoutVerification(&claims, &private); err != nil {
		return nil, invalidToken("%s", err)
	}
	if err := checkIssuer(claims.Issuer); err != nil {
		return nil, invalidToken("%s", err)
	}
	return &unverifiedServiceAccount{
		token:          token,
		issuer:         claims.Issuer,
		namespace:      private.Kubernetes.Namespace,
		serviceAccount: private.Kubernetes.ServiceAccount.Name,
	}, nil
}

// verify verifies a parsed token against the keys of its issuer. Only call it for
// tokens that passed the precheck: it fetches the issuer's keys. Errors wrap
// errInvalidToken or errKeysUnavailable.
func (v *kubernetesVerifier) verify(ctx context.Context, u *unverifiedServiceAccount) (*kubernetesIdentity, error) {
	keySet, err := v.keys.get(u.issuer)
	if err != nil {
		return nil, err
	}
	kid := u.token.Headers[0].KeyID
	keys, err := keySet.keys(ctx, kid)
	if err != nil {
		return nil, err
	}
	var claims josejwt.Claims
	var private serviceAccountClaims
	verified := false
	for _, key := range keys {
		if u.token.Claims(key.Key, &claims, &private) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, invalidToken("signature not valid for any key of issuer %s (kid %q)", u.issuer, kid)
	}

	now := v.now()
	if err := claims.ValidateWithLeeway(josejwt.Expected{Issuer: u.issuer, Time: now}, tokenLeeway); err != nil {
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
		issuer:            u.issuer,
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
// subject contains the issuer, as namespaces and service accounts of different
// clusters may have the same names.
func (k *kubernetesIdentity) toIdentity() *identity {
	tokenClaims := map[string]interface{}{
		"issuer":          k.issuer,
		"namespace":       k.namespace,
		"service_account": k.serviceAccount,
	}
	policyInput := map[string]interface{}{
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
		subject:     k.issuer + "#system:serviceaccount:" + k.namespace + ":" + k.serviceAccount,
		claims:      map[string]interface{}{"kubernetes": tokenClaims},
		policyInput: map[string]interface{}{"kubernetes": policyInput},
		notAfter:    k.expiry,
	}
}
