package main

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	log "github.com/sirupsen/logrus"
)

const (
	// maxServiceAccountTokenSize limits the size of the bearer token we try to parse.
	maxServiceAccountTokenSize = 16 * 1024
	// maxOIDCResponseSize limits the size of JWKS and discovery documents.
	maxOIDCResponseSize = 1024 * 1024
	// oidcKeysCacheDuration is how long the cluster OIDC keys are cached.
	oidcKeysCacheDuration = 1 * time.Hour
	// oidcKeysMinRefreshInterval limits refetches (unknown kid, failed refresh).
	oidcKeysMinRefreshInterval = 10 * time.Second
	// oidcKeysMaxStale is how long old keys are still used when a refresh fails.
	oidcKeysMaxStale = 24 * time.Hour
)

// dns1123Label is the format of a Kubernetes namespace and service account name.
var dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// reservedK8sClaims cannot be used as tenant claim name.
var reservedK8sClaims = map[string]bool{
	"sub": true, "iss": true, "aud": true, "iat": true, "nbf": true, "exp": true, "jti": true, "roles": true, "kid": true,
}

type k8sLoginConfig struct {
	issuer         string
	oidcIssuer     string
	tokenAudience  string
	jwtAudience    string
	namespaceRegex *regexp.Regexp
	tenantClaim    string
	roles          string
	ttl            time.Duration
}

// k8sLoginHandler trades a Kubernetes service account token for a JWT whose
// tenant claim is derived from the namespace of the service account. The caller
// cannot influence any claim: body and query are ignored.
type k8sLoginHandler struct {
	cfg    k8sLoginConfig
	keys   *oidcKeySet
	signer signer
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cachedK8sToken
}

type cachedK8sToken struct {
	token   string
	expires int64
}

type k8sLoginResponse struct {
	Token   string `json:"token"`
	Expires int64  `json:"expires"`
}

type k8sLoginError struct {
	status int
	reason string // metric label
	msg    string // returned to the caller
	detail string // logged only
}

func (e *k8sLoginError) Error() string {
	return e.msg
}

func newK8sLoginConfig(s Settings) (k8sLoginConfig, error) {
	cfg := k8sLoginConfig{
		issuer:        s.issuer,
		oidcIssuer:    strings.TrimSuffix(s.k8sOIDCIssuer, "/"),
		tokenAudience: s.k8sTokenAudience,
		jwtAudience:   s.k8sJWTAudience,
		tenantClaim:   s.k8sTenantClaim,
		roles:         s.k8sRoles,
		ttl:           s.getK8sTokenTTL(),
	}

	u, err := url.Parse(cfg.oidcIssuer)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return cfg, fmt.Errorf("K8S_OIDC_ISSUER must be an http(s) URL, got %q", s.k8sOIDCIssuer)
	}
	if u.Scheme != "https" {
		log.Warnf("K8S_OIDC_ISSUER %s does not use https", cfg.oidcIssuer)
	}
	if cfg.tokenAudience == "" {
		return cfg, errors.New("K8S_TOKEN_AUDIENCE must not be empty")
	}
	if cfg.jwtAudience == "" {
		return cfg, errors.New("K8S_JWT_AUDIENCE must not be empty")
	}
	if cfg.tenantClaim == "" || reservedK8sClaims[cfg.tenantClaim] {
		return cfg, fmt.Errorf("K8S_TENANT_CLAIM %q is empty or a reserved claim", cfg.tenantClaim)
	}
	if cfg.ttl <= 0 {
		return cfg, errors.New("K8S_TOKEN_TTL (or TOKEN_EXPIRATION_DURATION) must be positive")
	}

	cfg.namespaceRegex, err = regexp.Compile(s.k8sNamespaceRegex)
	if err != nil {
		return cfg, fmt.Errorf("invalid K8S_NAMESPACE_REGEX: %w", err)
	}
	if cfg.namespaceRegex.NumSubexp() < 1 {
		return cfg, errors.New("K8S_NAMESPACE_REGEX needs a capture group for the tenant id")
	}

	return cfg, nil
}

func newK8sLoginHandler(cfg k8sLoginConfig, signer signer, client *http.Client) *k8sLoginHandler {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &k8sLoginHandler{
		cfg:    cfg,
		keys:   newOIDCKeySet(cfg.oidcIssuer, client),
		signer: signer,
		now:    time.Now,
		cache:  map[string]cachedK8sToken{},
	}
}

// tenantFromNamespace returns capture group 1 of the namespace regex. The regex
// must match the whole namespace, and the namespace must be a valid DNS label.
func tenantFromNamespace(re *regexp.Regexp, namespace string) (string, bool) {
	if len(namespace) > 63 || !dns1123Label.MatchString(namespace) {
		return "", false
	}
	m := re.FindStringSubmatch(namespace)
	if len(m) < 2 || m[0] != namespace || m[1] == "" {
		return "", false
	}
	return m[1], true
}

func (h *k8sLoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k8sLoginRequestsTotal.Inc()

	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}

	resp, err := h.login(r)
	if err != nil {
		var le *k8sLoginError
		if !errors.As(err, &le) {
			le = &k8sLoginError{status: http.StatusInternalServerError, reason: "internal", msg: "internal error", detail: err.Error()}
		}
		k8sFailedLoginsTotal.WithLabelValues(le.reason).Inc()
		log.WithFields(log.Fields{"status": le.status, "reason": le.reason}).Warnf("k8s login rejected: %s", le.detail)
		writeJSON(w, le.status, map[string]string{"error": le.msg})
		return
	}

	k8sSuccessfulLoginsTotal.Inc()
	writeJSON(w, http.StatusOK, resp)
}

func (h *k8sLoginHandler) login(r *http.Request) (*k8sLoginResponse, error) {
	auth := r.Header.Get("Authorization")
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return nil, &k8sLoginError{http.StatusUnauthorized, "missing_token", "missing bearer token", "no bearer token"}
	}
	rawToken := strings.TrimSpace(auth[7:])
	if rawToken == "" || len(rawToken) > maxServiceAccountTokenSize {
		return nil, &k8sLoginError{http.StatusUnauthorized, "missing_token", "missing bearer token", "empty or oversized bearer token"}
	}

	namespace, serviceAccount, err := h.verifyServiceAccountToken(r.Context(), rawToken)
	if err != nil {
		return nil, &k8sLoginError{http.StatusUnauthorized, "invalid_token", "service account token rejected", err.Error()}
	}

	tenant, ok := tenantFromNamespace(h.cfg.namespaceRegex, namespace)
	if !ok {
		return nil, &k8sLoginError{http.StatusForbidden, "namespace", "namespace is not a tenant namespace", fmt.Sprintf("namespace %q does not match", namespace)}
	}

	subject := "system:serviceaccount:" + namespace + ":" + serviceAccount
	token, expires, err := h.issue(r.Context(), subject, tenant)
	if err != nil {
		return nil, &k8sLoginError{http.StatusInternalServerError, "signing", "internal error", err.Error()}
	}

	log.WithFields(log.Fields{"sub": subject, "tenant": tenant, "exp": expires}).Info("k8s login successful")
	return &k8sLoginResponse{Token: token, Expires: expires}, nil
}

// verifyServiceAccountToken checks signature, issuer, audience, exp and nbf and
// returns namespace and service account name of the token.
func (h *k8sLoginHandler) verifyServiceAccountToken(ctx context.Context, rawToken string) (string, string, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(rawToken, claims, func(t *jwt.Token) (interface{}, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token has no kid")
		}
		return h.keys.key(ctx, kid)
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(h.cfg.oidcIssuer),
		jwt.WithAudience(h.cfg.tokenAudience),
		jwt.WithTimeFunc(h.now),
	)
	if err != nil {
		return "", "", err
	}

	// exp is optional for the jwt library, but mandatory for us
	if exp, err := claims.GetExpirationTime(); err != nil || exp == nil {
		return "", "", errors.New("token has no exp")
	}

	k8s, _ := claims["kubernetes.io"].(map[string]interface{})
	namespace, _ := k8s["namespace"].(string)
	sa, _ := k8s["serviceaccount"].(map[string]interface{})
	serviceAccount, _ := sa["name"].(string)
	if namespace == "" || serviceAccount == "" {
		return "", "", errors.New("token has no kubernetes.io namespace or service account")
	}
	if len(serviceAccount) > 253 || !dns1123Label.MatchString(strings.ReplaceAll(serviceAccount, ".", "-")) {
		return "", "", errors.New("invalid service account name")
	}
	if sub, _ := claims["sub"].(string); sub != "system:serviceaccount:"+namespace+":"+serviceAccount {
		return "", "", errors.New("sub does not match kubernetes.io claims")
	}

	return namespace, serviceAccount, nil
}

// issue returns a cached token for the subject if more than half of its
// lifetime is left, otherwise it signs a new one.
func (h *k8sLoginHandler) issue(ctx context.Context, subject string, tenant string) (string, int64, error) {
	now := h.now()

	h.mu.Lock()
	if c, ok := h.cache[subject]; ok && time.Unix(c.expires, 0).Sub(now) > h.cfg.ttl/2 {
		h.mu.Unlock()
		return c.token, c.expires, nil
	}
	h.mu.Unlock()

	expires := now.Add(h.cfg.ttl).Unix()
	claims := jwt.MapClaims{
		"sub":             subject,
		"iss":             h.cfg.issuer,
		"aud":             h.cfg.jwtAudience,
		"iat":             now.Unix(),
		"nbf":             now.Unix(),
		"exp":             expires,
		h.cfg.tenantClaim: tenant,
	}
	if h.cfg.roles != "" {
		claims["roles"] = h.cfg.roles
	}

	token, err := signJWT(ctx, h.signer, claims)
	if err != nil {
		return "", 0, err
	}

	h.mu.Lock()
	if len(h.cache) > 1024 {
		for k, c := range h.cache {
			if c.expires <= now.Unix() {
				delete(h.cache, k)
			}
		}
	}
	h.cache[subject] = cachedK8sToken{token: token, expires: expires}
	h.mu.Unlock()

	return token, expires, nil
}

func writeJSON(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

// oidcKeySet caches the public keys of the cluster OIDC issuer.
type oidcKeySet struct {
	issuer string
	client *http.Client
	now    func() time.Time

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	fetched     time.Time
	lastAttempt time.Time
}

func newOIDCKeySet(issuer string, client *http.Client) *oidcKeySet {
	return &oidcKeySet{issuer: issuer, client: client, now: time.Now}
}

// key returns the key for kid. Keys are refreshed after oidcKeysCacheDuration
// and refetched once (rate limited) when the kid is unknown.
func (k *oidcKeySet) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	now := k.now()
	canRefresh := now.Sub(k.lastAttempt) >= oidcKeysMinRefreshInterval

	if (k.keys == nil || now.Sub(k.fetched) > oidcKeysCacheDuration) && canRefresh {
		k.refresh(ctx, now)
		canRefresh = false
	}
	if k.keys != nil && now.Sub(k.fetched) > oidcKeysMaxStale {
		k.keys = nil
	}

	if key, ok := k.keys[kid]; ok {
		return key, nil
	}

	if canRefresh {
		k.refresh(ctx, now)
		if key, ok := k.keys[kid]; ok {
			return key, nil
		}
	}

	return nil, fmt.Errorf("unknown kid %q", kid)
}

func (k *oidcKeySet) refresh(ctx context.Context, now time.Time) {
	k.lastAttempt = now
	keys, err := k.fetch(ctx)
	if err != nil {
		log.Errorf("Could not fetch OIDC keys of %s: %s", k.issuer, err)
		return
	}
	k.keys = keys
	k.fetched = now
	log.Infof("Loaded %d OIDC keys from %s", len(keys), k.issuer)
}

// fetch loads the JWKS from <issuer>/keys (EKS) and falls back to the
// jwks_uri of <issuer>/.well-known/openid-configuration.
func (k *oidcKeySet) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	keys, err := k.fetchJWKS(ctx, k.issuer+"/keys")
	if err == nil {
		return keys, nil
	}

	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if derr := k.getJSON(ctx, k.issuer+"/.well-known/openid-configuration", &discovery); derr != nil {
		return nil, fmt.Errorf("%s/keys: %v; discovery: %v", k.issuer, err, derr)
	}
	if strings.TrimSuffix(discovery.Issuer, "/") != k.issuer {
		return nil, fmt.Errorf("discovery issuer %q does not match %q", discovery.Issuer, k.issuer)
	}
	if discovery.JWKSURI == "" {
		return nil, errors.New("discovery document has no jwks_uri")
	}
	return k.fetchJWKS(ctx, discovery.JWKSURI)
}

func (k *oidcKeySet) fetchJWKS(ctx context.Context, uri string) (map[string]*rsa.PublicKey, error) {
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := k.getJSON(ctx, uri, &doc); err != nil {
		return nil, err
	}

	keys := map[string]*rsa.PublicKey{}
	for _, jwk := range doc.Keys {
		if jwk.Kty != "RSA" || jwk.Kid == "" || (jwk.Use != "" && jwk.Use != "sig") || (jwk.Alg != "" && jwk.Alg != "RS256") {
			continue
		}
		n, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(jwk.N, "="))
		if err != nil {
			continue
		}
		e, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(jwk.E, "="))
		if err != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if key.N.BitLen() < 2048 || key.E < 3 {
			continue
		}
		keys[jwk.Kid] = key
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no usable RSA keys at %s", uri)
	}
	return keys, nil
}

func (k *oidcKeySet) getJSON(ctx context.Context, uri string, v interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned %d", uri, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxOIDCResponseSize)).Decode(v)
}
