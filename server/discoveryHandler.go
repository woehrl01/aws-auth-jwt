package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// discoveryHandler serves a minimal OpenID Connect discovery document, so that
// consumers which only take an issuer URL (AWS IAM OIDC providers, GCP workload
// identity federation, Kubernetes structured authentication, ...) can find the JWKS.
// Like the Kubernetes API server, it describes only the issued tokens: there are no
// OAuth2 endpoints. The issuer is empty, and the route answers 404, when the issuer
// is not an https URL, because discovery requires the document to live at
// <issuer>/.well-known/openid-configuration.
type discoveryHandler struct {
	issuer     string
	configured string
	keys       keyProvider
}

// newDiscoveryHandler returns the discovery handler; configured is the
// SIGNING_ALGORITHM, keys the provider whose published keys are advertised.
func newDiscoveryHandler(issuer, configured string, keys keyProvider) *discoveryHandler {
	if !isDiscoverableIssuer(issuer) {
		return &discoveryHandler{}
	}
	return &discoveryHandler{issuer: issuer, configured: configured, keys: keys}
}

// advertisedAlgorithms returns the algorithms tokens may be signed with: the
// configured one, RS256 (imported and static RSA keys keep signing with it until
// they are replaced) and the algorithm of every published key, e.g. a static EC
// key or an ES256 key that still signs after switching back to RS256.
func advertisedAlgorithms(configured string, keys []*keyMaterialPublic) []string {
	algorithms := []string{configured}
	if configured != algRS256 {
		algorithms = append(algorithms, algRS256)
	}
	for _, key := range keys {
		if !slices.Contains(algorithms, key.algorithm) {
			algorithms = append(algorithms, key.algorithm)
		}
	}
	return algorithms
}

// isDiscoverableIssuer reports whether issuer is a valid OpenID Connect issuer
// identifier: an https URL without query or fragment.
func isDiscoverableIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.Contains(issuer, "#")
}

func (h *discoveryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || h.issuer == "" {
		http.NotFound(w, r)
		return
	}
	// Built per request, because the published keys change with rotation. The
	// JWKS URL is derived from the configured issuer instead of the request, so it
	// can't be influenced by the Host header.
	document, err := json.Marshal(map[string]interface{}{
		"issuer":                                h.issuer,
		"jwks_uri":                              strings.TrimRight(h.issuer, "/") + "/.well-known/jwks.json",
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": advertisedAlgorithms(h.configured, h.keys.verificationKeys()),
	})
	if err != nil {
		http.Error(w, "discovery document could not be encoded", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(document)
}
