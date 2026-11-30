package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// discoveryHandler serves a minimal OpenID Connect discovery document, so that
// consumers which only take an issuer URL (AWS IAM OIDC providers, GCP workload
// identity federation, Kubernetes structured authentication, ...) can find the JWKS.
// Like the Kubernetes API server, it describes only the issued tokens: there are no
// OAuth2 endpoints. The document is nil, and the route answers 404, when the issuer
// is not an https URL, because discovery requires the document to live at
// <issuer>/.well-known/openid-configuration.
type discoveryHandler struct {
	document []byte
}

func newDiscoveryHandler(issuer string) *discoveryHandler {
	if !isDiscoverableIssuer(issuer) {
		return &discoveryHandler{}
	}
	// The JWKS URL is derived from the configured issuer instead of the request,
	// so it can't be influenced by the Host header.
	document, err := json.Marshal(map[string]interface{}{
		"issuer":                                issuer,
		"jwks_uri":                              strings.TrimRight(issuer, "/") + "/.well-known/jwks.json",
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
	if err != nil {
		panic(err)
	}
	return &discoveryHandler{document: document}
}

// isDiscoverableIssuer reports whether issuer is a valid OpenID Connect issuer
// identifier: an https URL without query or fragment.
func isDiscoverableIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.Contains(issuer, "#")
}

func (h *discoveryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || h.document == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(h.document)
}
