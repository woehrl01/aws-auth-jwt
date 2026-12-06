package main

import (
	"encoding/json"
	"net/http"

	jose "github.com/go-jose/go-jose/v4"
	log "github.com/sirupsen/logrus"
)

type wellKnownHandler struct {
	keys keyProvider
}

func (h *wellKnownHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	jwksTotal.Inc()
	log.Debugf("Received request: %s", r.URL.Path)

	// Check if the request is a GET
	if r.Method != "GET" {
		http.NotFound(w, r)
		return
	}

	// All published keys: the current signing key, keys that are about to become
	// active and retired keys whose tokens may still be valid. Each key carries
	// the algorithm of its key type, so RSA and EC keys can be published side by
	// side while switching algorithms. Certificates of the key are published in
	// x5c (base64 DER, RFC 7517 4.7); a bare public key has none.
	publicKeys := h.keys.verificationKeys()
	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(publicKeys))}
	for _, key := range publicKeys {
		set.Keys = append(set.Keys, jose.JSONWebKey{
			Key:          key.key,
			KeyID:        key.keyID,
			Algorithm:    key.algorithm,
			Use:          "sig",
			Certificates: key.certificates,
		})
	}

	body, err := json.Marshal(set)
	if err != nil {
		log.Errorf("Cannot encode JWKS: %s", err)
		http.Error(w, "JWKS could not be encoded", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(body)
}
