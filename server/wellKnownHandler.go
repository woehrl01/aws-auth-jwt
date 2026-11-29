package main

import (
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"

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
	// active and retired keys whose tokens may still be valid.
	publicKeys := h.keys.verificationKeys()
	keys := make([]map[string]interface{}, 0, len(publicKeys))
	for _, key := range publicKeys {
		keys = append(keys, map[string]interface{}{
			"kty": "RSA",
			"kid": key.keyID,
			"alg": "RS256",
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(key.key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.key.E)).Bytes()),
			"x5c": []string{
				base64.StdEncoding.EncodeToString(key.pem),
			},
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"keys": keys,
	})
}
