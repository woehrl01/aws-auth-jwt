package main

import (
	"crypto/rsa"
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
		rsaKey, ok := key.key.(*rsa.PublicKey)
		if !ok {
			continue
		}
		jwk := map[string]interface{}{
			"kty": "RSA",
			"kid": key.keyID,
			"alg": "RS256",
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
		}
		// RFC 7517 4.7: x5c holds base64 (not base64url) DER certificates. A bare
		// public key has no certificate, so the member is left out.
		if len(key.certificates) > 0 {
			x5c := make([]string, 0, len(key.certificates))
			for _, cert := range key.certificates {
				x5c = append(x5c, base64.StdEncoding.EncodeToString(cert.Raw))
			}
			jwk["x5c"] = x5c
		}
		keys = append(keys, jwk)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"keys": keys,
	})
}
