package main

import (
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"

	log "github.com/sirupsen/logrus"
)

type wellKnownHandler struct {
	signer signer
}

func (h *wellKnownHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	jwksTotal.Inc()
	log.Debugf("Received request: %s", r.URL.Path)

	// Check if the request is a GET
	if r.Method != "GET" {
		http.NotFound(w, r)
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(jwksFor(h.signer))
}

// jwksFor returns the JWKS document that publishes the public key of the signer.
func jwksFor(s signer) map[string]interface{} {
	key := s.publicKey()
	return map[string]interface{}{
		"keys": []map[string]interface{}{
			{
				"kty": "RSA",
				"kid": s.keyID(),
				"alg": "RS256",
				"use": "sig",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				"x5c": []string{
					base64.StdEncoding.EncodeToString(s.publicKeyPEM()),
				},
			},
		},
	}
}
