package main

import (
	"context"
	"errors"
	"net/http"

	log "github.com/sirupsen/logrus"
)

// kubernetesLoginHandler serves /v1/auth/kubernetes/login. The request has the shape
// of the Vault Kubernetes auth login: {"jwt": "<service account token>", "role": "..."},
// with "audience" and the other fields handled like for the AWS login.
type kubernetesLoginHandler struct {
	keys      keyProvider
	verifier  serviceAccountVerifier
	validator validator
}

type serviceAccountVerifier interface {
	verify(ctx context.Context, raw string) (*kubernetesIdentity, error)
}

func (h *kubernetesLoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestData, audience, ok := decodeLoginRequest(w, r, http.MethodPut, http.MethodPost)
	if !ok {
		return
	}
	raw, err := optionalString(requestData, "jwt")
	if err != nil || raw == "" {
		http.Error(w, "jwt must be a non-empty string", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), upstreamLoginTimeout)
	defer cancel()
	sa, err := h.verifier.verify(ctx, raw)
	if errors.Is(err, errKeysUnavailable) {
		failedLoginsTotal.Inc()
		log.WithFields(log.Fields{"ip": r.RemoteAddr}).Errorf("Kubernetes login failed: %s", err)
		http.Error(w, "service account keys unavailable", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		handleFailedLogin(r, &UpstreamResponseError{ErrorMessage: err.Error()}, w)
		return
	}
	issueToken(w, r, h.keys, h.validator, requestData, audience, sa.toIdentity())
}
