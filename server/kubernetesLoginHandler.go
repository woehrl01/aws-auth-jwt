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
//
// The policy decides in two phases: precheck sees the token's unverified issuer,
// namespace and service account and decides whether the server may fetch the
// issuer's keys at all; allow sees the verified service account.
type kubernetesLoginHandler struct {
	keys      keyProvider
	verifier  serviceAccountVerifier
	validator validator
}

type serviceAccountVerifier interface {
	parse(raw string) (*unverifiedServiceAccount, error)
	verify(ctx context.Context, u *unverifiedServiceAccount) (*kubernetesIdentity, error)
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

	unverified, err := h.verifier.parse(raw)
	if err != nil {
		handleFailedLogin(r, &UpstreamResponseError{ErrorMessage: err.Error()}, w)
		return
	}
	if !precheck(w, r, h.validator, requestData, audience, &precheckRequest{
		method:      authMethodKubernetes,
		input:       unverified.precheckInput(),
		requireRule: true,
	}) {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), upstreamLoginTimeout)
	defer cancel()
	sa, err := h.verifier.verify(ctx, unverified)
	if errors.Is(err, errKeysUnavailable) {
		failedLoginsTotal.Inc()
		log.WithFields(log.Fields{"ip": r.RemoteAddr, "issuer": unverified.issuer}).Errorf("Kubernetes login failed: %s", err)
		http.Error(w, "service account keys unavailable", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		handleFailedLogin(r, &UpstreamResponseError{ErrorMessage: err.Error()}, w)
		return
	}
	issueToken(w, r, h.keys, h.validator, requestData, audience, sa.toIdentity())
}
