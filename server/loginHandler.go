package main

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-openapi/runtime/middleware/header"
	"github.com/golang-jwt/jwt/v5"
	vault "github.com/hashicorp/vault/api"
	log "github.com/sirupsen/logrus"
)

type loginHandler struct {
	keys      keyProvider
	upstream  upstream
	validator validator
}

type upstream interface {
	executeUpstreamLogin(ctx context.Context, requestData map[string]interface{}) UpstreamResponse
}

type UpstreamResponse struct {
	LoginSucceeded bool
	Success        *UpstreamResponseSuccess
	Error          *UpstreamResponseError
}

type UpstreamResponseSuccess struct {
	DisplayName string `json:"display_name"`
	RoleArn     string `json:"canonical_arn"`
	AccountId   string `json:"account_id"`
	UserId      string `json:"client_user_id"`
}

type UpstreamResponseError struct {
	ErrorMessage string
}

func (h *loginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log.Debugf("Received request: %s", r.URL.Path)
	loginRequestsTotal.Inc()

	// Check if the request is a PUT
	if r.Method != "PUT" {
		http.NotFound(w, r)
		return
	}

	// Check if the Content-Type is application/json
	if r.Header.Get("Content-Type") != "" {
		value, _ := header.ParseValueAndParams(r.Header, "Content-Type")
		if value != "application/json" {
			http.NotFound(w, r)
			return
		}
	}

	// Limit the request body to 1MB
	r.Body = http.MaxBytesReader(w, r.Body, 1048576)

	// Decode the request body into a map
	var requestData map[string]interface{}
	err := json.NewDecoder(r.Body).Decode(&requestData)
	if err != nil {
		msg := "Request body could not be decoded into JSON"
		http.Error(w, msg, http.StatusBadRequest)
		return
	}

	log.Debugf("Request data: %v", requestData)

	upstreamResponse := h.upstream.executeUpstreamLogin(r.Context(), requestData)

	// In case that the login was successful to AWS STS we need to check if the user has access to receive a JWT token
	// We do this by calling the HasAccess method of the AccessValidator. The current implementation of the
	// AccessValidator is using the Open Policy Agent (OPA) to validate the access.
	if !upstreamResponse.LoginSucceeded {
		handleFailedLogin(r, upstreamResponse.Error, w)
	} else if validationResult := h.validator.HasAccess(requestData, upstreamResponse.Success); validationResult.Allowed {
		keyMaterial, err := h.keys.signingKey()
		if err != nil {
			log.Errorf("Cannot sign token: %s", err)
			http.Error(w, "no signing key available", http.StatusServiceUnavailable)
			return
		}
		handleSuccessfulLogin(r, upstreamResponse.Success, w, requestData, keyMaterial, validationResult.AdditionalClaims)
	} else {
		handleFailedLogin(r, &UpstreamResponseError{
			ErrorMessage: "User is not allowed to receive a JWT token based on policy evaluation",
		}, w)
	}
}

func handleFailedLogin(r *http.Request, upstreamResponse *UpstreamResponseError, w http.ResponseWriter) {
	failedLoginsTotal.Inc()

	log.WithFields(log.Fields{
		"ip": r.RemoteAddr,
	}).Error("Login failed")

	w.WriteHeader(http.StatusUnauthorized)

	if upstreamResponse != nil && upstreamResponse.ErrorMessage != "" {
		log.Errorf("Error: %s", upstreamResponse.ErrorMessage)
	}
}

func handleSuccessfulLogin(r *http.Request, upstreamResponse *UpstreamResponseSuccess, w http.ResponseWriter, requestData map[string]interface{}, keyMaterial *keyMaterialPrivate, claims map[string]interface{}) {
	audience := "generic"
	if requestData["audience"] != nil {
		audience = requestData["audience"].(string)
	} else if requestData["role"] != nil {
		audience = requestData["role"].(string)
	}
	successfulLoginsTotal.WithLabelValues(audience).Inc()

	log.WithFields(log.Fields{
		"sub":          upstreamResponse.RoleArn,
		"ip":           r.RemoteAddr,
	}).Info("Login successful")

	jwtClaims := jwt.MapClaims{
		"sub":          upstreamResponse.RoleArn,
		"iss":          settings.issuer,
		"aud":          audience,
		"azp":          audience,
		"account_id":   upstreamResponse.AccountId,
		"user_id":      upstreamResponse.UserId,
		"display_name": upstreamResponse.DisplayName,
		"kid":          keyMaterial.keyID,
		"iat":          time.Now().Unix(),
		"exp":          time.Now().Add(settings.tokenExpirationDuration).Unix(),
		"nbf":          time.Now().Unix(),
	}

	// Add custom claims
	for key, value := range claims {
		if _, exists := jwtClaims[key]; exists {
			log.Warnf("Claim %s already exists, skipping", key)
			continue
		}
		jwtClaims[key] = value
	}

	// Create the JWT token with the claims
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwtClaims)

	token.Header["kid"] = keyMaterial.keyID

	signedToken, _ := token.SignedString(keyMaterial.key)

	secret := &vault.Secret{
		Auth: &vault.SecretAuth{
			ClientToken: signedToken,
		},
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(secret)
}
