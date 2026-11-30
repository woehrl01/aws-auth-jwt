package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-openapi/runtime/middleware/header"
	"github.com/golang-jwt/jwt/v5"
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

type loginResponse struct {
	Auth loginResponseAuth `json:"auth"`
}

type loginResponseAuth struct {
	ClientToken string `json:"client_token"`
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

	log.Debugf("Request data: %v", redactRequestData(requestData))

	audience, err := effectiveAudience(requestData)
	if err != nil {
		log.WithFields(log.Fields{"ip": r.RemoteAddr}).Warnf("Invalid login request: %s", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	upstreamCtx, cancel := context.WithTimeout(r.Context(), upstreamLoginTimeout)
	defer cancel()
	upstreamResponse := h.upstream.executeUpstreamLogin(upstreamCtx, requestData)

	// In case that the login was successful to AWS STS we need to check if the user has access to receive a JWT token
	// We do this by calling the HasAccess method of the AccessValidator. The current implementation of the
	// AccessValidator is using the Open Policy Agent (OPA) to validate the access.
	if !upstreamResponse.LoginSucceeded {
		handleFailedLogin(r, upstreamResponse.Error, w)
	} else if validationResult := h.validator.HasAccess(requestData, audience, upstreamResponse.Success); validationResult.Allowed {
		keyMaterial, err := h.keys.signingKey()
		if err != nil {
			log.Errorf("Cannot sign token: %s", err)
			http.Error(w, "no signing key available", http.StatusServiceUnavailable)
			return
		}
		handleSuccessfulLogin(r, upstreamResponse.Success, w, audience, keyMaterial, validationResult.AdditionalClaims)
	} else {
		handleFailedLogin(r, &UpstreamResponseError{
			ErrorMessage: "User is not allowed to receive a JWT token based on policy evaluation",
		}, w)
	}
}

// upstreamLoginTimeout bounds the STS round trip of a single login.
const upstreamLoginTimeout = 10 * time.Second

// defaultAudience is used when the request sets neither audience nor role.
const defaultAudience = "generic"

// effectiveAudience returns the audience the issued token will have: "audience" if set,
// otherwise "role", otherwise the default. Both fields must be strings, and if both are
// set they must be equal, so that a policy written against either one sees the value
// that ends up in the token.
func effectiveAudience(requestData map[string]interface{}) (string, error) {
	audience, err := optionalString(requestData, "audience")
	if err != nil {
		return "", err
	}
	role, err := optionalString(requestData, "role")
	if err != nil {
		return "", err
	}
	switch {
	case audience != "" && role != "" && audience != role:
		return "", fmt.Errorf("audience and role must not be set to different values")
	case audience != "":
		return audience, nil
	case role != "":
		return role, nil
	default:
		return defaultAudience, nil
	}
}

// optionalString returns the string value of key, or "" if it is absent or null.
func optionalString(requestData map[string]interface{}, key string) (string, error) {
	value, ok := requestData[key]
	if !ok || value == nil {
		return "", nil
	}
	s, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	return s, nil
}

// redactRequestData returns a copy of the request data that is safe to log: the iam_*
// fields carry the signed STS request (including credentials and the signature).
func redactRequestData(requestData map[string]interface{}) map[string]interface{} {
	redacted := make(map[string]interface{}, len(requestData))
	for key, value := range requestData {
		if strings.HasPrefix(key, "iam_") {
			redacted[key] = "[REDACTED]"
		} else {
			redacted[key] = value
		}
	}
	return redacted
}

func handleFailedLogin(r *http.Request, upstreamResponse *UpstreamResponseError, w http.ResponseWriter) {
	failedLoginsTotal.Inc()

	log.WithFields(log.Fields{
		"ip": r.RemoteAddr,
	}).Warn("Login failed")

	w.WriteHeader(http.StatusUnauthorized)

	// failures handled here are caused by the client (rejected by STS or by policy),
	// server faults are logged at error level where they occur
	if upstreamResponse != nil && upstreamResponse.ErrorMessage != "" {
		log.Warnf("Error: %s", upstreamResponse.ErrorMessage)
	}
}

func handleSuccessfulLogin(r *http.Request, upstreamResponse *UpstreamResponseSuccess, w http.ResponseWriter, audience string, keyMaterial *keyMaterialPrivate, claims map[string]interface{}) {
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

	signedToken, err := token.SignedString(keyMaterial.key)
	if err != nil {
		log.Errorf("Cannot sign token: %s", err)
		http.Error(w, "token could not be signed", http.StatusInternalServerError)
		return
	}

	successfulLoginsTotal.WithLabelValues(audienceLabels.value(audience)).Inc()

	log.WithFields(log.Fields{
		"sub": upstreamResponse.RoleArn,
		"aud": audience,
		"ip":  r.RemoteAddr,
	}).Info("Login successful")

	// Same response shape as the Vault login endpoint, so Vault clients keep working.
	secret := loginResponse{Auth: loginResponseAuth{ClientToken: signedToken}}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(secret); err != nil {
		log.Warnf("Could not write login response: %s", err)
	}
}
