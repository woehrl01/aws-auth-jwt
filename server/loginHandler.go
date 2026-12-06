package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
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

// identity is an authenticated caller, independent of the login method.
type identity struct {
	// method is the login method, exposed to the policy as input.auth_method.
	method string
	// subject is the sub claim of the issued token.
	subject string
	// claims are method specific claims of the issued token.
	claims map[string]interface{}
	// policyInput is merged into the policy input, e.g. {"sts": {...}}.
	policyInput map[string]interface{}
	// notAfter, if set, caps the expiry of the issued token, so that it does not
	// outlive the credential it was issued for.
	notAfter time.Time
}

const authMethodAWS = "aws"

func awsIdentity(sts *UpstreamResponseSuccess) *identity {
	return &identity{
		method:  authMethodAWS,
		subject: sts.RoleArn,
		claims: map[string]interface{}{
			"account_id":   sts.AccountId,
			"user_id":      sts.UserId,
			"display_name": sts.DisplayName,
		},
		policyInput: map[string]interface{}{
			"sts": map[string]interface{}{
				"arn":        sts.RoleArn,
				"account_id": sts.AccountId,
				"user_id":    sts.UserId,
			},
		},
	}
}

type loginResponse struct {
	Auth loginResponseAuth `json:"auth"`
}

type loginResponseAuth struct {
	ClientToken string `json:"client_token"`
}

func (h *loginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestData, audience, ok := decodeLoginRequest(w, r, http.MethodPut)
	if !ok {
		return
	}

	claimedAccount := unverifiedAccountID(requestData)
	if !precheck(w, r, h.validator, requestData, audience, &precheckRequest{
		method: authMethodAWS,
		input:  awsPrecheckInput(claimedAccount),
	}) {
		return
	}

	upstreamCtx, cancel := context.WithTimeout(r.Context(), upstreamLoginTimeout)
	defer cancel()
	upstreamResponse := h.upstream.executeUpstreamLogin(upstreamCtx, requestData)

	if !upstreamResponse.LoginSucceeded {
		handleFailedLogin(r, upstreamResponse.Error, w)
		return
	}
	// the precheck decided on the account claimed by the access key id: it must be
	// the account STS verified
	if claimedAccount != "" && claimedAccount != upstreamResponse.Success.AccountId {
		handleFailedLogin(r, &UpstreamResponseError{
			ErrorMessage: fmt.Sprintf("The account %s derived from the access key id doesn't match the account %s verified by STS", claimedAccount, upstreamResponse.Success.AccountId),
		}, w)
		return
	}
	issueToken(w, r, h.keys, h.validator, requestData, audience, awsIdentity(upstreamResponse.Success))
}

// decodeLoginRequest checks method and content type, decodes the JSON body and
// determines the effective audience. If ok is false, the response has been written.
func decodeLoginRequest(w http.ResponseWriter, r *http.Request, methods ...string) (requestData map[string]interface{}, audience string, ok bool) {
	log.Debugf("Received request: %s", r.URL.Path)
	loginRequestsTotal.Inc()

	if !slices.Contains(methods, r.Method) {
		http.NotFound(w, r)
		return nil, "", false
	}

	// Check if the Content-Type is application/json
	if r.Header.Get("Content-Type") != "" {
		value, _ := header.ParseValueAndParams(r.Header, "Content-Type")
		if value != "application/json" {
			http.NotFound(w, r)
			return nil, "", false
		}
	}

	// Limit the request body to 1MB
	r.Body = http.MaxBytesReader(w, r.Body, 1048576)

	if err := json.NewDecoder(r.Body).Decode(&requestData); err != nil {
		http.Error(w, "Request body could not be decoded into JSON", http.StatusBadRequest)
		return nil, "", false
	}

	log.Debugf("Request data: %v", redactRequestData(requestData))

	audience, err := effectiveAudience(requestData)
	if err != nil {
		log.WithFields(log.Fields{"ip": r.RemoteAddr}).Warnf("Invalid login request: %s", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, "", false
	}
	return requestData, audience, true
}

// precheck asks the policy whether the unverified request may proceed to the
// verification of its credential. If not, it writes the response and returns false.
func precheck(w http.ResponseWriter, r *http.Request, v validator, requestData map[string]interface{}, audience string, req *precheckRequest) bool {
	if v.Precheck(requestData, audience, req) {
		return true
	}
	precheckDeniedTotal.WithLabelValues(req.method).Inc()
	handleFailedLogin(r, &UpstreamResponseError{
		ErrorMessage: "Login denied by the policy's precheck",
	}, w)
	return false
}

// issueToken asks the policy whether the authenticated caller may get a token for
// audience and, if so, signs and writes it.
func issueToken(w http.ResponseWriter, r *http.Request, keys keyProvider, v validator, requestData map[string]interface{}, audience string, id *identity) {
	validationResult := v.HasAccess(requestData, audience, id)
	if !validationResult.Allowed {
		handleFailedLogin(r, &UpstreamResponseError{
			ErrorMessage: "User is not allowed to receive a JWT token based on policy evaluation",
		}, w)
		return
	}
	keyMaterial, err := keys.signingKey()
	if err != nil {
		log.Errorf("Cannot sign token: %s", err)
		http.Error(w, "no signing key available", http.StatusServiceUnavailable)
		return
	}
	handleSuccessfulLogin(r, id, w, audience, keyMaterial, validationResult.AdditionalClaims)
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

// isCredentialField reports whether a request field carries a credential: the iam_*
// fields carry the signed STS request (including credentials and the signature), jwt
// carries the Kubernetes service account token.
func isCredentialField(key string) bool {
	return strings.HasPrefix(key, "iam_") || key == "jwt"
}

// redactRequestData returns a copy of the request data that is safe to log.
func redactRequestData(requestData map[string]interface{}) map[string]interface{} {
	redacted := make(map[string]interface{}, len(requestData))
	for key, value := range requestData {
		if isCredentialField(key) {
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

func handleSuccessfulLogin(r *http.Request, id *identity, w http.ResponseWriter, audience string, keyMaterial *keyMaterialPrivate, claims map[string]interface{}) {
	now := time.Now()
	expiry := now.Add(settings.tokenExpirationDuration)
	if !id.notAfter.IsZero() && id.notAfter.Before(expiry) {
		expiry = id.notAfter
	}
	// The credential may have expired within the verifier's clock skew leeway, or
	// during the policy evaluation. Never extend it: refuse to issue a token that
	// would already be expired.
	if expiry.Unix() <= now.Unix() {
		handleFailedLogin(r, &UpstreamResponseError{
			ErrorMessage: "The credential expired, refusing to issue an already expired token",
		}, w)
		return
	}
	// The claims follow the JWT profile for OAuth 2.0 access tokens (RFC 9068).
	// The workload is its own client, so client_id equals sub.
	jwtClaims := jwt.MapClaims{
		"sub":       id.subject,
		"client_id": id.subject,
		"iss":       settings.issuer,
		"aud":       audience,
		"kid":       keyMaterial.keyID,
		"jti":       rand.Text(),
		"iat":       now.Unix(),
		"exp":       expiry.Unix(),
		"nbf":       now.Unix(),
	}
	for key, value := range id.claims {
		jwtClaims[key] = value
	}

	// Add custom claims
	for key, value := range claims {
		if _, exists := jwtClaims[key]; exists {
			log.Warnf("Claim %s already exists, skipping", key)
			continue
		}
		jwtClaims[key] = value
	}

	// Create the JWT token with the claims, signed with the algorithm of the key
	method := jwt.GetSigningMethod(keyMaterial.algorithm)
	if method == nil {
		log.Errorf("Cannot sign token: unsupported signing algorithm %q of key %s", keyMaterial.algorithm, keyMaterial.keyID)
		http.Error(w, "token could not be signed", http.StatusInternalServerError)
		return
	}
	token := jwt.NewWithClaims(method, jwtClaims)

	token.Header["kid"] = keyMaterial.keyID
	// explicit typing (RFC 9068 section 2.1, RFC 8725 section 3.11), so the token
	// can't be mistaken for another kind of JWT
	token.Header["typ"] = "at+jwt"

	signedToken, err := token.SignedString(keyMaterial.key)
	if err != nil {
		log.Errorf("Cannot sign token: %s", err)
		http.Error(w, "token could not be signed", http.StatusInternalServerError)
		return
	}

	successfulLoginsTotal.WithLabelValues(audienceLabels.value(audience)).Inc()

	log.WithFields(log.Fields{
		"sub":    id.subject,
		"aud":    audience,
		"method": id.method,
		"ip":     r.RemoteAddr,
	}).Info("Login successful")

	// Same response shape as the Vault login endpoint, so Vault clients keep working.
	secret := loginResponse{Auth: loginResponseAuth{ClientToken: signedToken}}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(secret); err != nil {
		log.Warnf("Could not write login response: %s", err)
	}
}
