package sdk

import (
	"fmt"
	"net/http"
)

// LoginError is returned when the server rejects a login (a non-2xx response).
type LoginError struct {
	// StatusCode is the HTTP status of the response, for example 401 when STS or the
	// server's policy rejected the identity.
	StatusCode int
	// Message is the (truncated) response body, if any.
	Message string
}

func (e *LoginError) Error() string {
	msg := fmt.Sprintf("aws-auth-jwt: login failed: %d %s", e.StatusCode, http.StatusText(e.StatusCode))
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// Temporary reports whether retrying the same login may succeed (429 and 5xx).
func (e *LoginError) Temporary() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}
