package sdk

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"time"
)

// Token is a JWT issued by the server.
type Token struct {
	// Value is the raw JWT, to be sent as bearer token.
	Value string
	// Expiry is the token's exp claim, or zero if it has none. It is read without
	// verifying the signature and only meant for deciding when to get a new token.
	Expiry time.Time
}

// Valid reports whether the token is not empty and not expired. A token without
// expiry is considered valid.
func (t *Token) Valid() bool {
	return t != nil && t.Value != "" && (t.Expiry.IsZero() || time.Now().Before(t.Expiry))
}

// parseExpiry returns the exp claim of a JWT, or zero if it has none or the token is
// malformed. The signature is not verified.
func parseExpiry(jwt string) time.Time {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp json.Number `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == "" {
		return time.Time{}
	}
	exp, err := claims.Exp.Float64()
	if err != nil || exp <= 0 || math.IsInf(exp, 0) || exp > math.MaxInt64/2 {
		return time.Time{}
	}
	sec, frac := math.Modf(exp)
	return time.Unix(int64(sec), int64(frac*1e9))
}
