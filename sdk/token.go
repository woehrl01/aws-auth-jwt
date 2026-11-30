package sdk

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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

// maxExpiry is 9999-12-31T23:59:59Z, the largest exp the SDKs of all languages accept.
const maxExpiry = 253402300799

// redacted replaces the token value in formatted output.
const redacted = "REDACTED"

// String returns a description of the token for logs, without its value.
func (t Token) String() string {
	return fmt.Sprintf("Token{Value: %s, Expiry: %s}", redacted, t.formatExpiry())
}

// GoString is like String, for %#v.
func (t Token) GoString() string {
	return fmt.Sprintf("sdk.Token{Value: %q, Expiry: %s}", redacted, t.formatExpiry())
}

// Format keeps the value out of every fmt verb (%v, %+v, %s, %d, ...); use Value to
// get it.
func (t Token) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, t.GoString())
		return
	}
	_, _ = io.WriteString(f, t.String())
}

func (t Token) formatExpiry() string {
	if t.Expiry.IsZero() {
		return "none"
	}
	return t.Expiry.UTC().Format(time.RFC3339Nano)
}

// parseExpiry returns the exp claim of a JWT, or zero if it has none or the token is
// malformed. The signature is not verified.
func parseExpiry(jwt string) time.Time {
	return parseNumericDate(jwt, "exp")
}

// parseIssuedAt returns the iat claim of a JWT, parsed like exp by [parseExpiry], or zero.
// The signature is not verified.
func parseIssuedAt(jwt string) time.Time {
	return parseNumericDate(jwt, "iat")
}

// parseNumericDate returns a NumericDate claim of a JWT, or zero if it is missing,
// malformed or out of range.
func parseNumericDate(jwt, claim string) time.Time {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}
	}
	raw, ok := claims[claim]
	if !ok {
		return time.Time{}
	}
	// a JSON number; anything else (a string, too) fails to decode: no date
	var num *float64
	if err := json.Unmarshal(raw, &num); err != nil || num == nil {
		return time.Time{}
	}
	v := *num
	if v <= 0 || math.IsInf(v, 0) || math.IsNaN(v) || v > maxExpiry {
		return time.Time{}
	}
	sec, frac := math.Modf(v)
	return time.Unix(int64(sec), int64(frac*1e9))
}
