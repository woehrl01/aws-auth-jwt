package sdk

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func jwtWithPayload(payload string) string {
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"
}

func TestParseExpiryNumbersOnly(t *testing.T) {
	for _, payload := range []string{
		`{"exp":"1767323045"}`, // a string, like JS, PHP and .NET: no expiry
		`{"exp":true}`,
		`{"exp":null}`,
		`{"exp":[1]}`,
		`{"exp":0}`,
		`{"exp":-1}`,
		`{"exp":1e400}`,
		`{"exp":253402300800}`, // after 9999-12-31T23:59:59Z
	} {
		if got := parseExpiry(jwtWithPayload(payload)); !got.IsZero() {
			t.Errorf("%s: exp = %v, want zero", payload, got)
		}
	}
	for payload, want := range map[string]time.Time{
		`{"exp":1767323045.5,"n":"x"}`: time.Unix(1767323045, 500_000_000),
		`{"exp":253402300799}`:         time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	} {
		if got := parseExpiry(jwtWithPayload(payload)); !got.Equal(want) {
			t.Errorf("%s: exp = %v, want %v", payload, got, want)
		}
	}
}

func TestParseIssuedAt(t *testing.T) {
	for _, payload := range []string{`{"exp":1767323045}`, `{"iat":"1767323045"}`, `{"iat":0}`, `{"iat":253402300800}`} {
		if got := parseIssuedAt(jwtWithPayload(payload)); !got.IsZero() {
			t.Errorf("%s: iat = %v, want zero", payload, got)
		}
	}
	if got, want := parseIssuedAt(jwtWithPayload(`{"iat":1767323045.5}`)), time.Unix(1767323045, 500_000_000); !got.Equal(want) {
		t.Errorf("iat = %v, want %v", got, want)
	}
}

func TestTokenFormatRedactsValue(t *testing.T) {
	const secret = "eyJhbGciOiJub25lIn0.c2VjcmV0.c2ln"
	tok := &Token{Value: secret, Expiry: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, v := range []any{tok, *tok} {
			got := fmt.Sprintf(verb, v)
			if strings.Contains(got, secret) || strings.Contains(got, "c2VjcmV0") || strings.Contains(got, fmt.Sprintf("%x", secret)) {
				t.Errorf("%s leaks the token: %s", verb, got)
			}
			if !strings.Contains(got, "REDACTED") {
				t.Errorf("%s: %s, want a redacted value", verb, got)
			}
		}
	}
	if got := tok.String(); !strings.Contains(got, "2026-01-02T03:04:05Z") {
		t.Errorf("String() = %s, want the expiry", got)
	}
	if tok.Value != secret {
		t.Error("the raw value must stay accessible")
	}
}
