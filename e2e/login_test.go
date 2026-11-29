//go:build e2e

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws/credentials"
)

func TestLogin(t *testing.T) {
	adminArn := "arn:aws:iam::" + accountID + ":role/admin"
	developerArn := "arn:aws:iam::" + accountID + ":user/developer"

	tests := []struct {
		name       string
		creds      func() *credentials.Credentials
		extra      map[string]any
		wantStatus int
		// wantClaims must be present in the issued token with exactly these values.
		wantClaims map[string]any
		// absentClaims must not be present in the issued token.
		absentClaims []string
		// rejectedClaims must not have these values in the issued token.
		rejectedClaims map[string]any
	}{
		{
			name:       "assumed role gets token with default audience and policy claims",
			creds:      func() *credentials.Credentials { return adminCreds },
			wantStatus: http.StatusOK,
			wantClaims: map[string]any{
				"sub":        adminArn,
				"iss":        issuer,
				"aud":        "generic",
				"azp":        "generic",
				"account_id": accountID,
				"admin":      true,
			},
			absentClaims: []string{"customerid", "audience_customerid", "someclaim"},
		},
		{
			name:       "IAM user with role uses role as audience",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"role": "awesome-role"},
			wantStatus: http.StatusOK,
			wantClaims: map[string]any{
				"sub":                 developerArn,
				"aud":                 "awesome-role",
				"azp":                 "awesome-role",
				"account_id":          accountID,
				"customerid":          float64(1234),
				"audience_customerid": float64(5678),
			},
			absentClaims: []string{"admin"},
		},
		{
			// input.audience is what the policy sees, so a policy written against
			// it matches the aud of the token even if no role is requested
			name:         "audience only is the policy's input.audience",
			creds:        func() *credentials.Credentials { return developerCreds },
			extra:        map[string]any{"audience": "awesome-role"},
			wantStatus:   http.StatusOK,
			wantClaims:   map[string]any{"aud": "awesome-role", "azp": "awesome-role", "audience_customerid": float64(5678)},
			absentClaims: []string{"customerid"},
		},
		{
			name:       "same audience and role",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"role": "awesome-role", "audience": "awesome-role"},
			wantStatus: http.StatusOK,
			wantClaims: map[string]any{"aud": "awesome-role", "customerid": float64(1234), "audience_customerid": float64(5678)},
		},
		{
			// formerly the audience silently won, while the policy decided on the role
			name:       "conflicting audience and role",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"role": "awesome-role", "audience": "my-audience"},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "audience of wrong type",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"audience": 42},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "role of wrong type",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"role": []string{"awesome-role"}},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "policy denies by input.audience",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"audience": "forbidden-audience"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "requested claim is mapped by policy",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"someclaim": "ABC"},
			wantStatus: http.StatusOK,
			wantClaims: map[string]any{"someclaim": "ABC", "aud": "generic"},
		},
		{
			// the policy returns sub, iss, aud, azp, kid, iat, nbf and exp claims; exp is checked below
			name:       "policy cannot override reserved claims",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"inject_reserved": true},
			wantStatus: http.StatusOK,
			wantClaims: map[string]any{
				"sub":        developerArn,
				"iss":        issuer,
				"aud":        "generic",
				"azp":        "generic",
				"account_id": accountID,
			},
			rejectedClaims: map[string]any{"kid": "injected", "iat": "injected", "nbf": "injected"},
		},
		{
			name:       "identity rejected by policy",
			creds:      func() *credentials.Credentials { return untrustedCreds },
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "access key unknown to STS",
			creds: func() *credentials.Credentials {
				return credentials.NewStaticCredentials("AKIAE2EUNKNOWN000001", "secret", "")
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "request signed with wrong secret",
			creds: func() *credentials.Credentials {
				return credentials.NewStaticCredentials(developerAccessKeyID, "wrong-secret", "")
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "temporary credentials without session token",
			creds: func() *credentials.Credentials {
				v, _ := adminCreds.Get()
				return credentials.NewStaticCredentials(v.AccessKeyID, v.SecretAccessKey, "")
			},
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := app.login(t, loginRequest(t, tt.creds(), tt.extra))
			if resp.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d, body: %s", resp.status, tt.wantStatus, resp.body)
			}
			if tt.wantStatus != http.StatusOK {
				return
			}

			claims, kid := app.jwks(t).mustVerify(t, clientToken(t, resp))
			if got, ok := claims["kid"]; ok && got != kid {
				t.Errorf("claim kid = %#v, want the header kid %q", got, kid)
			}
			for k, want := range tt.wantClaims {
				if got, ok := claims[k]; !ok || got != want {
					t.Errorf("claim %q = %#v, want %#v", k, got, want)
				}
			}
			for _, k := range tt.absentClaims {
				if v, ok := claims[k]; ok {
					t.Errorf("claim %q unexpectedly present: %#v", k, v)
				}
			}
			for k, rejected := range tt.rejectedClaims {
				if got := claims[k]; got == rejected {
					t.Errorf("claim %q = %#v, must not be overridden by the policy", k, got)
				}
			}

			exp, err := claims.GetExpirationTime()
			if err != nil || exp == nil {
				t.Fatalf("exp claim missing or invalid: %v", err)
			}
			if ttl := time.Until(exp.Time); ttl <= 14*time.Minute || ttl > 15*time.Minute+time.Minute {
				t.Errorf("token ttl = %s, want ~15m", ttl)
			}
		})
	}
}

func TestLoginRequestValidation(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		contentType string
		body        string
		wantStatus  int
	}{
		{name: "GET is not supported", method: http.MethodGet, wantStatus: http.StatusNotFound},
		{name: "POST is not supported", method: http.MethodPost, contentType: "application/json", body: "{}", wantStatus: http.StatusNotFound},
		{name: "non JSON content type", method: http.MethodPut, contentType: "text/plain", body: "{}", wantStatus: http.StatusNotFound},
		{name: "invalid JSON", method: http.MethodPut, contentType: "application/json", body: "{not-json", wantStatus: http.StatusBadRequest},
		{name: "empty login data", method: http.MethodPut, contentType: "application/json", body: "{}", wantStatus: http.StatusUnauthorized},
		{name: "JSON with charset parameter", method: http.MethodPut, contentType: "application/json; charset=utf-8", body: "{}", wantStatus: http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			if tt.body != "" {
				body = []byte(tt.body)
			}
			resp := app.do(t, tt.method, "/v1/auth/aws/login", tt.contentType, body)
			if resp.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d, body: %s", resp.status, tt.wantStatus, resp.body)
			}
		})
	}
}

// TestLoginTamperedRequest starts from a validly signed login request and
// changes one part of it per case. None of the changes may result in a token.
func TestLoginTamperedRequest(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	tests := []struct {
		name       string
		tamper     func(t *testing.T, data map[string]any)
		wantStatus int
	}{
		{
			// baseline: proves that the other cases fail because of the change only
			name:       "untampered",
			tamper:     func(*testing.T, map[string]any) {},
			wantStatus: http.StatusOK,
		},
		{
			name:       "method GET",
			tamper:     func(_ *testing.T, d map[string]any) { d["iam_http_request_method"] = http.MethodGet },
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "method DELETE",
			tamper:     func(_ *testing.T, d map[string]any) { d["iam_http_request_method"] = http.MethodDelete },
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "body with another action",
			tamper: func(_ *testing.T, d map[string]any) {
				d["iam_request_body"] = b64([]byte("Action=GetSessionToken&Version=2011-06-15"))
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			// The request is still sent to sts.amazonaws.com, but with the Host of
			// the URL, which does not match the signature.
			name: "URL of another host",
			tamper: func(_ *testing.T, d map[string]any) {
				d["iam_request_url"] = b64([]byte("https://sts.evil.example.com/"))
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			// The Host sent to STS is taken from iam_request_url (Go's HTTP client
			// ignores a Host entry in the headers), so a forged Host header cannot
			// redirect or alter the signed request: it stays valid. A forged host
			// is only possible through the URL, see the case above.
			name: "Host header in the request headers is ignored",
			tamper: func(t *testing.T, d map[string]any) {
				setRequestHeader(t, d, "Host", "sts.evil.example.com")
			},
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := loginRequest(t, developerCreds, nil)
			tt.tamper(t, data)
			resp := app.login(t, data)
			if resp.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d, body: %s", resp.status, tt.wantStatus, resp.body)
			}
			if tt.wantStatus == http.StatusOK {
				app.jwks(t).mustVerify(t, clientToken(t, resp))
			}
		})
	}
}

// setRequestHeader sets a header in the base64 encoded iam_request_headers of a login payload.
func setRequestHeader(t *testing.T, data map[string]any, name, value string) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(data["iam_request_headers"].(string))
	if err != nil {
		t.Fatal(err)
	}
	headers := http.Header{}
	if err := json.Unmarshal(raw, &headers); err != nil {
		t.Fatal(err)
	}
	headers.Set(name, value)
	if raw, err = json.Marshal(headers); err != nil {
		t.Fatal(err)
	}
	data["iam_request_headers"] = base64.StdEncoding.EncodeToString(raw)
}
