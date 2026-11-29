//go:build e2e

package e2e

import (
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
			absentClaims: []string{"customerid", "someclaim"},
		},
		{
			name:       "IAM user with role uses role as audience",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"role": "awesome-role"},
			wantStatus: http.StatusOK,
			wantClaims: map[string]any{
				"sub":        developerArn,
				"aud":        "awesome-role",
				"account_id": accountID,
				"customerid": float64(1234),
			},
			absentClaims: []string{"admin"},
		},
		{
			name:       "audience takes precedence over role",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"role": "awesome-role", "audience": "my-audience"},
			wantStatus: http.StatusOK,
			wantClaims: map[string]any{"aud": "my-audience", "azp": "my-audience", "customerid": float64(1234)},
		},
		{
			name:       "requested claim is mapped by policy",
			creds:      func() *credentials.Credentials { return developerCreds },
			extra:      map[string]any{"someclaim": "ABC"},
			wantStatus: http.StatusOK,
			wantClaims: map[string]any{"someclaim": "ABC", "aud": "generic"},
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

			claims, _ := app.jwks(t).mustVerify(t, clientToken(t, resp))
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
		{
			name:        "unsupported IAM request method",
			method:      http.MethodPut,
			contentType: "application/json",
			body:        `{"iam_http_request_method":"DELETE","iam_request_url":"aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8=","iam_request_body":"","iam_request_headers":{}}`,
			wantStatus:  http.StatusUnauthorized,
		},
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
