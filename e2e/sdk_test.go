//go:build e2e

package e2e

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awsv1creds "github.com/aws/aws-sdk-go/aws/credentials"

	"github.com/woehrl01/aws-auth-jwt/sdk"
)

// sdkCreds converts the suite's credentials for the Go SDK.
func sdkCreds(t *testing.T, creds *awsv1creds.Credentials) aws.CredentialsProvider {
	t.Helper()
	v, err := creds.Get()
	if err != nil {
		t.Fatal(err)
	}
	return credentials.NewStaticCredentialsProvider(v.AccessKeyID, v.SecretAccessKey, v.SessionToken)
}

// TestSDK gets tokens through the Go SDK from a real server.
func TestSDK(t *testing.T) {
	ctx := suiteCtx

	t.Run("Login with audience and claims", func(t *testing.T) {
		tok, err := sdk.Login(ctx, app.url,
			sdk.WithCredentials(sdkCreds(t, developerCreds)),
			sdk.WithAudience("awesome-role"),
			sdk.WithClaims(map[string]string{"someclaim": "hello"}))
		if err != nil {
			t.Fatal(err)
		}
		claims, _ := app.jwks(t).mustVerify(t, tok.Value)
		for name, want := range map[string]any{
			"aud":                 "awesome-role",
			"customerid":          float64(1234),
			"audience_customerid": float64(5678),
			"someclaim":           "hello",
		} {
			if claims[name] != want {
				t.Errorf("claim %s = %v, want %v", name, claims[name], want)
			}
		}
		if exp, _ := claims.GetExpirationTime(); exp == nil || !tok.Expiry.Equal(exp.Time) {
			t.Errorf("Expiry = %v, want the exp claim %v", tok.Expiry, exp)
		}
	})

	t.Run("Login rejected by policy", func(t *testing.T) {
		_, err := sdk.Login(ctx, app.url, sdk.WithCredentials(sdkCreds(t, untrustedCreds)))
		var le *sdk.LoginError
		if !errors.As(err, &le) || le.StatusCode != http.StatusUnauthorized || le.Temporary() {
			t.Errorf("want a permanent 401 LoginError, got %v", err)
		}
	})

	t.Run("TokenSource transport", func(t *testing.T) {
		src := sdk.NewTokenSource(app.url, sdk.WithCredentials(sdkCreds(t, adminCreds)))
		keys := app.jwks(t)

		var verifyErr error
		var calls int
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			_, _, verifyErr = keys.verify(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		}))
		defer api.Close()

		client := &http.Client{Transport: src.Transport(nil)}
		for range 2 {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, api.URL, nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if verifyErr != nil {
				t.Fatalf("API received an invalid token: %v", verifyErr)
			}
		}
		first, _ := src.Token(context.Background())
		second, _ := src.Token(context.Background())
		if calls != 2 || first != second {
			t.Errorf("want 2 calls sharing one cached token, got %d calls", calls)
		}
	})
}
