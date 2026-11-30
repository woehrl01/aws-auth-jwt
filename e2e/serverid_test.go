//go:build e2e

package e2e

import (
	"net/http"
	"path/filepath"
	"testing"
)

const (
	iamServerID       = "aws-auth-jwt.e2e.example.com"
	iamServerIDHeader = "X-Vault-AWS-IAM-Server-ID"
)

// TestIAMServerID checks the binding of login requests to this server via the
// signed X-Vault-AWS-IAM-Server-ID header (jwt.iamServerId). Without it, a
// signed login request sent to any other service accepting Vault style AWS
// logins could be replayed here.
func TestIAMServerID(t *testing.T) {
	t.Parallel()
	const ns = serverIDNamespace

	setupReleaseNamespace(t, ns)
	values := releaseValues(localImage, 1)
	values["jwt"].(map[string]any)["iamServerId"] = iamServerID
	if err := installRelease(suiteCtx, ns, filepath.Join(repoRoot, "chart"), values); err != nil {
		t.Fatal(err)
	}
	tg := forward(t, ns, "svc/"+releaseName, apiPort)
	if err := waitForHTTP(suiteCtx, tg.url+"/readyz"); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		request    func(t *testing.T) map[string]any
		wantStatus int
	}{
		{
			name:       "without header",
			request:    func(t *testing.T) map[string]any { return loginRequest(t, developerCreds, nil) },
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "with wrong header",
			request: func(t *testing.T) map[string]any {
				return loginRequestWithServerID(t, developerCreds, "other-server.example.com", nil)
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			// the right value, but added after signing: it could have been added by anyone
			name: "with unsigned header",
			request: func(t *testing.T) map[string]any {
				data := loginRequest(t, developerCreds, nil)
				setRequestHeader(t, data, iamServerIDHeader, iamServerID)
				return data
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "with right header",
			request: func(t *testing.T) map[string]any {
				return loginRequestWithServerID(t, developerCreds, iamServerID, nil)
			},
			wantStatus: http.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := tg.login(t, tt.request(t))
			if resp.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d, body: %s", resp.status, tt.wantStatus, resp.body)
			}
			if tt.wantStatus == http.StatusOK {
				tg.jwks(t).mustVerify(t, clientToken(t, resp))
			}
		})
	}

	// the release without jwt.iamServerId does not require the header, but accepts it
	t.Run("not configured", func(t *testing.T) {
		resp := app.login(t, loginRequestWithServerID(t, developerCreds, iamServerID, nil))
		if resp.status != http.StatusOK {
			t.Fatalf("status = %d, want %d, body: %s", resp.status, http.StatusOK, resp.body)
		}
	})
}
