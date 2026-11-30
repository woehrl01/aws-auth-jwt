//go:build e2e

package e2e

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	// permissiveAudience is the only thing permissivePolicy checks: anyone can ask
	// for it, so the policy issues tokens to every AWS account.
	permissiveAudience = "permissive-api"
	permissivePolicy   = `package awsauthjwt.authz

import future.keywords.if

default allow := false

allow if input.audience == "` + permissiveAudience + `"
`
	permissiveFatal = "logins of any AWS account / cluster"
	// plainIssuer is not an https URL, so the release serves no discovery document.
	plainIssuer = "e2e-issuer"
)

// TestPermissivePolicy checks that the server refuses to start with a policy that
// allows any AWS account, unless opa.allowPermissivePolicy is set. Its release
// also has an issuer that is not an https URL, which disables OIDC discovery.
func TestPermissivePolicy(t *testing.T) {
	t.Parallel()
	const ns = permissiveNamespace

	setupReleaseNamespace(t, ns)
	values := releaseValues(localImage, 1)
	values["opa"] = map[string]any{"policyInline": permissivePolicy}
	values["jwt"].(map[string]any)["issuer"] = plainIssuer
	// without --wait: the pod never becomes ready
	if err := helmUpgrade(suiteCtx, ns, filepath.Join(repoRoot, "chart"), values); err != nil {
		t.Fatal(err)
	}

	t.Run("refuses to start", func(t *testing.T) {
		eventually(t, 2*time.Minute, "the server to exit with the permissive policy error", func(ctx context.Context) error {
			restarts, err := k.output(ctx, "kubectl", "-n", ns, "get", "pods", "-l", "app.kubernetes.io/instance="+releaseName,
				"-o", "jsonpath={.items[*].status.containerStatuses[*].restartCount}")
			if err != nil {
				return err
			}
			if n, err := strconv.Atoi(strings.TrimSpace(restarts)); err != nil || n < 1 {
				return fmt.Errorf("restart count %q, want >= 1", restarts)
			}
			if logs := podLogs(ctx, ns); !strings.Contains(logs, permissiveFatal) {
				return errors.New("restarted, but the logs don't contain the permissive policy error")
			}
			return nil
		})
		if pods, err := readyPods(suiteCtx, ns); err != nil || len(pods) != 0 {
			t.Errorf("ready pods %v (err %v), want none", pods, err)
		}
	})
	if t.Failed() {
		return
	}

	t.Run("starts if allowed", func(t *testing.T) {
		values["opa"].(map[string]any)["allowPermissivePolicy"] = true
		if err := installRelease(suiteCtx, ns, filepath.Join(repoRoot, "chart"), values); err != nil {
			t.Fatal(err)
		}
		tg := forward(t, ns, "svc/"+releaseName, apiPort)
		if err := waitForHTTP(suiteCtx, tg.url+"/readyz"); err != nil {
			t.Fatal(err)
		}
		if logs := podLogs(suiteCtx, ns); !strings.Contains(logs, "ALLOW_PERMISSIVE_POLICY=true") {
			t.Errorf("no warning about the permissive policy in the logs")
		}

		resp := tg.login(t, loginRequest(t, developerCreds, map[string]any{"role": permissiveAudience}))
		if resp.status != http.StatusOK {
			t.Fatalf("login status = %d, body: %s", resp.status, resp.body)
		}
		claims, _, err := tg.jwks(t).verifyIssuer(clientToken(t, resp), plainIssuer)
		if err != nil {
			t.Fatalf("verify token: %v", err)
		}
		if claims["aud"] != permissiveAudience {
			t.Errorf("aud = %v, want %q", claims["aud"], permissiveAudience)
		}
		if resp := tg.login(t, loginRequest(t, developerCreds, map[string]any{"role": "other-api"})); resp.status != http.StatusUnauthorized {
			t.Errorf("login for another audience: status = %d, want 401, body: %s", resp.status, resp.body)
		}

		// the issuer is no https URL, so there is no discovery document
		if resp := tg.do(t, http.MethodGet, "/.well-known/openid-configuration", "", nil); resp.status != http.StatusNotFound {
			t.Errorf("discovery status = %d, want 404, body: %s", resp.status, resp.body)
		}
	})
}

// podLogs returns the logs of the current and the previous containers of the
// release in ns. Errors are ignored: a container may not have run (yet).
func podLogs(ctx context.Context, ns string) string {
	var logs strings.Builder
	for _, previous := range []bool{false, true} {
		args := []string{"-n", ns, "logs", "-l", "app.kubernetes.io/instance=" + releaseName, "--tail", "-1", "--previous=" + strconv.FormatBool(previous)}
		out, _ := k.output(ctx, "kubectl", args...)
		logs.WriteString(out)
	}
	return logs.String()
}
