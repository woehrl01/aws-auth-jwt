//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestKeyRotation runs two replicas and walks through the whole key
// lifecycle: bootstrap, pre-publishing, activation and cleanup.
//
// Pre-publishing happens for real: the release is installed with interval 3h,
// so bootstrap can be verified without the next key appearing, then upgraded
// to interval 61m with prePublish 1h (the minimum), which makes the leader
// create the next key about a minute after the first one became active. It
// then goes back to 3h, so no further key is due while the test continues.
// Activation and cleanup are hours away by design, so the test moves the
// key's active-at annotation into the past instead of waiting. Everything
// else (leader election, informers, JWKS, signing) is the real thing.
func TestKeyRotation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const ns = rotationNamespace

	setupReleaseNamespace(t, ns)
	install := func(interval string) {
		t.Helper()
		values := releaseValues(serverImageTag, 2)
		values["keyRotation"] = map[string]any{"interval": interval, "prePublish": "1h", "retentionGrace": "1m"}
		if err := installRelease(ctx, ns, filepath.Join(repoRoot, "chart"), values); err != nil {
			t.Fatal(err)
		}
	}
	// A long interval keeps pre-publishing hours away until bootstrap is verified.
	install("3h")
	pods := forwardPods(t, ns, 2)

	// Bootstrap: two replicas, one leader, exactly one key.
	k1 := waitForKeys(t, ns, 1, time.Minute)[0]
	eventually(t, time.Minute, "exactly one leader", func(ctx context.Context) error {
		var leaders []string
		for pod, tg := range pods {
			resp, err := tg.request(t, http.MethodGet, "/metrics", "", nil)
			if err != nil {
				return err
			}
			if strings.Contains(string(resp.body), "\naws_auth_jwt_key_rotation_leader 1\n") {
				leaders = append(leaders, pod)
			}
		}
		if len(leaders) != 1 {
			return fmt.Errorf("leaders: %v", leaders)
		}
		return nil
	})
	assertAllPods(t, pods, []string{k1.kid}, k1.kid)
	tokenK1 := pods[firstPod(pods)].issueToken(t, adminCreds)

	// Pre-publish: the next key is published right away, but not yet used for signing.
	// Shortening the interval to 61m makes it due a minute after k1 became active.
	t.Log("shortening the interval, waiting for the leader to pre-publish the next key")
	install("61m")
	pods = forwardPods(t, ns, 2)
	keys := waitForKeys(t, ns, 2, 4*time.Minute)
	k2 := keys[1]
	if until := time.Until(k2.activeAt); until < 50*time.Minute || until > 61*time.Minute {
		t.Errorf("new key activates in %s, want ~1h (prePublish)", until)
	}
	assertAllPods(t, pods, []string{k2.kid, k1.kid}, k1.kid)

	// Back to the long interval: with 61m a third key would be due a minute
	// after k2 activates and race the assertions below.
	install("3h")
	pods = forwardPods(t, ns, 2)
	assertAllPods(t, pods, []string{k2.kid, k1.kid}, k1.kid)

	// Activation: all replicas switch to the new key, the old one stays published.
	t.Log("activating the pre-published key")
	setActiveAt(t, ns, k2.name, time.Now().Add(-time.Second))
	assertAllPods(t, pods, []string{k2.kid, k1.kid}, k2.kid)
	for pod, tg := range pods {
		if _, _, err := tg.jwks(t).verify(tokenK1); err != nil {
			t.Errorf("%s: token signed before the rotation is no longer valid: %v", pod, err)
		}
	}

	// Cleanup: once the new key has been active for longer than the token
	// lifetime plus retentionGrace, the leader deletes the retired key.
	// Keys are ordered by activation, so k1 has to move back further than k2.
	t.Log("moving the activation into the past to trigger cleanup")
	activated := time.Now().Add(-(tokenTTL + 10*time.Minute))
	setActiveAt(t, ns, k1.name, activated.Add(-time.Hour))
	setActiveAt(t, ns, k2.name, activated)
	eventually(t, 3*time.Minute, "retired key secret to be deleted", func(ctx context.Context) error {
		keys, err := keySecrets(ctx, ns)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if key.kid == k1.kid {
				return fmt.Errorf("%s still exists", key.name)
			}
		}
		return nil
	})
	for pod, tg := range pods {
		eventually(t, time.Minute, pod+" to drop the retired key from its JWKS", func(ctx context.Context) error {
			set := tg.jwks(t)
			if set.has(k1.kid) {
				return fmt.Errorf("jwks still contains %s: %v", k1.kid, set.kids())
			}
			if !set.has(k2.kid) {
				return fmt.Errorf("jwks lacks the current key %s: %v", k2.kid, set.kids())
			}
			return nil
		})
		if _, kid := tg.jwks(t).mustVerify(t, tg.issueToken(t, developerCreds)); kid != k2.kid {
			t.Errorf("%s: token signed with kid %q, want %q", pod, kid, k2.kid)
		}
		if resp := tg.do(t, http.MethodGet, "/readyz", "", nil); resp.status != http.StatusOK {
			t.Errorf("%s: /readyz = %d", pod, resp.status)
		}
	}
}

// assertAllPods waits until every pod publishes exactly wantKids (in that
// order, newest first) and signs new tokens with signingKid.
func assertAllPods(t *testing.T, pods map[string]target, wantKids []string, signingKid string) {
	t.Helper()
	for pod, tg := range pods {
		eventually(t, time.Minute, fmt.Sprintf("%s to publish %v and sign with %s", pod, wantKids, signingKid), func(ctx context.Context) error {
			if resp, err := tg.request(t, http.MethodGet, "/readyz", "", nil); err != nil || resp.status != http.StatusOK {
				return fmt.Errorf("not ready: %v %d", err, resp.status)
			}
			set := tg.jwks(t)
			if !slices.Equal(set.kids(), wantKids) {
				return fmt.Errorf("jwks kids = %v", set.kids())
			}
			token, err := tg.tryIssueToken(t, developerCreds)
			if err != nil {
				return err
			}
			_, kid, err := set.verify(token)
			if err != nil {
				return err
			}
			if kid != signingKid {
				return fmt.Errorf("signed with %s", kid)
			}
			return nil
		})
	}
}

// setActiveAt moves the activation (and creation) time of a key secret.
func setActiveAt(t *testing.T, ns, secret string, at time.Time) {
	t.Helper()
	ts := at.UTC().Format(time.RFC3339)
	if err := k.run(context.Background(), "kubectl", "-n", ns, "annotate", "secret", secret, "--overwrite",
		activeAtAnnotation+"="+ts, createdAnnotation+"="+ts); err != nil {
		t.Fatal(err)
	}
}

// setupReleaseNamespace prepares ns and dumps its state if the test fails.
func setupReleaseNamespace(t *testing.T, ns string) {
	t.Helper()
	if err := prepareNamespace(context.Background(), ns); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			k.diagnostics(ns)
		}
	})
}

func firstPod(pods map[string]target) string {
	var names []string
	for name := range pods {
		names = append(names, name)
	}
	slices.Sort(names)
	return names[0]
}
