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
// lifecycle: bootstrap, pre-publishing, activation, retention, leader
// failover and cleanup.
//
// Pre-publishing happens for real: with interval 65m and prePublish 1h the
// leader creates the next key 5 minutes after the current key became active.
// That is long enough to observe the bootstrapped key alone, and short enough
// to wait for. Activation and cleanup are hours away by design, so the test
// moves the keys' active-at annotations into the past instead of waiting.
// Everything else (leader election, informers, JWKS, signing) is the real thing.
func TestKeyRotation(t *testing.T) {
	t.Parallel()
	const ns = rotationNamespace
	const nextKeyAfter = 5 * time.Minute // interval - prePublish

	setupReleaseNamespace(t, ns)
	values := releaseValues(localImage, 2)
	values["keyRotation"] = map[string]any{"interval": "65m", "prePublish": "1h", "retentionGrace": "1m"}
	if err := installRelease(suiteCtx, ns, filepath.Join(repoRoot, "chart"), values); err != nil {
		t.Fatal(err)
	}
	pods := forwardPods(t, ns, 2)

	// Bootstrap: two replicas, one leader, exactly one key.
	k1 := waitForKeys(t, ns, 1, time.Minute)[0]
	leader := waitForLeader(t, ns, pods)
	assertAllPods(t, pods, []string{k1.kid}, k1.kid)
	tokenK1 := pods[firstPod(pods)].issueToken(t, adminCreds)

	// Pre-publish: the next key is published right away, but not yet used for signing.
	t.Log("waiting for the leader to pre-publish the next key")
	keys := waitForKeys(t, ns, 2, time.Until(k1.activeAt.Add(nextKeyAfter))+3*time.Minute)
	k2 := keys[1]
	if until := time.Until(k2.activeAt); until < 50*time.Minute || until > 61*time.Minute {
		t.Errorf("new key activates in %s, want ~1h (prePublish)", until)
	}
	assertAllPods(t, pods, []string{k2.kid, k1.kid}, k1.kid)

	// Activation: all replicas switch to the new key, the old one stays published.
	// From here on the leader may pre-publish a third key at any time.
	t.Log("activating the pre-published key")
	setActiveAt(t, ns, k2.name, time.Now().Add(-time.Second))
	assertAllPodsPublish(t, pods, ns, []string{k1.kid, k2.kid}, nil, k2.kid)
	for pod, tg := range pods {
		if _, _, err := tg.jwks(t).verify(tokenK1); err != nil {
			t.Errorf("%s: token signed before the rotation is no longer valid: %v", pod, err)
		}
	}

	// Leader failover: the other replica takes over the lease. That it keeps
	// reconciling is shown by the retention and cleanup steps below.
	t.Logf("deleting the leader %s", leader)
	if err := k.run(suiteCtx, "kubectl", "-n", ns, "delete", "pod", leader, "--wait", "--timeout=120s"); err != nil {
		t.Fatal(err)
	}
	pods = forwardPods(t, ns, 2)
	newLeader := waitForLeader(t, ns, pods)
	if newLeader == leader {
		t.Fatalf("deleted pod %s is still the leader", leader)
	}
	t.Logf("new leader: %s", newLeader)
	for _, key := range []keySecret{k1, k2} {
		if _, err := findKey(ns, key.kid); err != nil {
			t.Fatalf("after the failover: %v", err)
		}
	}
	assertAllPodsPublish(t, pods, ns, []string{k1.kid, k2.kid}, nil, k2.kid)

	// Retention: the retired key must stay as long as tokens signed with it can be
	// valid, i.e. until the new key has been active for tokenTTL + retentionGrace.
	// Keys are ordered by activation, so k1 has to move back further than k2.
	t.Log("moving the activation into the past, but still within the retention window")
	activated := time.Now().Add(-(tokenTTL - 2*time.Minute))
	setActiveAt(t, ns, k1.name, activated.Add(-time.Hour))
	setActiveAt(t, ns, k2.name, activated)
	// k2 is now older than nextKeyAfter: the new leader creating k3 proves that it
	// reconciled with the moved annotations. The same reconcile plans deletions.
	keys = waitForKeys(t, ns, 3, 2*time.Minute)
	k3 := keys[2]
	if !k3.activeAt.After(time.Now()) {
		t.Fatalf("third key %s is active at %s, want in the future", k3.name, k3.activeAt)
	}
	// and the periodic reconcile does not delete it either
	consistently(t, 75*time.Second, "retired key within the retention window must be kept", func() error {
		_, err := findKey(ns, k1.kid)
		return err
	})
	assertAllPodsPublish(t, pods, ns, []string{k1.kid, k2.kid, k3.kid}, nil, k2.kid)
	for pod, tg := range pods {
		if _, _, err := tg.jwks(t).verify(tokenK1); err != nil {
			t.Errorf("%s: token signed with the retired key within the retention window is not valid: %v", pod, err)
		}
	}

	// Cleanup: once the new key has been active for longer than the token
	// lifetime plus retentionGrace, the leader deletes the retired key.
	t.Log("moving the activation past the retention window to trigger cleanup")
	activated = time.Now().Add(-(tokenTTL + 10*time.Minute))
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
	if keys, err := keySecrets(suiteCtx, ns); err != nil || len(keys) != 2 || keys[0].kid != k2.kid || keys[1].kid != k3.kid {
		t.Fatalf("after the cleanup want the keys k2, k3, got %v (err %v)", keys, err)
	}
	assertAllPodsPublish(t, pods, ns, []string{k2.kid, k3.kid}, []string{k1.kid}, k2.kid)
	for pod, tg := range pods {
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
			set, err := tryReadyJWKS(t, tg)
			if err != nil {
				return err
			}
			if !slices.Equal(set.kids(), wantKids) {
				return fmt.Errorf("jwks kids = %v", set.kids())
			}
			return trySignsWith(t, tg, set, signingKid)
		})
	}
}

// assertAllPodsPublish waits until every pod publishes all of wantKids and none
// of absentKids, and signs new tokens with signingKid. Other published keys are
// accepted if they are managed keys that are not active yet, i.e. a key the
// leader pre-published in the meantime.
func assertAllPodsPublish(t *testing.T, pods map[string]target, ns string, wantKids, absentKids []string, signingKid string) {
	t.Helper()
	for pod, tg := range pods {
		eventually(t, time.Minute, fmt.Sprintf("%s to publish %v but not %v and sign with %s", pod, wantKids, absentKids, signingKid), func(ctx context.Context) error {
			set, err := tryReadyJWKS(t, tg)
			if err != nil {
				return err
			}
			for _, kid := range wantKids {
				if !set.has(kid) {
					return fmt.Errorf("jwks kids = %v, missing %s", set.kids(), kid)
				}
			}
			for _, kid := range set.kids() {
				if slices.Contains(absentKids, kid) {
					return fmt.Errorf("jwks kids = %v, still contains %s", set.kids(), kid)
				}
				if slices.Contains(wantKids, kid) {
					continue
				}
				key, err := findKey(ns, kid)
				if err != nil {
					return fmt.Errorf("jwks kids = %v, unexpected %s: %w", set.kids(), kid, err)
				}
				if !key.activeAt.After(time.Now()) {
					return fmt.Errorf("jwks kids = %v, unexpected active key %s", set.kids(), kid)
				}
			}
			return trySignsWith(t, tg, set, signingKid)
		})
	}
}

// tryReadyJWKS returns the JWKS of a ready pod.
func tryReadyJWKS(t *testing.T, tg target) (jwks, error) {
	if resp, err := tg.request(t, http.MethodGet, "/readyz", "", nil); err != nil || resp.status != http.StatusOK {
		return jwks{}, fmt.Errorf("not ready: %v %d", err, resp.status)
	}
	return tg.tryJWKS(t)
}

// trySignsWith checks that tg issues tokens signed with kid that verify against set.
func trySignsWith(t *testing.T, tg target, set jwks, kid string) error {
	token, err := tg.tryIssueToken(t, developerCreds)
	if err != nil {
		return err
	}
	_, got, err := set.verify(token)
	if err != nil {
		return err
	}
	if got != kid {
		return fmt.Errorf("signed with %s, want %s", got, kid)
	}
	return nil
}

// findKey returns the managed key secret with the given kid.
func findKey(ns, kid string) (keySecret, error) {
	keys, err := keySecrets(suiteCtx, ns)
	if err != nil {
		return keySecret{}, err
	}
	for _, key := range keys {
		if key.kid == kid {
			return key, nil
		}
	}
	return keySecret{}, fmt.Errorf("no key secret with kid %s", kid)
}

// waitForLeader waits until exactly one of pods reports to be the leader and
// holds the key rotation lease, and returns its name.
func waitForLeader(t *testing.T, ns string, pods map[string]target) string {
	t.Helper()
	metrics := map[string]target{}
	for pod := range pods {
		metrics[pod] = forward(t, ns, "pod/"+pod, metricsPort)
	}
	var leader string
	eventually(t, 2*time.Minute, "exactly one leader", func(ctx context.Context) error {
		var leaders []string
		for pod, tg := range metrics {
			resp, err := tg.request(t, http.MethodGet, "/metrics", "", nil)
			if err != nil {
				return err
			}
			if resp.status != http.StatusOK {
				return fmt.Errorf("%s: /metrics status %d", pod, resp.status)
			}
			if strings.Contains(string(resp.body), "\naws_auth_jwt_key_rotation_leader 1\n") {
				leaders = append(leaders, pod)
			}
		}
		if len(leaders) != 1 {
			return fmt.Errorf("leaders: %v", leaders)
		}
		holder, err := k.output(ctx, "kubectl", "-n", ns, "get", "lease", releaseName+"-key-rotation", "-o", "jsonpath={.spec.holderIdentity}")
		if err != nil {
			return err
		}
		if holder != leaders[0] {
			return fmt.Errorf("lease held by %q, but %s reports to be the leader", holder, leaders[0])
		}
		leader = leaders[0]
		return nil
	})
	return leader
}

// setActiveAt moves the activation (and creation) time of a key secret.
func setActiveAt(t *testing.T, ns, secret string, at time.Time) {
	t.Helper()
	ts := at.UTC().Format(time.RFC3339)
	if err := k.run(suiteCtx, "kubectl", "-n", ns, "annotate", "secret", secret, "--overwrite",
		activeAtAnnotation+"="+ts, createdAnnotation+"="+ts); err != nil {
		t.Fatal(err)
	}
}

// setupReleaseNamespace prepares ns and dumps its state if the test fails.
func setupReleaseNamespace(t *testing.T, ns string) {
	t.Helper()
	if err := prepareNamespace(suiteCtx, ns); err != nil {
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
