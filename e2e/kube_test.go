//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// kube runs kubectl/helm commands against the e2e kind cluster.
type kube struct {
	kubeconfig string
}

func (k *kube) env() []string { return []string{"KUBECONFIG=" + k.kubeconfig} }

func (k *kube) run(ctx context.Context, name string, args ...string) error {
	return execCmd(ctx, "", k.env(), nil, name, args...)
}

func (k *kube) apply(ctx context.Context, manifest string) error {
	return execCmd(ctx, "", k.env(), strings.NewReader(manifest), "kubectl", "apply", "-f", "-")
}

func (k *kube) output(ctx context.Context, name string, args ...string) (string, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), k.env()...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, stderr.String())
	}
	return string(out), nil
}

func (k *kube) getJSON(ctx context.Context, out any, args ...string) error {
	data, err := k.output(ctx, "kubectl", append(args, "-o", "json")...)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(data), out)
}

var forwardRe = regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+)`)

// portForward forwards a random local port to the given resource and port and
// returns the local address.
func (k *kube) portForward(ctx context.Context, ns, resource string, port int) (string, func(), error) {
	cmd := exec.CommandContext(ctx, "kubectl", "-n", ns, "port-forward", resource,
		fmt.Sprintf("0:%d", port), "--address", "127.0.0.1")
	cmd.Env = append(os.Environ(), k.env()...)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", nil, err
	}
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	stop := func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}

	portCh := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if m := forwardRe.FindStringSubmatch(scanner.Text()); m != nil {
				portCh <- m[1]
				break
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
	}()

	select {
	case p := <-portCh:
		return "127.0.0.1:" + p, stop, nil
	case <-time.After(30 * time.Second):
		stop()
		return "", nil, fmt.Errorf("timed out waiting for port-forward to %s/%s", ns, resource)
	}
}

// diagnostics prints cluster state and logs to help debugging failures.
func (k *kube) diagnostics(namespaces ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, ns := range namespaces {
		logf("---- diagnostics for namespace %s ----", ns)
		_ = k.run(ctx, "kubectl", "-n", ns, "get", "all,secrets,leases,configmaps", "-o", "wide")
		_ = k.run(ctx, "kubectl", "-n", ns, "get", "events", "--sort-by=.lastTimestamp")
		selector := "app.kubernetes.io/instance=" + releaseName
		switch ns {
		case flociNamespace:
			selector = "app=floci"
		case "kube-system":
			// CoreDNS serves the sts.amazonaws.com rewrite
			selector = "k8s-app=kube-dns"
			_ = k.run(ctx, "kubectl", "-n", ns, "get", "configmap", "coredns", "-o", "yaml")
		case "cert-manager":
			selector = "app.kubernetes.io/instance=cert-manager"
		}
		_ = k.run(ctx, "kubectl", "-n", ns, "logs", "-l", selector, "--prefix", "--tail", "200", "--all-containers", "--max-log-requests", "10")
		_ = k.run(ctx, "kubectl", "-n", ns, "logs", "-l", selector, "--prefix", "--tail", "50", "--all-containers", "--previous", "--max-log-requests", "10")
	}
}

// deleteNamespaces deletes the namespaces and waits until they are gone.
func deleteNamespaces(ctx context.Context, namespaces ...string) error {
	logf("deleting namespaces %v", namespaces)
	args := append([]string{"delete", "namespace", "--ignore-not-found", "--wait", "--timeout=300s"}, namespaces...)
	return k.run(ctx, "kubectl", args...)
}

// readyPods returns the names of the ready, not terminating aws-auth-jwt pods in ns.
func readyPods(ctx context.Context, ns string) ([]string, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string  `json:"name"`
				DeletionTimestamp *string `json:"deletionTimestamp"`
			} `json:"metadata"`
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "-n", ns, "get", "pods", "-l", "app.kubernetes.io/instance="+releaseName); err != nil {
		return nil, err
	}
	var pods []string
	for _, p := range list.Items {
		if p.Metadata.DeletionTimestamp != nil {
			continue
		}
		for _, c := range p.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				pods = append(pods, p.Metadata.Name)
			}
		}
	}
	sort.Strings(pods)
	return pods, nil
}

// forwardPods port-forwards to each ready pod of the release in ns, so tests
// can check that all replicas behave the same.
func forwardPods(t *testing.T, ns string, want int) map[string]target {
	t.Helper()
	var pods []string
	eventually(t, 2*time.Minute, fmt.Sprintf("%d ready pods in %s", want, ns), func(ctx context.Context) error {
		var err error
		if pods, err = readyPods(ctx, ns); err != nil {
			return err
		}
		if len(pods) != want {
			return fmt.Errorf("got ready pods %v", pods)
		}
		return nil
	})
	targets := map[string]target{}
	for _, pod := range pods {
		targets[pod] = forward(t, ns, "pod/"+pod, apiPort)
	}
	return targets
}

func forward(t *testing.T, ns, resource string, port int) target {
	t.Helper()
	addr, stop, err := k.portForward(suiteCtx, ns, resource, port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return target{url: "http://" + addr}
}

// keySecret is a signing key managed by aws-auth-jwt.
type keySecret struct {
	name      string
	kid       string
	activeAt  time.Time
	publicPEM []byte
}

// keySecrets lists the managed signing keys of the release in ns, oldest first.
func keySecrets(ctx context.Context, ns string) ([]keySecret, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string            `json:"name"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "-n", ns, "get", "secrets", "-l", keySetLabel+"="+releaseName); err != nil {
		return nil, err
	}
	var keys []keySecret
	for _, s := range list.Items {
		pub, err := base64.StdEncoding.DecodeString(s.Data["public.pem"])
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", s.Metadata.Name, err)
		}
		activeAt, err := time.Parse(time.RFC3339, s.Metadata.Annotations[activeAtAnnotation])
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", s.Metadata.Name, err)
		}
		keys = append(keys, keySecret{name: s.Metadata.Name, kid: keyID(pub), activeAt: activeAt, publicPEM: pub})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].activeAt.Before(keys[j].activeAt) })
	return keys, nil
}

// waitForKeys waits until the release in ns manages exactly n signing keys.
func waitForKeys(t *testing.T, ns string, n int, timeout time.Duration) []keySecret {
	t.Helper()
	var keys []keySecret
	eventually(t, timeout, fmt.Sprintf("%d signing key secrets in %s", n, ns), func(ctx context.Context) error {
		var err error
		if keys, err = keySecrets(ctx, ns); err != nil {
			return err
		}
		if len(keys) != n {
			return fmt.Errorf("got %d key secrets", len(keys))
		}
		return nil
	})
	return keys
}

// keyID computes the key id the same way the server does: the SHA-256 of the public key PEM.
func keyID(publicPEM []byte) string {
	sum := sha256.Sum256(publicPEM)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// eventually retries f until it succeeds or the timeout is reached. f must not
// fail the test itself: use the try* helpers, which return errors.
func eventually(t *testing.T, timeout time.Duration, what string, f func(ctx context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(suiteCtx, timeout)
	defer cancel()
	for {
		err := f(ctx)
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			if suiteCtx.Err() != nil {
				t.Fatalf("aborted waiting for %s (%v): %v", what, context.Cause(suiteCtx), err)
			}
			t.Fatalf("timed out after %s waiting for %s: %v", timeout, what, err)
		case <-time.After(2 * time.Second):
		}
	}
}

// consistently checks f until duration has passed and fails as soon as it returns an error.
func consistently(t *testing.T, duration time.Duration, what string, f func() error) {
	t.Helper()
	deadline := time.Now().Add(duration)
	for time.Now().Before(deadline) {
		if err := f(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		select {
		case <-suiteCtx.Done():
			t.Fatalf("aborted checking %s: %v", what, context.Cause(suiteCtx))
		case <-time.After(5 * time.Second):
		}
	}
}

// setupCluster creates the kind cluster name, or reuses an existing one if
// E2E_REUSE_CLUSTER is set, and writes its kubeconfig. config is an optional kind
// cluster config. created reports whether the cluster was created by this run, i.e.
// whether it may be deleted.
func setupCluster(ctx context.Context, name, kubeconfig, config string) (created bool, err error) {
	out, err := exec.CommandContext(ctx, "kind", "get", "clusters").Output()
	if err != nil {
		return false, fmt.Errorf("kind get clusters: %w", err)
	}
	exists := false
	for _, c := range strings.Fields(string(out)) {
		exists = exists || c == name
	}

	switch {
	case exists && os.Getenv("E2E_REUSE_CLUSTER") == "true":
		logf("reusing kind cluster %s", name)
	case exists:
		return false, fmt.Errorf("kind cluster %q already exists; delete it or set E2E_REUSE_CLUSTER=true", name)
	default:
		logf("creating kind cluster %s", name)
		args := []string{"create", "cluster", "--name", name, "--kubeconfig", kubeconfig, "--wait", "120s"}
		var stdin io.Reader
		if config != "" {
			args = append(args, "--config", "-")
			stdin = strings.NewReader(config)
		}
		// kind removes a partially created cluster itself
		if err := execCmd(ctx, "", nil, stdin, "kind", args...); err != nil {
			return false, err
		}
		created = true
	}
	return created, execCmd(ctx, "", nil, nil, "kind", "export", "kubeconfig", "--name", name, "--kubeconfig", kubeconfig)
}

// loadImage loads a locally built docker image into the kind nodes.
// Registry images (floci, nginx, cert-manager) are pulled by the cluster
// instead, since "kind load" fails for multi-arch images.
func loadImage(ctx context.Context, image string) error {
	logf("loading image %s into kind", image)
	return execCmd(ctx, "", nil, nil, "kind", "load", "docker-image", image, "--name", cluster)
}

func waitForHTTP(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("status %d", resp.StatusCode)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s not ready: %v", url, err)
		case <-time.After(time.Second):
		}
	}
}

// execCmd executes a command, streaming its output to stderr.
func execCmd(ctx context.Context, dir string, env []string, stdin io.Reader, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = stdin
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[e2e] "+format+"\n", args...)
}

func fail(err error) int {
	logf("setup failed: %v", err)
	return 1
}
