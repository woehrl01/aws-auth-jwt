//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	k8sAudience = "aws-auth-jwt"
	// remoteIssuer is the service account issuer of the second cluster. Both kind
	// clusters would otherwise have the same default issuer and could not be told apart.
	remoteIssuer = "https://remote.e2e.aws-auth-jwt.example.com"
	// remoteAppNamespace hosts the allowed service account of the remote cluster.
	remoteAppNamespace = "remote-apps"
)

const remoteKindConfig = `kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
kubeadmConfigPatches:
- |
  kind: ClusterConfiguration
  apiServer:
    extraArgs:
    - name: service-account-issuer
      value: ` + remoteIssuer + `
`

// kubernetesPolicy allows one service account per cluster, plus AWS logins.
const kubernetesPolicy = `package awsauthjwt.authz

default allow := false

allow if {
	input.auth_method == "aws"
	input.sts.account_id == "` + accountID + `"
}

allow if {
	input.auth_method == "kubernetes"
	input.kubernetes.cluster == "local"
	input.kubernetes.namespace == "` + kubernetesNamespace + `"
	input.kubernetes.service_account == "workload"
}

allow if {
	input.auth_method == "kubernetes"
	input.kubernetes.cluster == "remote"
	input.kubernetes.namespace == "` + remoteAppNamespace + `"
	input.kubernetes.service_account == "client"
}

claims["pod_bound"] := true if input.kubernetes.pod_name
`

// TestKubernetesLogin exchanges service account tokens of two clusters: the one
// the server runs in (keys read from its API server) and a second kind cluster
// with its own issuer (static JWKS, i.e. no connection between the clusters).
func TestKubernetesLogin(t *testing.T) {
	t.Parallel()
	const ns = kubernetesNamespace

	remote := setupRemoteCluster(t)
	remoteJWKS, err := remote.output(suiteCtx, "kubectl", "get", "--raw", "/openid/v1/jwks")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.apply(suiteCtx, serviceAccounts(map[string][]string{
		remoteAppNamespace: {"client"},
		// same names as the allowed service account of the local cluster
		ns: {"workload"},
	})); err != nil {
		t.Fatal(err)
	}

	var discovery struct {
		Issuer string `json:"issuer"`
	}
	out, err := k.output(suiteCtx, "kubectl", "get", "--raw", "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &discovery); err != nil || discovery.Issuer == "" {
		t.Fatalf("no issuer in discovery document %s: %v", out, err)
	}

	setupReleaseNamespace(t, ns)
	if err := k.apply(suiteCtx, serviceAccounts(map[string][]string{ns: {"workload"}})); err != nil {
		t.Fatal(err)
	}
	values := releaseValues(localImage, 1)
	values["opa"] = map[string]any{"policyInline": kubernetesPolicy}
	values["kubernetesAuth"] = map[string]any{
		"audience":    k8sAudience,
		"maxTokenTTL": "1h",
		"clusters": []any{
			map[string]any{"name": "local", "issuer": discovery.Issuer, "inCluster": true},
			map[string]any{"name": "remote", "issuer": remoteIssuer, "jwks": strings.TrimSpace(remoteJWKS)},
		},
	}
	if err := installRelease(suiteCtx, ns, filepath.Join(repoRoot, "chart"), values); err != nil {
		t.Fatal(err)
	}
	tg := forward(t, ns, "svc/"+releaseName, 8081)
	if err := waitForHTTP(suiteCtx, tg.url+"/readyz"); err != nil {
		t.Fatal(err)
	}
	// a token can only be bound to a pod running as its service account; the pod
	// only has to exist, so its image is irrelevant
	const workloadPod = "workload"
	if err := k.apply(suiteCtx, fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
spec:
  serviceAccountName: workload
  containers:
    - name: pause
      image: registry.k8s.io/pause:3.10
`, workloadPod, ns)); err != nil {
		t.Fatal(err)
	}
	keys := tg.jwks(t)

	login := func(t *testing.T, saToken, audience string) response {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"jwt": saToken, "role": audience})
		return tg.do(t, http.MethodPost, "/v1/auth/kubernetes/login", "application/json", body)
	}

	t.Run("pod bound token of the local cluster", func(t *testing.T) {
		saToken := createToken(t, k, ns, "workload", "--audience", k8sAudience, "--duration", "10m",
			"--bound-object-kind", "Pod", "--bound-object-name", workloadPod)
		before := time.Now()
		resp := login(t, saToken, "my-api")
		if resp.status != http.StatusOK {
			t.Fatalf("status %d: %s", resp.status, resp.body)
		}
		claims, _ := keys.mustVerify(t, clientToken(t, resp))
		if claims["sub"] != "k8s:local:"+ns+":workload" || claims["aud"] != "my-api" || claims["pod_bound"] != true {
			t.Errorf("unexpected claims: %v", claims)
		}
		k8s, _ := claims["kubernetes"].(map[string]any)
		if k8s["cluster"] != "local" || k8s["namespace"] != ns || k8s["service_account"] != "workload" || k8s["pod_name"] != workloadPod {
			t.Errorf("unexpected kubernetes claim: %v", claims["kubernetes"])
		}
		// capped at the expiry of the service account token, not the 15m token TTL
		if exp := time.Unix(int64(claims["exp"].(float64)), 0); exp.After(before.Add(10*time.Minute + 5*time.Second)) {
			t.Errorf("issued token expires at %s, after the service account token", exp)
		}
	})

	t.Run("token of the remote cluster", func(t *testing.T) {
		resp := login(t, createToken(t, remote, remoteAppNamespace, "client", "--audience", k8sAudience, "--duration", "10m"), "my-api")
		if resp.status != http.StatusOK {
			t.Fatalf("status %d: %s", resp.status, resp.body)
		}
		claims, _ := keys.mustVerify(t, clientToken(t, resp))
		if claims["sub"] != "k8s:remote:"+remoteAppNamespace+":client" {
			t.Errorf("unexpected sub: %v", claims["sub"])
		}
		if _, ok := claims["pod_bound"]; ok {
			t.Errorf("token without pod binding got the pod_bound claim")
		}
	})

	rejected := []struct {
		name  string
		token func(t *testing.T) string
	}{
		{"remote service account with the names of an allowed local one", func(t *testing.T) string {
			return createToken(t, remote, ns, "workload", "--audience", k8sAudience, "--duration", "10m")
		}},
		{"token for the API server", func(t *testing.T) string {
			return createToken(t, k, ns, "workload", "--duration", "10m")
		}},
		{"token for the API server and this service", func(t *testing.T) string {
			return createToken(t, k, ns, "workload", "--audience", k8sAudience, "--audience", discovery.Issuer, "--duration", "10m")
		}},
		{"token lifetime above maxTokenTTL", func(t *testing.T) string {
			return createToken(t, k, ns, "workload", "--audience", k8sAudience, "--duration", "2h")
		}},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if resp := login(t, tc.token(t), "my-api"); resp.status != http.StatusUnauthorized {
				t.Errorf("status %d, want 401: %s", resp.status, resp.body)
			}
		})
	}

	t.Run("AWS login on the same release", func(t *testing.T) {
		claims, _ := keys.mustVerify(t, tg.issueToken(t, developerCreds))
		if !strings.HasPrefix(claims["sub"].(string), "arn:aws:iam::"+accountID) {
			t.Errorf("unexpected sub: %v", claims["sub"])
		}
	})
}

// setupRemoteCluster creates (or reuses) the second kind cluster and deletes it
// after the test, unless it is kept.
func setupRemoteCluster(t *testing.T) *kube {
	t.Helper()
	name := cluster + "-remote"
	remote := &kube{kubeconfig: filepath.Join(workDir, "kubeconfig-remote")}
	created, err := setupCluster(suiteCtx, name, remote.kubeconfig, remoteKindConfig)
	if created && os.Getenv("E2E_KEEP_CLUSTER") != "true" {
		t.Cleanup(func() {
			logf("deleting kind cluster %s", name)
			_ = execCmd(context.Background(), "", nil, nil, "kind", "delete", "cluster", "--name", name)
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	return remote
}

// serviceAccounts returns a manifest of namespaces with service accounts.
func serviceAccounts(byNamespace map[string][]string) string {
	var docs []string
	for ns, names := range byNamespace {
		docs = append(docs, fmt.Sprintf("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s", ns))
		for _, name := range names {
			docs = append(docs, fmt.Sprintf("apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: %s\n  namespace: %s", name, ns))
		}
	}
	return strings.Join(docs, "\n---\n")
}

func createToken(t *testing.T, kc *kube, ns, serviceAccount string, args ...string) string {
	t.Helper()
	out, err := kc.output(suiteCtx, "kubectl", append([]string{"-n", ns, "create", "token", serviceAccount}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}
