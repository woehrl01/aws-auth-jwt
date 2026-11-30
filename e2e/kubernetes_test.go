//go:build e2e

package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const (
	k8sAudience = "aws-auth-jwt"
	// remoteAppNamespace hosts the allowed service account of the remote cluster.
	remoteAppNamespace = "remote-apps"
	// localIssuer is the default service account issuer of kind clusters.
	localIssuer = "https://kubernetes.default.svc.cluster.local"
)

// remoteClusterName is the kind cluster acting as a remote cluster.
func remoteClusterName() string { return cluster + "-remote" }

// remoteIssuer is the service account issuer of the remote cluster: its API server,
// reachable from the pods of the main cluster by the container name on the kind
// network, serves the discovery document and the JWKS.
func remoteIssuer() string { return "https://" + remoteClusterName() + "-control-plane:6443" }

func remoteKindConfig() string {
	return `kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
kubeadmConfigPatches:
- |
  kind: ClusterConfiguration
  apiServer:
    extraArgs:
    - name: service-account-issuer
      value: ` + remoteIssuer() + `
    - name: service-account-jwks-uri
      value: ` + remoteIssuer() + `/openid/v1/jwks
`
}

// discoveryForAnonymous lets unauthenticated clients read the discovery document and
// the JWKS, like the public OIDC endpoints of managed clusters.
const discoveryForAnonymous = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: service-account-issuer-discovery-anonymous
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: system:service-account-issuer-discovery
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: system:unauthenticated
`

// kubernetesPolicy trusts the remote cluster's issuer and one of its service
// accounts, plus AWS logins for my-api.
func kubernetesPolicy() string {
	return `package awsauthjwt.authz

issuers := {"` + remoteIssuer() + `": "remote"}

default precheck := false

precheck if {
	input.auth_method == "aws"
	aws_account_trusted
	input.audience in {"generic", "my-api"}
}

aws_account_trusted if input.aws.account_id == "` + accountID + `"

# floci's random access key ids mostly encode no account
aws_account_trusted if not input.aws.account_id_known

precheck if {
	input.auth_method == "kubernetes"
	issuers[input.kubernetes.issuer]
}

default allow := false

allow if {
	input.auth_method == "aws"
	input.sts.account_id == "` + accountID + `"
}

allow if {
	input.auth_method == "kubernetes"
	issuers[input.kubernetes.issuer] == "remote"
	input.kubernetes.namespace == "` + remoteAppNamespace + `"
	input.kubernetes.service_account == "client"
}

claims["cluster"] := issuers[input.kubernetes.issuer] if input.auth_method == "kubernetes"

claims["pod_bound"] := true if input.kubernetes.pod_name
`
}

// TestKubernetesLogin exchanges service account tokens of a second kind cluster with
// its own issuer, trusted by the policy and discovered via its API server, and checks
// that tokens of untrusted issuers (the server's own cluster) are rejected without
// contacting them, and that the precheck also gates AWS logins.
func TestKubernetesLogin(t *testing.T) {
	t.Parallel()
	const ns = kubernetesNamespace

	remote := setupRemoteCluster(t)
	if err := remote.apply(suiteCtx, discoveryForAnonymous); err != nil {
		t.Fatal(err)
	}
	if err := remote.apply(suiteCtx, serviceAccounts(map[string][]string{remoteAppNamespace: {"client", "other"}})); err != nil {
		t.Fatal(err)
	}
	remoteCA, err := remote.output(suiteCtx, "kubectl", "config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}")
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(remoteCA))
	if err != nil {
		t.Fatalf("decode CA of the remote cluster: %v", err)
	}

	setupReleaseNamespace(t, ns)
	if err := k.apply(suiteCtx, serviceAccounts(map[string][]string{ns: {"workload"}})); err != nil {
		t.Fatal(err)
	}
	caConfigMap, _ := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": "remote-cluster-ca", "namespace": ns},
		"data":     map[string]any{"ca.crt": string(caPEM)},
	})
	if err := k.apply(suiteCtx, string(caConfigMap)); err != nil {
		t.Fatal(err)
	}
	values := releaseValues(localImage, 1)
	values["opa"] = map[string]any{"policyInline": kubernetesPolicy()}
	values["kubernetesAuth"] = map[string]any{
		"enabled":     true,
		"audience":    k8sAudience,
		"maxTokenTTL": "1h",
		"caFile":      "/etc/remote-ca/ca.crt",
	}
	values["additionalVolumes"] = append(values["additionalVolumes"].([]any),
		map[string]any{"name": "remote-ca", "configMap": map[string]any{"name": "remote-cluster-ca"}})
	values["additionalVolumeMounts"] = append(values["additionalVolumeMounts"].([]any),
		map[string]any{"name": "remote-ca", "mountPath": "/etc/remote-ca", "readOnly": true})
	if err := installRelease(suiteCtx, ns, filepath.Join(repoRoot, "chart"), values); err != nil {
		t.Fatal(err)
	}
	tg := forward(t, ns, "svc/"+releaseName, apiPort)
	metricsTarget := forward(t, ns, "svc/"+releaseName+"-metrics", metricsPort)
	if err := waitForHTTP(suiteCtx, tg.url+"/readyz"); err != nil {
		t.Fatal(err)
	}
	// a token can only be bound to a pod running as its service account; the pod
	// only has to exist, so its image is irrelevant
	const clientPod = "client"
	if err := remote.apply(suiteCtx, fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
spec:
  serviceAccountName: client
  containers:
    - name: pause
      image: registry.k8s.io/pause:3.10
`, clientPod, remoteAppNamespace)); err != nil {
		t.Fatal(err)
	}
	keys := tg.jwks(t)

	login := func(t *testing.T, saToken, audience string) response {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"jwt": saToken, "role": audience})
		return tg.do(t, http.MethodPost, "/v1/auth/kubernetes/login", "application/json", body)
	}
	metrics := func(t *testing.T) string {
		t.Helper()
		resp := metricsTarget.do(t, http.MethodGet, "/metrics", "", nil)
		if resp.status != http.StatusOK {
			t.Fatalf("/metrics: status %d: %s", resp.status, resp.body)
		}
		return string(resp.body)
	}

	t.Run("pod bound token of the remote cluster", func(t *testing.T) {
		saToken := createToken(t, remote, remoteAppNamespace, "client", "--audience", k8sAudience, "--duration", "10m",
			"--bound-object-kind", "Pod", "--bound-object-name", clientPod)
		before := time.Now()
		resp := login(t, saToken, "my-api")
		if resp.status != http.StatusOK {
			t.Fatalf("status %d: %s", resp.status, resp.body)
		}
		claims, _ := keys.mustVerify(t, clientToken(t, resp))
		if claims["sub"] != remoteIssuer()+"#system:serviceaccount:"+remoteAppNamespace+":client" ||
			claims["aud"] != "my-api" || claims["pod_bound"] != true || claims["cluster"] != "remote" {
			t.Errorf("unexpected claims: %v", claims)
		}
		k8s, _ := claims["kubernetes"].(map[string]any)
		if k8s["issuer"] != remoteIssuer() || k8s["namespace"] != remoteAppNamespace || k8s["service_account"] != "client" || k8s["pod_name"] != clientPod {
			t.Errorf("unexpected kubernetes claim: %v", claims["kubernetes"])
		}
		// capped at the expiry of the service account token, not the 15m token TTL
		if exp := time.Unix(int64(claims["exp"].(float64)), 0); exp.After(before.Add(10*time.Minute + 5*time.Second)) {
			t.Errorf("issued token expires at %s, after the service account token", exp)
		}
	})

	t.Run("token without pod binding", func(t *testing.T) {
		resp := login(t, createToken(t, remote, remoteAppNamespace, "client", "--audience", k8sAudience, "--duration", "10m"), "my-api")
		if resp.status != http.StatusOK {
			t.Fatalf("status %d: %s", resp.status, resp.body)
		}
		claims, _ := keys.mustVerify(t, clientToken(t, resp))
		if _, ok := claims["pod_bound"]; ok {
			t.Errorf("token without pod binding got the pod_bound claim")
		}
	})

	rejected := []struct {
		name  string
		token func(t *testing.T) string
	}{
		{"other service account of the trusted cluster", func(t *testing.T) string {
			return createToken(t, remote, remoteAppNamespace, "other", "--audience", k8sAudience, "--duration", "10m")
		}},
		{"token of an untrusted cluster", func(t *testing.T) string {
			return createToken(t, k, ns, "workload", "--audience", k8sAudience, "--duration", "10m")
		}},
		{"token for the API server", func(t *testing.T) string {
			return createToken(t, remote, remoteAppNamespace, "client", "--duration", "10m")
		}},
		{"token for the API server and this service", func(t *testing.T) string {
			return createToken(t, remote, remoteAppNamespace, "client", "--audience", k8sAudience, "--audience", remoteIssuer(), "--duration", "10m")
		}},
		{"token lifetime above maxTokenTTL", func(t *testing.T) string {
			return createToken(t, remote, remoteAppNamespace, "client", "--audience", k8sAudience, "--duration", "2h")
		}},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if resp := login(t, tc.token(t), "my-api"); resp.status != http.StatusUnauthorized {
				t.Errorf("status %d, want 401: %s", resp.status, resp.body)
			}
		})
	}

	t.Run("untrusted issuers are never contacted", func(t *testing.T) {
		m := metrics(t)
		if strings.Contains(m, localIssuer) {
			t.Errorf("keys of the untrusted local issuer were fetched:\n%s", grepLines(m, "jwks_refresh"))
		}
		if !strings.Contains(m, `aws_auth_jwt_kubernetes_jwks_refresh_total{issuer="`+remoteIssuer()+`",result="success"}`) {
			t.Errorf("no successful refresh of the remote issuer:\n%s", grepLines(m, "jwks_refresh"))
		}
		if !strings.Contains(m, `aws_auth_jwt_precheck_denied_total{method="kubernetes"}`) {
			t.Errorf("no precheck denial counted:\n%s", grepLines(m, "precheck"))
		}
	})

	t.Run("AWS login on the same release", func(t *testing.T) {
		claims, _ := keys.mustVerify(t, tg.issueToken(t, developerCreds))
		if !strings.HasPrefix(claims["sub"].(string), "arn:aws:iam::"+accountID) {
			t.Errorf("unexpected sub: %v", claims["sub"])
		}
	})

	t.Run("AWS login denied by the precheck does not call STS", func(t *testing.T) {
		const stsCalls = "aws_auth_jwt_sts_backend_duration_seconds_count"
		// an access key id of the account 029608264753
		foreign := aws.Credentials{AccessKeyID: "ASIAQNZGKIQY56JQ7WML", SecretAccessKey: "secret", SessionToken: "token"}
		for name, req := range map[string]map[string]any{
			"unknown audience":  loginRequest(t, developerCreds, map[string]any{"role": "unknown-api"}),
			"untrusted account": loginRequest(t, foreign, map[string]any{"role": "my-api"}),
		} {
			t.Run(name, func(t *testing.T) {
				before := grepLines(metrics(t), stsCalls)
				if resp := tg.login(t, req); resp.status != http.StatusUnauthorized {
					t.Fatalf("status %d, want 401: %s", resp.status, resp.body)
				}
				if after := grepLines(metrics(t), stsCalls); after != before {
					t.Errorf("STS called: %q -> %q", before, after)
				}
			})
		}
	})
}

// grepLines returns the lines of s containing substr.
func grepLines(s, substr string) string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, substr) && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// setupRemoteCluster creates (or reuses) the second kind cluster and deletes it
// after the test, unless it is kept.
func setupRemoteCluster(t *testing.T) *kube {
	t.Helper()
	name := remoteClusterName()
	remote := &kube{kubeconfig: filepath.Join(workDir, "kubeconfig-remote")}
	created, err := setupCluster(suiteCtx, name, remote.kubeconfig, remoteKindConfig())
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
