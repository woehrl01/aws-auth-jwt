//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	certSecretName  = "issuer-certificate"
	certificateName = "jwt-certificate"
)

// TestMigration upgrades a deployment of the last release, which signs with
// a cert-manager issued key mounted from certificateSecretName, to the current
// chart without changing its values:
//
//  1. Install cert-manager and issue the certificate as described in the
//     README of the last release.
//  2. Install the last release (chart from git at E2E_LEGACY_REF, the
//     released image from ghcr.io) and obtain a token from it.
//  3. helm upgrade to the current chart and image, with the same values.
//     The key pair must be imported byte for byte, so the key id stays the
//     same and the legacy token stays valid. The source secret must not be
//     modified and must no longer be mounted.
//  4. Remove the cert-manager Certificate and its secret, as the migration
//     guide allows, and restart: the imported key must still be used.
//  5. The other import path: a fresh install that only gets the same key pair
//     as files (mounted via additionalVolumes, no import secret) imports it.
func TestMigration(t *testing.T) {
	t.Parallel()
	ctx := suiteCtx
	const ns = migrationNamespace

	legacyChart, legacyImage := legacyRelease(t)
	installCertManager(t)
	setupReleaseNamespace(t, ns)

	// 1. cert-manager issued certificate, as documented for the legacy setup.
	eventually(t, 2*time.Minute, "cert-manager webhook to accept the Certificate", func(ctx context.Context) error {
		return k.apply(ctx, fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: jwt-issuer
  namespace: %[1]s
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: %[2]s
  namespace: %[1]s
spec:
  commonName: AWS AUTH JWT
  issuerRef:
    group: cert-manager.io
    kind: Issuer
    name: jwt-issuer
  privateKey:
    algorithm: RSA
    encoding: PKCS1
    size: 2048
  duration: 8760h
  renewBefore: 168h
  secretName: %[3]s
  usages:
    - signing
`, ns, certificateName, certSecretName))
	})
	if err := k.run(ctx, "kubectl", "-n", ns, "wait", "--for=condition=Ready", "certificate/"+certificateName, "--timeout=120s"); err != nil {
		t.Fatal(err)
	}
	certBefore := getSecret(t, ns, certSecretName)
	legacyKid := keyID(certBefore.data["tls.crt"])

	values := func(img image) map[string]any {
		v := releaseValues(img, 2)
		jwt := v["jwt"].(map[string]any)
		jwt["publicKeyFile"] = "/certs/tls.crt"
		jwt["privateKeyFile"] = "/certs/tls.key"
		v["certificateSecretName"] = certSecretName
		return v
	}

	// 2. The last release signs with the mounted key.
	t.Logf("installing legacy release %s:%s", legacyImage.repository, legacyImage.tag)
	if err := installRelease(ctx, ns, legacyChart, values(legacyImage)); err != nil {
		t.Fatal(err)
	}
	var legacyToken string
	for pod, tg := range forwardPods(t, ns, 2) {
		set, err := tg.tryLegacyJWKS(t)
		if err != nil {
			t.Fatalf("%s: %v", pod, err)
		}
		if got := set.kids(); len(got) != 1 || got[0] != legacyKid {
			t.Fatalf("%s: legacy jwks kids = %v, want [%s]", pod, got, legacyKid)
		}
		token := tg.issueToken(t, adminCreds)
		if _, kid := set.mustVerify(t, token); kid != legacyKid {
			t.Fatalf("%s: legacy token signed with %q, want %q", pod, kid, legacyKid)
		}
		legacyToken = token
	}
	if keys, err := keySecrets(ctx, ns); err != nil || len(keys) != 0 {
		t.Fatalf("legacy release must not manage keys, got %v (err %v)", keys, err)
	}

	// 3. Upgrade with unchanged values (apart from the locally built image).
	t.Log("upgrading to the current chart")
	if err := installRelease(ctx, ns, filepath.Join(repoRoot, "chart"), values(localImage)); err != nil {
		t.Fatal(err)
	}
	keys := waitForKeys(t, ns, 1, time.Minute)
	imported := getSecret(t, ns, keys[0].name)
	if keys[0].kid != legacyKid {
		t.Errorf("imported key id = %q, want %q", keys[0].kid, legacyKid)
	}
	if !bytes.Equal(imported.data["public.pem"], certBefore.data["tls.crt"]) {
		t.Error("imported public key differs from tls.crt of the source secret")
	}
	if !bytes.Equal(imported.data["private.pem"], certBefore.data["tls.key"]) {
		t.Error("imported private key differs from tls.key of the source secret")
	}
	if after := getSecret(t, ns, certSecretName); after.resourceVersion != certBefore.resourceVersion {
		t.Errorf("source secret was modified (resourceVersion %s -> %s)", certBefore.resourceVersion, after.resourceVersion)
	}
	volumes, err := k.output(ctx, "kubectl", "-n", ns, "get", "deployment", releaseName, "-o", "jsonpath={.spec.template.spec.volumes[*].secret.secretName}")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(volumes, certSecretName) {
		t.Errorf("source secret is still mounted: %q", volumes)
	}
	assertMigrated(t, ns, 2, legacyKid, legacyToken)

	// 4. The cert-manager resources can be removed after the migration.
	t.Log("removing the cert-manager Certificate and its secret")
	for _, args := range [][]string{
		{"-n", ns, "delete", "certificate", certificateName, "--wait"},
		{"-n", ns, "delete", "secret", certSecretName, "--wait"},
		{"-n", ns, "rollout", "restart", "deployment/" + releaseName},
		{"-n", ns, "rollout", "status", "deployment/" + releaseName, "--timeout=180s"},
	} {
		if err := k.run(ctx, "kubectl", args...); err != nil {
			t.Fatal(err)
		}
	}
	if keys := waitForKeys(t, ns, 1, time.Minute); keys[0].kid != legacyKid {
		t.Errorf("key id after removing the source secret = %q, want %q", keys[0].kid, legacyKid)
	}
	assertMigrated(t, ns, 2, legacyKid, legacyToken)

	// 5. Import from key files.
	t.Run("import from key files", func(t *testing.T) {
		testFileImport(t, certBefore, legacyKid, legacyToken)
	})
}

// testFileImport installs a fresh release that gets the legacy key pair only
// as files, the way setups without certificateSecretName mounted their keys.
func testFileImport(t *testing.T, keyPair secret, legacyKid, legacyToken string) {
	const ns = fileImportNamespace
	setupReleaseNamespace(t, ns)

	dir := t.TempDir()
	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.WriteFile(filepath.Join(dir, name), keyPair.data[name], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const keyFilesSecret = "legacy-key-files"
	if err := k.run(suiteCtx, "kubectl", "-n", ns, "create", "secret", "generic", keyFilesSecret,
		"--from-file=tls.crt="+filepath.Join(dir, "tls.crt"), "--from-file=tls.key="+filepath.Join(dir, "tls.key")); err != nil {
		t.Fatal(err)
	}

	values := releaseValues(localImage, 1)
	jwt := values["jwt"].(map[string]any)
	jwt["publicKeyFile"] = "/legacy-keys/tls.crt"
	jwt["privateKeyFile"] = "/legacy-keys/tls.key"
	values["additionalVolumes"] = append(values["additionalVolumes"].([]any),
		map[string]any{"name": "legacy-keys", "secret": map[string]any{"secretName": keyFilesSecret}})
	values["additionalVolumeMounts"] = append(values["additionalVolumeMounts"].([]any),
		map[string]any{"name": "legacy-keys", "mountPath": "/legacy-keys", "readOnly": true})
	if err := installRelease(suiteCtx, ns, filepath.Join(repoRoot, "chart"), values); err != nil {
		t.Fatal(err)
	}

	keys := waitForKeys(t, ns, 1, time.Minute)
	if keys[0].kid != legacyKid {
		t.Errorf("key id imported from files = %q, want %q", keys[0].kid, legacyKid)
	}
	imported := getSecret(t, ns, keys[0].name)
	if !bytes.Equal(imported.data["public.pem"], keyPair.data["tls.crt"]) || !bytes.Equal(imported.data["private.pem"], keyPair.data["tls.key"]) {
		t.Error("key pair imported from files differs from the mounted files")
	}
	assertMigrated(t, ns, 1, legacyKid, legacyToken)
}

// assertMigrated checks that every pod publishes and signs with the legacy
// key only, and still accepts the token issued by the legacy release.
func assertMigrated(t *testing.T, ns string, replicas int, legacyKid, legacyToken string) {
	t.Helper()
	pods := forwardPods(t, ns, replicas)
	assertAllPods(t, pods, []string{legacyKid}, legacyKid)
	for pod, tg := range pods {
		set := tg.jwks(t)
		if _, _, err := set.verify(legacyToken); err != nil {
			t.Errorf("%s: token issued by the legacy release is not valid anymore: %v", pod, err)
		}
		// the imported public key is the cert-manager certificate, published as x5c
		if certs := set.Keys[0].Certificates; len(certs) != 1 {
			t.Errorf("%s: imported key has x5c with %d certificates, want 1", pod, len(certs))
		}
	}
}

// legacyRelease returns the chart of E2E_LEGACY_REF, extracted from git, and
// the image published for it by the release workflow. The image is pulled by
// the cluster as released (multi-arch), not rebuilt.
func legacyRelease(t *testing.T) (chartDir string, img image) {
	t.Helper()
	ref := envOr("E2E_LEGACY_REF", defaultLegacyRef)
	archive, err := exec.CommandContext(suiteCtx, "git", "-C", repoRoot, "archive", "--format=tar", ref, "chart").Output()
	if err != nil {
		t.Fatalf("git archive %s: %v (are tags fetched? try: git fetch --tags)", ref, err)
	}
	dir := filepath.Join(workDir, "legacy")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := execCmd(suiteCtx, "", nil, bytes.NewReader(archive), "tar", "-x", "-C", dir, "chart"); err != nil {
		t.Fatal(err)
	}

	img = image{repository: legacyImageRepo, tag: ref, pullPolicy: "IfNotPresent"}
	if ref == defaultLegacyRef {
		img.tag += "@" + legacyImageDigest
	}
	return filepath.Join(dir, "chart"), img
}

func installCertManager(t *testing.T) {
	t.Helper()
	ctx := suiteCtx
	t.Logf("installing cert-manager %s", certManagerVersion)
	url := fmt.Sprintf("https://github.com/cert-manager/cert-manager/releases/download/%s/cert-manager.yaml", certManagerVersion)
	if err := k.run(ctx, "kubectl", "apply", "--server-side", "-f", url); err != nil {
		t.Fatal(err)
	}
	if err := k.run(ctx, "kubectl", "-n", "cert-manager", "wait", "--for=condition=Available", "deployment", "--all", "--timeout=180s"); err != nil {
		t.Fatal(err)
	}
}

type secret struct {
	resourceVersion string
	data            map[string][]byte
}

func getSecret(t *testing.T, ns, name string) secret {
	t.Helper()
	var s struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	if err := k.getJSON(suiteCtx, &s, "-n", ns, "get", "secret", name); err != nil {
		t.Fatal(err)
	}
	out := secret{resourceVersion: s.Metadata.ResourceVersion, data: map[string][]byte{}}
	for key, v := range s.Data {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			t.Fatalf("secret %s/%s: %v", name, key, err)
		}
		out.data[key] = b
	}
	return out
}
