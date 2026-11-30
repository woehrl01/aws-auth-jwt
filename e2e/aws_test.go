//go:build e2e

package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const stsHost = "sts.amazonaws.com"

// setupFakeAWS deploys floci with a TLS proxy for STS and points
// sts.amazonaws.com at it via CoreDNS.
func setupFakeAWS(ctx context.Context) error {
	caPEM, certPEM, keyPEM, err := newServingCert(stsHost)
	if err != nil {
		return err
	}
	stsCA = caPEM
	if err := deployFloci(ctx, certPEM, keyPEM); err != nil {
		return err
	}
	return rewriteSTSDNS(ctx)
}

func deployFloci(ctx context.Context, certPEM, keyPEM []byte) error {
	b64 := base64.StdEncoding.EncodeToString
	manifest := fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
---
apiVersion: v1
kind: Secret
metadata:
  name: sts-proxy-tls
  namespace: %[1]s
type: kubernetes.io/tls
data:
  tls.crt: %[6]s
  tls.key: %[7]s
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: sts-proxy
  namespace: %[1]s
data:
  default.conf: |
    server {
      listen 8443 ssl;
      ssl_certificate     /etc/nginx/tls/tls.crt;
      ssl_certificate_key /etc/nginx/tls/tls.key;
      location / {
        rewrite ^/+(.*)$ /$1 break;
        proxy_pass http://127.0.0.1:4566;
        proxy_set_header Host $http_host;
        proxy_hide_header Content-Type;
        add_header Content-Type text/xml always;
      }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: floci
  namespace: %[1]s
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector:
    matchLabels: {app: floci}
  template:
    metadata:
      labels: {app: floci}
      annotations:
        # start from an empty floci state when reusing a cluster
        e2e/deployed-at: %[8]q
    spec:
      # The "floci" Service would otherwise inject FLOCI_PORT=tcp://..., which floci reads as its own config.
      enableServiceLinks: false
      containers:
        - name: floci
          image: %[2]s
          imagePullPolicy: IfNotPresent
          env:
            - {name: FLOCI_DEFAULT_ACCOUNT_ID, value: "%[3]s"}
            - {name: FLOCI_DEFAULT_REGION, value: "%[4]s"}
            # Verify SigV4 signatures, so forged or tampered login requests are rejected like on AWS.
            - {name: FLOCI_AUTH_VALIDATE_SIGNATURES, value: "true"}
          ports:
            - {name: http, containerPort: 4566}
          readinessProbe:
            httpGet: {path: /_floci/health, port: http}
        # Serves https://sts.amazonaws.com for aws-auth-jwt and adapts two floci/AWS
        # differences for the STS calls made by aws-auth-jwt:
        # - aws-auth-jwt only accepts "Content-Type: text/xml" (as sent by AWS), floci answers "application/xml".
        # - Releases based on Vault's AWS auth backend (still installed by the migration test) request
        #   "https://sts.amazonaws.com//", which AWS accepts but floci rejects with 400.
        # Everything else, including the signed Host header, is passed through untouched.
        - name: sts-proxy
          image: %[5]s
          imagePullPolicy: IfNotPresent
          ports:
            - {name: https, containerPort: 8443}
          readinessProbe:
            tcpSocket: {port: https}
          volumeMounts:
            - {name: config, mountPath: /etc/nginx/conf.d}
            - {name: tls, mountPath: /etc/nginx/tls}
      volumes:
        - {name: config, configMap: {name: sts-proxy}}
        - {name: tls, secret: {secretName: sts-proxy-tls}}
---
apiVersion: v1
kind: Service
metadata:
  name: floci
  namespace: %[1]s
spec:
  selector: {app: floci}
  ports:
    - {name: http, port: 4566, targetPort: http}
---
apiVersion: v1
kind: Service
metadata:
  name: sts
  namespace: %[1]s
spec:
  selector: {app: floci}
  ports:
    - {name: https, port: 443, targetPort: https}
`, flociNamespace, flociImage, accountID, awsRegion, stsProxyImage,
		b64(certPEM), b64(keyPEM), time.Now().UTC().Format(time.RFC3339Nano))

	logf("deploying floci and the STS proxy")
	if err := k.apply(ctx, manifest); err != nil {
		return err
	}
	return k.run(ctx, "kubectl", "-n", flociNamespace, "rollout", "status", "deployment/floci", "--timeout", "180s")
}

// rewriteSTSDNS makes the cluster DNS resolve sts.amazonaws.com to the STS proxy service.
func rewriteSTSDNS(ctx context.Context) error {
	corefile, err := k.output(ctx, "kubectl", "-n", "kube-system", "get", "configmap", "coredns", "-o", "jsonpath={.data.Corefile}")
	if err != nil {
		return err
	}
	if !strings.Contains(corefile, stsHost) {
		svc := fmt.Sprintf("sts.%s.svc.cluster.local", flociNamespace)
		rule := fmt.Sprintf(".:53 {\n    rewrite stop {\n        name exact %[1]s %[2]s\n        answer name %[2]s %[1]s\n    }", stsHost, svc)
		if !strings.Contains(corefile, ".:53 {") {
			return fmt.Errorf("unexpected Corefile:\n%s", corefile)
		}
		patch, err := json.Marshal(map[string]any{"data": map[string]string{"Corefile": strings.Replace(corefile, ".:53 {", rule, 1)}})
		if err != nil {
			return err
		}
		logf("rewriting %s to %s in CoreDNS", stsHost, svc)
		if err := k.run(ctx, "kubectl", "-n", "kube-system", "patch", "configmap", "coredns", "--type", "merge", "-p", string(patch)); err != nil {
			return err
		}
	}
	// Restart even if the rule exists: in a reused cluster CoreDNS still caches
	// the ClusterIP of the previous run's (now deleted) STS proxy service.
	if err := k.run(ctx, "kubectl", "-n", "kube-system", "rollout", "restart", "deployment/coredns"); err != nil {
		return err
	}
	return k.run(ctx, "kubectl", "-n", "kube-system", "rollout", "status", "deployment/coredns", "--timeout", "120s")
}

// newServingCert creates a CA and a certificate for host signed by it.
func newServingCert(host string) (caPEM, certPEM, keyPEM []byte, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "aws-auth-jwt e2e CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// maxKeyAttempts bounds the retries for a usable floci access key id.
const maxKeyAttempts = 50

// keyIDUsable reports whether the server derives no account or the right one from
// the access key id. AWS encodes the account in access key ids, the server checks
// it against STS; floci's key ids are random and may encode another account.
func keyIDUsable(keyID string) bool {
	account := accountFromKeyID(keyID)
	return account == "" || account == accountID
}

// accountFromKeyID decodes the account like the server does, "" if there is none.
func accountFromKeyID(keyID string) string {
	if len(keyID) != 20 || (!strings.HasPrefix(keyID, "AKIA") && !strings.HasPrefix(keyID, "ASIA")) {
		return ""
	}
	decoded, err := base32.StdEncoding.DecodeString(keyID[4:])
	if err != nil || decoded[0]&0x80 == 0 {
		return ""
	}
	var buf [8]byte
	copy(buf[2:], decoded[:6])
	return fmt.Sprintf("%012d", (binary.BigEndian.Uint64(buf[:])&0x7fffffffff80)>>7)
}

// provisionIdentities creates the IAM roles and users in floci that the test
// cases log in with, and obtains credentials for them.
func provisionIdentities(flociURL string) error {
	logf("provisioning IAM identities in floci")
	ctx := context.Background()
	cfg := aws.Config{
		Region:       awsRegion,
		BaseEndpoint: aws.String(flociURL),
		Credentials:  credentials.NewStaticCredentialsProvider("test", "test", ""),
	}
	iamClient := iam.NewFromConfig(cfg)
	stsClient := sts.NewFromConfig(cfg)

	trustPolicy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:root"},"Action":"sts:AssumeRole"}]}`, accountID)
	assume := func(roleName string) (aws.Credentials, error) {
		role, err := iamClient.CreateRole(ctx, &iam.CreateRoleInput{
			RoleName:                 aws.String(roleName),
			AssumeRolePolicyDocument: aws.String(trustPolicy),
		})
		if err != nil {
			return aws.Credentials{}, fmt.Errorf("create role %s: %w", roleName, err)
		}
		for range maxKeyAttempts {
			out, err := stsClient.AssumeRole(ctx, &sts.AssumeRoleInput{
				RoleArn:         role.Role.Arn,
				RoleSessionName: aws.String("e2e-session"),
				DurationSeconds: aws.Int32(3600),
			})
			if err != nil {
				return aws.Credentials{}, fmt.Errorf("assume role %s: %w", roleName, err)
			}
			if c := out.Credentials; keyIDUsable(*c.AccessKeyId) {
				return aws.Credentials{AccessKeyID: *c.AccessKeyId, SecretAccessKey: *c.SecretAccessKey, SessionToken: *c.SessionToken}, nil
			}
		}
		return aws.Credentials{}, fmt.Errorf("assume role %s: no usable access key id", roleName)
	}

	var err error
	if adminCreds, err = assume("admin"); err != nil {
		return err
	}
	if untrustedCreds, err = assume("untrusted"); err != nil {
		return err
	}

	if _, err := iamClient.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("developer")}); err != nil {
		return fmt.Errorf("create user: %w", err)
	}
	var key *iam.CreateAccessKeyOutput
	for range maxKeyAttempts {
		if key, err = iamClient.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("developer")}); err != nil {
			return fmt.Errorf("create access key: %w", err)
		}
		if keyIDUsable(*key.AccessKey.AccessKeyId) {
			break
		}
		if _, err := iamClient.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: aws.String("developer"), AccessKeyId: key.AccessKey.AccessKeyId}); err != nil {
			return fmt.Errorf("delete access key: %w", err)
		}
		key = nil
	}
	if key == nil {
		return errors.New("create access key: no usable access key id")
	}
	developerAccessKeyID = *key.AccessKey.AccessKeyId
	developerCreds = aws.Credentials{AccessKeyID: developerAccessKeyID, SecretAccessKey: *key.AccessKey.SecretAccessKey}
	return nil
}

// prepareNamespace creates a namespace for a release, including the CA bundle
// that makes the pods trust the STS proxy.
func prepareNamespace(ctx context.Context, ns string) error {
	caFile := filepath.Join(workDir, ns+"-ca.crt")
	if err := os.WriteFile(caFile, stsCA, 0o600); err != nil {
		return err
	}
	nsYAML, err := k.output(ctx, "kubectl", "create", "namespace", ns, "--dry-run=client", "-o", "yaml")
	if err != nil {
		return err
	}
	cmYAML, err := k.output(ctx, "kubectl", "-n", ns, "create", "configmap", "sts-ca", "--from-file=ca.crt="+caFile, "--dry-run=client", "-o", "yaml")
	if err != nil {
		return err
	}
	return k.apply(ctx, nsYAML+"\n---\n"+cmYAML)
}

// image is the server image a release runs.
type image struct {
	repository, tag, pullPolicy string
}

// localImage is the image built from the working tree and loaded into kind.
var localImage = image{repository: serverImageRepo, tag: serverImageTag, pullPolicy: "Never"}

// releaseValues returns the Helm values shared by every release. They work
// with the current chart as well as with the legacy chart of the migration test.
func releaseValues(img image, replicas int) map[string]any {
	return map[string]any{
		"replicaCount":   replicas,
		"image":          map[string]any{"repository": img.repository, "tag": img.tag, "pullPolicy": img.pullPolicy},
		"podAnnotations": map[string]any{runIDAnnotation: runID},
		"jwt":            map[string]any{"issuer": issuer, "tokenExpirationDuration": tokenTTL.String()},
		"logLevel":       "debug",
		"env":            map[string]any{"SSL_CERT_FILE": "/etc/sts-ca/ca.crt"},
		"additionalVolumes": []any{
			map[string]any{"name": "sts-ca", "configMap": map[string]any{"name": "sts-ca"}},
		},
		"additionalVolumeMounts": []any{
			map[string]any{"name": "sts-ca", "mountPath": "/etc/sts-ca", "readOnly": true},
		},
		"opa": map[string]any{"policyInline": policy},
	}
}

// installRelease installs or upgrades the release in ns and waits until it is ready.
func installRelease(ctx context.Context, ns, chartDir string, values map[string]any) error {
	return helmUpgrade(ctx, ns, chartDir, values, "--wait", "--timeout", "240s")
}

// helmUpgrade installs or upgrades the release in ns with additional helm arguments.
func helmUpgrade(ctx context.Context, ns, chartDir string, values map[string]any, args ...string) error {
	data, err := json.Marshal(values) // JSON is valid YAML
	if err != nil {
		return err
	}
	file := filepath.Join(workDir, fmt.Sprintf("%s-values-%d.yaml", ns, time.Now().UnixNano()))
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return err
	}
	return k.run(ctx, "helm", append([]string{"upgrade", "--install", releaseName, chartDir,
		"--namespace", ns, "--values", file}, args...)...)
}
