//go:build e2e

// Package e2e contains end-to-end tests that run aws-auth-jwt inside a kind
// cluster, installed through the Helm chart, with floci
// (https://github.com/floci-io/floci) emulating AWS STS and IAM.
//
// The service is not reconfigured for the tests: like in production it calls
// https://sts.amazonaws.com. CoreDNS resolves that name to a TLS proxy in front
// of floci, whose certificate is issued by a test CA that the pods trust via
// SSL_CERT_FILE. This also works for released images, which is what the
// migration test relies on.
//
// TestMain creates the cluster, deploys floci, provisions IAM identities and
// installs a fresh release that most tests talk to. The key rotation,
// migration, IAM server ID, Kubernetes login and permissive policy tests
// install their own releases in separate namespaces.
//
// Requirements: docker, kind, kubectl, helm and git (with tags) on PATH.
//
// Environment variables:
//
//	E2E_CLUSTER_NAME   kind cluster name (default: aws-auth-jwt-e2e); the Kubernetes login
//	                   test creates a second cluster with the suffix -remote
//	E2E_KEEP_CLUSTER   if "true", the cluster is not deleted after the run
//	E2E_REUSE_CLUSTER  if "true", an existing cluster with the same name is reused: the
//	                   test namespaces are deleted before the run and the cluster is kept
//	E2E_SKIP_BUILD     if "true", the aws-auth-jwt image is not rebuilt (must exist locally)
//	E2E_LEGACY_REF     release tag the migration test upgrades from (default: v0.10.3); its
//	                   chart is taken from git, its image is pulled from ghcr.io
//
// The suite stops on SIGINT/SIGTERM and a few minutes before the go test
// -timeout, so that diagnostics are printed and the cluster is cleaned up.
package e2e

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const (
	// appNamespace hosts the fresh install used by most tests.
	appNamespace   = "aws-auth-jwt-e2e"
	flociNamespace = "floci"
	// namespaces of the tests that install their own releases
	rotationNamespace   = "aws-auth-jwt-rotation"
	migrationNamespace  = "aws-auth-jwt-migration"
	fileImportNamespace = "aws-auth-jwt-file-import"
	serverIDNamespace   = "aws-auth-jwt-server-id"
	kubernetesNamespace = "aws-auth-jwt-kubernetes"
	permissiveNamespace = "aws-auth-jwt-permissive"
	// releaseName contains the chart name, so it is also the chart's fullname in every namespace.
	releaseName = "aws-auth-jwt"

	// apiPort serves login, JWKS, discovery and the probes; metricsPort only /metrics.
	apiPort     = 8081
	metricsPort = 9090

	serverImageRepo    = "aws-auth-jwt"
	serverImageTag     = "e2e"
	flociImage         = "floci/floci:2.5.0"
	stsProxyImage      = "nginx:1.29-alpine"
	certManagerVersion = "v1.21.3"
	defaultLegacyRef   = "v0.10.3"
	// legacyImageRepo is where the release workflow publishes the server image.
	legacyImageRepo = "ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt"
	// legacyImageDigest pins the multi-arch index of the default legacy release.
	legacyImageDigest = "sha256:1e09a527e07298c7c28dcb06457712cd6e46bf5835b1256336ce715959cee844"

	// issuer is an https URL, so the releases serve an OIDC discovery document. It
	// needn't resolve: the document is built from the configured value.
	issuer    = "https://e2e-issuer.example.com"
	awsRegion = "us-east-1"
	tokenTTL  = 15 * time.Minute

	// accountID is the floci default account, in which all identities are created.
	accountID = "111111111111"

	keySetLabel        = "aws-auth-jwt.woehrl01.github.io/key-set"
	activeAtAnnotation = "aws-auth-jwt.woehrl01.github.io/active-at"
	createdAnnotation  = "aws-auth-jwt.woehrl01.github.io/created-at"

	// runIDAnnotation is set on every pod with a per-run value, so that a reused
	// cluster never keeps pods (and their in-memory state) of an earlier run.
	runIDAnnotation = "e2e/run-id"
)

// testNamespaces are owned by the suite. They are deleted before the run when
// a cluster is reused.
var testNamespaces = []string{appNamespace, flociNamespace, rotationNamespace, migrationNamespace, fileImportNamespace, serverIDNamespace, kubernetesNamespace, permissiveNamespace}

// policy is the OPA policy deployed with every release. It is valid for the
// current and the legacy server; input.audience is undefined on the latter.
const policy = `package awsauthjwt.authz

import future.keywords.if
import future.keywords.in

default allow := false

allow if {
	input.sts.account_id in {"` + accountID + `"}
	not untrusted
}

untrusted if endswith(input.sts.arn, ":role/untrusted")

untrusted if input.audience == "forbidden-audience"

claims["admin"] := true if {
	input.sts.arn == "arn:aws:iam::` + accountID + `:role/admin"
}

claims["customerid"] := 1234 if {
	input.requested.role == "awesome-role"
}

# written against the effective audience, i.e. the aud of the issued token
claims["audience_customerid"] := 5678 if {
	input.audience == "awesome-role"
}

claims["someclaim"] := val if {
	val := input.requested.someclaim
}

# tries to override claims set by the server, which must be ignored
reserved := {"sub", "iss", "aud", "kid", "iat", "nbf", "jti", "client_id"}

claims[name] := "injected" if {
	input.requested.inject_reserved == true
	some name in reserved
}

claims["exp"] := 1 if {
	input.requested.inject_reserved == true
}
`

var (
	// suiteCtx is cancelled on SIGINT/SIGTERM and shortly before the go test
	// timeout. Everything the tests do derives from it.
	suiteCtx context.Context
	// runID is unique per run, see runIDAnnotation.
	runID string

	k        *kube
	cluster  string
	repoRoot string
	workDir  string
	// stsCA is the PEM encoded CA that issued the certificate of the STS proxy.
	stsCA []byte

	// app is the port-forwarded fresh install in appNamespace, appMetrics its
	// metrics Service.
	app, appMetrics target
)

// Identities provisioned in floci by TestMain.
var (
	// adminCreds are temporary credentials of the assumed role "admin" (allowed, gets the admin claim).
	adminCreds aws.Credentials
	// developerCreds are long-term access keys of the IAM user "developer" (allowed).
	developerCreds aws.Credentials
	// untrustedCreds are temporary credentials of the assumed role "untrusted" (rejected by policy).
	untrustedCreds aws.Credentials
	// developerAccessKeyID is used to build credentials with a wrong secret.
	developerAccessKeyID string
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if d := suiteTimeout(); d > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d)
		defer cancel()
	}
	suiteCtx = ctx
	runID = strconv.FormatInt(time.Now().UnixNano(), 36)

	cluster = envOr("E2E_CLUSTER_NAME", "aws-auth-jwt-e2e")
	var err error
	if repoRoot, err = filepath.Abs(".."); err != nil {
		return fail(err)
	}
	if workDir, err = os.MkdirTemp("", "aws-auth-jwt-e2e"); err != nil {
		return fail(err)
	}
	defer os.RemoveAll(workDir)

	k = &kube{kubeconfig: filepath.Join(workDir, "kubeconfig")}
	created, err := setupCluster(ctx, cluster, k.kubeconfig, "")
	// a reused cluster is never deleted
	if created && os.Getenv("E2E_KEEP_CLUSTER") != "true" {
		defer func() {
			logf("deleting kind cluster %s", cluster)
			_ = execCmd(context.Background(), "", nil, nil, "kind", "delete", "cluster", "--name", cluster)
		}()
	}
	if err != nil {
		return fail(err)
	}
	if !created {
		if err := deleteNamespaces(ctx, testNamespaces...); err != nil {
			return fail(err)
		}
	}

	serverImage := serverImageRepo + ":" + serverImageTag
	if os.Getenv("E2E_SKIP_BUILD") != "true" {
		logf("building image %s", serverImage)
		if err := execCmd(ctx, repoRoot, nil, nil, "docker", "build", "-t", serverImage, "."); err != nil {
			return fail(err)
		}
	}
	if err := loadImage(ctx, serverImage); err != nil {
		return fail(err)
	}

	if err := setupFakeAWS(ctx); err != nil {
		k.diagnostics(flociNamespace, "kube-system")
		return fail(err)
	}
	flociAddr, stopFloci, err := k.portForward(ctx, flociNamespace, "svc/floci", 4566)
	if err != nil {
		k.diagnostics(flociNamespace)
		return fail(err)
	}
	defer stopFloci()
	if err := provisionIdentities("http://" + flociAddr); err != nil {
		k.diagnostics(flociNamespace)
		return fail(err)
	}

	logf("installing aws-auth-jwt into %s", appNamespace)
	if err := prepareNamespace(ctx, appNamespace); err != nil {
		return fail(err)
	}
	if err := installRelease(ctx, appNamespace, filepath.Join(repoRoot, "chart"), releaseValues(localImage, 1)); err != nil {
		k.diagnostics(appNamespace, flociNamespace, "kube-system")
		return fail(err)
	}
	// Not bound to the setup deadline: the forward must outlive it while the tests run.
	addr, stopApp, err := k.portForward(context.Background(), appNamespace, "svc/"+releaseName, apiPort)
	if err != nil {
		k.diagnostics(appNamespace)
		return fail(err)
	}
	defer stopApp()
	app = target{url: "http://" + addr}
	metricsAddr, stopMetrics, err := k.portForward(context.Background(), appNamespace, "svc/"+releaseName+"-metrics", metricsPort)
	if err != nil {
		k.diagnostics(appNamespace)
		return fail(err)
	}
	defer stopMetrics()
	appMetrics = target{url: "http://" + metricsAddr}
	if err := waitForHTTP(ctx, app.url+"/readyz"); err != nil {
		k.diagnostics(appNamespace, flociNamespace, "kube-system")
		return fail(err)
	}

	code := m.Run()
	if ctx.Err() != nil {
		logf("aborted: %v", context.Cause(ctx))
		code = 1
	}
	if code != 0 {
		k.diagnostics(appNamespace, flociNamespace, "kube-system", "cert-manager")
	}
	return code
}

// suiteTimeout returns how long the suite may run: the go test -timeout minus
// time for diagnostics and cluster cleanup, which a test binary panicking on
// its timeout would skip. 0 means no limit.
func suiteTimeout() time.Duration {
	f := flag.Lookup("test.timeout")
	if f == nil {
		return 0
	}
	d, err := time.ParseDuration(f.Value.String())
	if err != nil || d <= 0 {
		return 0
	}
	const reserve = 3 * time.Minute
	if d <= 2*reserve {
		return d / 2
	}
	return d - reserve
}
