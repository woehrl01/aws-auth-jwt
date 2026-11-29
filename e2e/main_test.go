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
// installs a fresh release that most tests talk to. The key rotation and
// migration tests install their own releases in separate namespaces.
//
// Requirements: docker, kind, kubectl, helm and git (with tags) on PATH.
//
// Environment variables:
//
//	E2E_CLUSTER_NAME   kind cluster name (default: aws-auth-jwt-e2e)
//	E2E_KEEP_CLUSTER   if "true", the cluster is not deleted after the run
//	E2E_REUSE_CLUSTER  if "true", an existing cluster with the same name is reused
//	E2E_SKIP_BUILD     if "true", the aws-auth-jwt image is not rebuilt (must exist locally)
//	E2E_LEGACY_REF     git ref of the release the migration test upgrades from (default: v0.10.3)
package e2e

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws/credentials"
)

const (
	// appNamespace hosts the fresh install used by most tests.
	appNamespace = "aws-auth-jwt-e2e"
	// rotationNamespace and migrationNamespace host the releases of TestKeyRotation and TestMigration.
	rotationNamespace  = "aws-auth-jwt-rotation"
	migrationNamespace = "aws-auth-jwt-migration"
	flociNamespace     = "floci"
	// releaseName contains the chart name, so it is also the chart's fullname in every namespace.
	releaseName = "aws-auth-jwt"

	serverImageRepo    = "aws-auth-jwt"
	serverImageTag     = "e2e"
	flociImage         = "floci/floci:2.5.0"
	stsProxyImage      = "nginx:1.29-alpine"
	certManagerVersion = "v1.21.3"
	defaultLegacyRef   = "v0.10.3"

	issuer    = "e2e-issuer"
	awsRegion = "us-east-1"
	tokenTTL  = 15 * time.Minute

	// accountID is the floci default account, in which all identities are created.
	accountID = "111111111111"

	keySetLabel        = "aws-auth-jwt.woehrl01.github.io/key-set"
	activeAtAnnotation = "aws-auth-jwt.woehrl01.github.io/active-at"
	createdAnnotation  = "aws-auth-jwt.woehrl01.github.io/created-at"
)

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
reserved := {"sub", "iss", "aud", "azp", "kid", "iat", "nbf"}

claims[name] := "injected" if {
	input.requested.inject_reserved == true
	some name in reserved
}

claims["exp"] := 1 if {
	input.requested.inject_reserved == true
}
`

var (
	k        *kube
	cluster  string
	repoRoot string
	workDir  string
	// stsCA is the PEM encoded CA that issued the certificate of the STS proxy.
	stsCA []byte

	// app is the port-forwarded fresh install in appNamespace.
	app target
)

// Identities provisioned in floci by TestMain.
var (
	// adminCreds are temporary credentials of the assumed role "admin" (allowed, gets the admin claim).
	adminCreds *credentials.Credentials
	// developerCreds are long-term access keys of the IAM user "developer" (allowed).
	developerCreds *credentials.Credentials
	// untrustedCreds are temporary credentials of the assumed role "untrusted" (rejected by policy).
	untrustedCreds *credentials.Credentials
	// developerAccessKeyID is used to build credentials with a wrong secret.
	developerAccessKeyID string
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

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
	if err := setupCluster(ctx, k.kubeconfig); err != nil {
		return fail(err)
	}
	if os.Getenv("E2E_KEEP_CLUSTER") != "true" {
		defer func() {
			logf("deleting kind cluster %s", cluster)
			_ = execCmd(context.Background(), "", nil, nil, "kind", "delete", "cluster", "--name", cluster)
		}()
	}
	if err := resetNamespaces(ctx); err != nil {
		return fail(err)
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
		k.diagnostics(flociNamespace)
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
	if err := installRelease(ctx, appNamespace, filepath.Join(repoRoot, "chart"), releaseValues(serverImageTag, 1)); err != nil {
		k.diagnostics(appNamespace, flociNamespace)
		return fail(err)
	}
	// Not bound to the setup deadline: the forward must outlive it while the tests run.
	addr, stopApp, err := k.portForward(context.Background(), appNamespace, "svc/"+releaseName, 8081)
	if err != nil {
		k.diagnostics(appNamespace)
		return fail(err)
	}
	defer stopApp()
	app = target{url: "http://" + addr}
	if err := waitForHTTP(ctx, app.url+"/readyz"); err != nil {
		k.diagnostics(appNamespace)
		return fail(err)
	}

	code := m.Run()
	if code != 0 {
		k.diagnostics(appNamespace, flociNamespace)
	}
	return code
}
