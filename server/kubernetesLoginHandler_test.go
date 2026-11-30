package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/open-policy-agent/opa/v1/rego"
	log "github.com/sirupsen/logrus"
)

// examplePolicy is the policy documented in docs/policies.md for AWS and Kubernetes logins.
const examplePolicy = `
package awsauthjwt.authz

# the trusted service account issuers (clusters)
issuers := {
	"https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE": "prod-eu",
}

audiences := {"payments-api"}

# precheck runs before the server calls STS or fetches the keys of an issuer,
# with the unverified request
default precheck := false

# input.aws.account_id is decoded from the unverified access key id, which
# doesn't contain it for old access keys
precheck if {
	input.auth_method == "aws"
	aws_account_trusted
	input.audience in audiences
}

aws_account_trusted if input.aws.account_id in {"123456789012"}

aws_account_trusted if not input.aws.account_id_known

precheck if {
	input.auth_method == "kubernetes"
	issuers[input.kubernetes.issuer]
}

default allow := false

# AWS logins of one account
allow if {
	input.auth_method == "aws"
	input.sts.account_id == "123456789012"
}

# the payments-api service account of the EKS cluster "prod-eu" may get tokens for "payments-api"
allow if {
	input.auth_method == "kubernetes"
	issuers[input.kubernetes.issuer] == "prod-eu"
	input.kubernetes.namespace == "payments"
	input.kubernetes.service_account == "payments-api"
	input.audience == "payments-api"
}

claims["cluster"] := issuers[input.kubernetes.issuer] if input.auth_method == "kubernetes"

claims["team"] := "payments" if {
	input.auth_method == "kubernetes"
	input.kubernetes.namespace == "payments"
}
`

type mockVerifier struct {
	id      *kubernetesIdentity
	err     error
	raw     string
	issuer  string
	verifed bool
}

func (m *mockVerifier) parse(raw string) (*unverifiedServiceAccount, error) {
	m.raw = raw
	return &unverifiedServiceAccount{issuer: m.issuer, namespace: "n", serviceAccount: "s"}, nil
}

func (m *mockVerifier) verify(context.Context, *unverifiedServiceAccount) (*kubernetesIdentity, error) {
	m.verifed = true
	return m.id, m.err
}

func doKubernetesLogin(h http.Handler, method, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/v1/auth/kubernetes/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// countingVerifier is a test verifier for the clusters that counts key fetches per issuer.
func countingVerifier(t *testing.T, fetches map[string]*atomic.Int64, clusters ...*testCluster) *kubernetesVerifier {
	v := newTestVerifier(t, clusters...)
	inner := v.keys.fetch
	v.keys = newIssuerKeySets(func(ctx context.Context, issuer string) (*jose.JSONWebKeySet, error) {
		if fetches[issuer] == nil {
			fetches[issuer] = &atomic.Int64{}
		}
		fetches[issuer].Add(1)
		return inner(ctx, issuer)
	})
	return v
}

func TestKubernetesLoginHandler(t *testing.T) {
	captureLogs(t)
	keys := newTestKeys(t)
	settings.tokenExpirationDuration = time.Hour
	t.Cleanup(func() { initSettings() })

	cluster := newTestCluster(t, "prod-eu", "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE")
	other := newTestCluster(t, "dev", "https://oidc.eks.eu-central-1.amazonaws.com/id/DEV")
	fetches := map[string]*atomic.Int64{}
	h := &kubernetesLoginHandler{
		keys:      &staticKeyProvider{keys: keys},
		verifier:  countingVerifier(t, fetches, cluster, other),
		validator: NewAccessValidatorInternal(rego.Module("policy.rego", examplePolicy)),
	}
	saToken := func(c *testCluster, namespace, sa string) string {
		tok := c.token(time.Now()).with("sub", "system:serviceaccount:"+namespace+":"+sa)
		tok.claims["kubernetes.io"] = map[string]any{
			"namespace":      namespace,
			"serviceaccount": map[string]any{"name": sa, "uid": "sa-uid"},
			"pod":            map[string]any{"name": "pod-1", "uid": "pod-uid"},
		}
		return tok.sign(t)
	}
	login := func(method string, body map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		return doKubernetesLogin(h, method, string(b))
	}

	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run("allowed "+method, func(t *testing.T) {
			before := time.Now()
			w := login(method, map[string]any{"jwt": saToken(cluster, "payments", "payments-api"), "role": "payments-api"})
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			_, claims := parseIssuedToken(t, w, keys)
			if claims["sub"] != cluster.issuer+"#system:serviceaccount:payments:payments-api" || claims["aud"] != "payments-api" ||
				claims["team"] != "payments" || claims["cluster"] != "prod-eu" {
				t.Errorf("unexpected claims: %v", claims)
			}
			k8s, _ := claims["kubernetes"].(map[string]interface{})
			if k8s["issuer"] != cluster.issuer || k8s["namespace"] != "payments" || k8s["service_account"] != "payments-api" || k8s["pod_name"] != "pod-1" {
				t.Errorf("unexpected kubernetes claim: %v", claims["kubernetes"])
			}
			// the issued token does not outlive the 10 minute service account token
			exp := time.Unix(int64(claims["exp"].(float64)), 0)
			if exp.After(before.Add(10*time.Minute+time.Second)) || exp.Before(before.Add(9*time.Minute)) {
				t.Errorf("exp %s not capped at the service account token's expiry", exp)
			}
			if _, ok := claims["account_id"]; ok {
				t.Errorf("AWS claims in a Kubernetes token: %v", claims)
			}
		})
	}

	denied := []struct {
		name string
		body map[string]any
	}{
		{"untrusted cluster, same names", map[string]any{"jwt": saToken(other, "payments", "payments-api"), "role": "payments-api"}},
		{"other service account", map[string]any{"jwt": saToken(cluster, "payments", "default"), "role": "payments-api"}},
		{"other audience", map[string]any{"jwt": saToken(cluster, "payments", "payments-api"), "role": "billing-api"}},
		{"forged token of a trusted issuer", map[string]any{"jwt": func() string {
			tok := other.token(time.Now()).with("iss", cluster.issuer)
			return tok.sign(t)
		}(), "role": "payments-api"}},
		{"invalid token", map[string]any{"jwt": "not-a-token", "role": "payments-api"}},
		// accepted by the verifier's clock skew leeway, but must not yield an expired token
		{"expired within the leeway", map[string]any{"jwt": func() string {
			tok := cluster.token(time.Now().Add(-10*time.Minute-30*time.Second)).with("sub", "system:serviceaccount:payments:payments-api")
			tok.claims["kubernetes.io"] = map[string]any{"namespace": "payments", "serviceaccount": map[string]any{"name": "payments-api"}}
			return tok.sign(t)
		}(), "role": "payments-api"}},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			if w := login(http.MethodPost, tc.body); w.Code != http.StatusUnauthorized {
				t.Errorf("status %d, want 401", w.Code)
			}
		})
	}

	t.Run("untrusted issuers are never contacted", func(t *testing.T) {
		if n := fetches[other.issuer]; n != nil {
			t.Errorf("keys of the untrusted issuer fetched %d times", n.Load())
		}
		if n := fetches[cluster.issuer]; n == nil || n.Load() != 1 {
			t.Errorf("keys of the trusted issuer not fetched once: %v", n)
		}
	})

	badRequests := []struct {
		name string
		body string
	}{
		{"no jwt", `{"role": "payments-api"}`},
		{"empty jwt", `{"jwt": ""}`},
		{"jwt not a string", `{"jwt": 1}`},
		{"audience and role differ", `{"jwt": "x", "audience": "a", "role": "b"}`},
	}
	for _, tc := range badRequests {
		t.Run(tc.name, func(t *testing.T) {
			if w := doKubernetesLogin(h, http.MethodPost, tc.body); w.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400", w.Code)
			}
		})
	}

	t.Run("GET is not allowed", func(t *testing.T) {
		if w := doKubernetesLogin(h, http.MethodGet, `{}`); w.Code != http.StatusNotFound {
			t.Errorf("status %d, want 404", w.Code)
		}
	})
}

func TestKubernetesLoginHandlerPolicyWithoutPrecheck(t *testing.T) {
	captureLogs(t)
	cluster := newTestCluster(t, "prod-eu", "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE")
	fetches := map[string]*atomic.Int64{}
	h := &kubernetesLoginHandler{
		keys:     &staticKeyProvider{keys: newTestKeys(t)},
		verifier: countingVerifier(t, fetches, cluster),
		// a policy written for AWS logins only, allowing everything
		validator: NewAccessValidatorInternal(rego.Module("policy.rego", "package awsauthjwt.authz\n\nallow := true\n")),
	}
	b, _ := json.Marshal(map[string]any{"jwt": cluster.token(time.Now()).sign(t)})
	if w := doKubernetesLogin(h, http.MethodPost, string(b)); w.Code != http.StatusUnauthorized {
		t.Errorf("status %d, want 401: Kubernetes logins require a precheck rule", w.Code)
	}
	if len(fetches) != 0 {
		t.Errorf("keys fetched without a precheck rule")
	}
}

func TestKubernetesLoginHandlerKeysUnavailable(t *testing.T) {
	captureLogs(t)
	h := &kubernetesLoginHandler{
		keys:      &staticKeyProvider{keys: newTestKeys(t)},
		verifier:  &mockVerifier{err: fmt.Errorf("%w: down", errKeysUnavailable)},
		validator: &mockValidator{},
	}
	if w := doKubernetesLogin(h, http.MethodPost, `{"jwt": "x"}`); w.Code != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503", w.Code)
	}
}

func TestKubernetesLoginHandlerPrecheckDenied(t *testing.T) {
	captureLogs(t)
	verifier := &mockVerifier{err: errors.New("must not be called")}
	h := &kubernetesLoginHandler{keys: &staticKeyProvider{keys: newTestKeys(t)}, verifier: verifier, validator: &mockValidator{}}
	if w := doKubernetesLogin(h, http.MethodPost, `{"jwt": "x", "precheck": "deny"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("status %d, want 401", w.Code)
	}
	if verifier.verifed {
		t.Errorf("token verified although the precheck denied it")
	}
}

// capturingValidator records the policy inputs.
type capturingValidator struct{ precheckInput, input map[string]interface{} }

func (c *capturingValidator) Precheck(requestData map[string]interface{}, audience string, req *precheckRequest) bool {
	c.precheckInput = buildPolicyInput(requestData, audience, req.method, req.input)
	return true
}

func (c *capturingValidator) HasAccess(requestData map[string]interface{}, audience string, id *identity) ValidatorResult {
	c.input = buildValidationInput(requestData, audience, id)
	return Allow(nil)
}

func TestKubernetesLoginHandlerCredentialHandling(t *testing.T) {
	buf := captureLogs(t)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() { log.SetLevel(log.InfoLevel) })

	validator := &capturingValidator{}
	verifier := &mockVerifier{issuer: "https://i", id: &kubernetesIdentity{issuer: "https://i", namespace: "n", serviceAccount: "s", expiry: time.Now().Add(time.Minute)}}
	h := &kubernetesLoginHandler{keys: &staticKeyProvider{keys: newTestKeys(t)}, verifier: verifier, validator: validator}

	w := doKubernetesLogin(h, http.MethodPost, `{"jwt": "SECRET-TOKEN", "role": "r", "team": "visible"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if verifier.raw != "SECRET-TOKEN" {
		t.Errorf("verifier got %q", verifier.raw)
	}
	if strings.Contains(buf.String(), "SECRET-TOKEN") {
		t.Errorf("service account token leaked into logs: %s", buf.String())
	}
	for name, input := range map[string]map[string]interface{}{"precheck": validator.precheckInput, "allow": validator.input} {
		requested := input["requested"].(map[string]interface{})
		if _, ok := requested["jwt"]; ok || requested["team"] != "visible" {
			t.Errorf("%s: unexpected requested input: %v", name, requested)
		}
		if input["auth_method"] != "kubernetes" || input["sts"] != nil || input["audience"] != "r" {
			t.Errorf("%s: unexpected policy input: %v", name, input)
		}
		if input["kubernetes"].(map[string]interface{})["issuer"] != "https://i" {
			t.Errorf("%s: unexpected policy input: %v", name, input)
		}
	}
}

func TestAWSPolicyInputHasAuthMethod(t *testing.T) {
	input := buildValidationInput(map[string]interface{}{"role": "r", "iam_request_body": "secret", "jwt": "secret"}, "r", awsIdentity(testUpstreamSuccess.Success))
	if input["auth_method"] != "aws" || input["sts"] == nil || input["kubernetes"] != nil {
		t.Errorf("unexpected input: %v", input)
	}
	requested := input["requested"].(map[string]interface{})
	if len(requested) != 1 || requested["role"] != "r" {
		t.Errorf("credential fields passed to the policy: %v", requested)
	}
}

// awsLoginBody returns a login request signed (as far as the precheck can tell)
// with the access key id.
func awsLoginBody(keyID, role string) string {
	headers, _ := json.Marshal(map[string]any{"Authorization": "AWS4-HMAC-SHA256 Credential=" + keyID + "/20261130/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=abc"})
	body, _ := json.Marshal(map[string]any{"role": role, "iam_request_headers": base64.StdEncoding.EncodeToString(headers)})
	return string(body)
}

func TestAWSLoginPrecheck(t *testing.T) {
	captureLogs(t)
	settings.tokenExpirationDuration = time.Hour
	t.Cleanup(func() { initSettings() })
	validator := NewAccessValidatorInternal(rego.Module("policy.rego", examplePolicy))
	upstream := &mockUpstream{response: UpstreamResponse{LoginSucceeded: true, Success: &UpstreamResponseSuccess{AccountId: "123456789012", RoleArn: "arn"}}}
	h := &loginHandler{keys: &staticKeyProvider{keys: newTestKeys(t)}, upstream: upstream, validator: validator}

	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantCalls  int
	}{
		{"unknown audience", awsLoginBody(testKeyID123456789012, "unknown-api"), http.StatusUnauthorized, 0},
		{"untrusted account", awsLoginBody("ASIAQNZGKIQY56JQ7WML", "payments-api"), http.StatusUnauthorized, 0},
		{"trusted account", awsLoginBody(testKeyID123456789012, "payments-api"), http.StatusOK, 1},
		{"account not encoded in the key id", awsLoginBody("AKIAIOSFODNN7EXAMPLE", "payments-api"), http.StatusOK, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream.calls = 0
			if w := doLoginRequest(h, tc.body); w.Code != tc.wantStatus {
				t.Errorf("status %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if upstream.calls != tc.wantCalls {
				t.Errorf("STS called %d times, want %d", upstream.calls, tc.wantCalls)
			}
		})
	}

	t.Run("precheck input", func(t *testing.T) {
		v := &capturingValidator{}
		h := &loginHandler{keys: &staticKeyProvider{keys: newTestKeys(t)}, upstream: upstream, validator: v}
		doLoginRequest(h, awsLoginBody(testKeyID123456789012, "payments-api"))
		if aws, _ := v.precheckInput["aws"].(map[string]interface{}); aws["account_id"] != "123456789012" || aws["account_id_known"] != true || v.precheckInput["auth_method"] != "aws" {
			t.Errorf("unexpected precheck input: %v", v.precheckInput)
		}
		doLoginRequest(h, awsLoginBody("AKIAIOSFODNN7EXAMPLE", "payments-api"))
		if aws, _ := v.precheckInput["aws"].(map[string]interface{}); aws["account_id"] != "" || aws["account_id_known"] != false {
			t.Errorf("unexpected precheck input for an old key: %v", v.precheckInput)
		}
		if _, ok := v.input["aws"]; ok {
			t.Errorf("the unverified account must not be in the allow input: %v", v.input)
		}
	})

	t.Run("account of the key id must match STS", func(t *testing.T) {
		// a validator allowing everything: the server itself denies the mismatch
		mismatch := &mockUpstream{response: UpstreamResponse{LoginSucceeded: true, Success: &UpstreamResponseSuccess{AccountId: "999999999999", RoleArn: "arn"}}}
		h := &loginHandler{keys: &staticKeyProvider{keys: newTestKeys(t)}, upstream: mismatch, validator: &mockValidator{}}
		if w := doLoginRequest(h, awsLoginBody(testKeyID123456789012, "any")); w.Code != http.StatusUnauthorized {
			t.Errorf("status %d, want 401", w.Code)
		}
		if w := doLoginRequest(h, awsLoginBody("AKIAIOSFODNN7EXAMPLE", "any")); w.Code != http.StatusOK {
			t.Errorf("status %d, want 200 for a key id without account", w.Code)
		}
	})

	t.Run("policy without precheck", func(t *testing.T) {
		upstream.calls = 0
		h.validator = NewAccessValidatorInternal(rego.Module("policy.rego", "package awsauthjwt.authz\n\nallow := true\n"))
		if w := doLoginRequest(h, `{"role": "anything"}`); w.Code != http.StatusOK || upstream.calls != 1 {
			t.Errorf("status %d, %d STS calls: AWS logins must work without a precheck rule", w.Code, upstream.calls)
		}
	})

	t.Run("non-boolean precheck denies", func(t *testing.T) {
		upstream.calls = 0
		h.validator = NewAccessValidatorInternal(rego.Module("policy.rego", "package awsauthjwt.authz\n\nprecheck := \"yes\"\nallow := true\n"))
		if w := doLoginRequest(h, `{"role": "anything"}`); w.Code != http.StatusUnauthorized || upstream.calls != 0 {
			t.Errorf("status %d, %d STS calls, want 401 without STS call", w.Code, upstream.calls)
		}
	})
}
