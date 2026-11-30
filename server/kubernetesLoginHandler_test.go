package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
	log "github.com/sirupsen/logrus"
)

// examplePolicy is the policy documented in the README for a Kubernetes cluster.
const examplePolicy = `
package awsauthjwt.authz

default allow := false

# AWS logins of one account
allow if {
	input.auth_method == "aws"
	input.sts.account_id == "123456789012"
}

# the payments-api service account of the EKS cluster "prod-eu" may get tokens for "payments-api"
allow if {
	input.auth_method == "kubernetes"
	input.kubernetes.cluster == "prod-eu"
	input.kubernetes.namespace == "payments"
	input.kubernetes.service_account == "payments-api"
	input.audience == "payments-api"
}

claims["team"] := "payments" if {
	input.auth_method == "kubernetes"
	input.kubernetes.namespace == "payments"
}
`

type mockVerifier struct {
	id  *kubernetesIdentity
	err error
	raw string
}

func (m *mockVerifier) verify(_ context.Context, raw string) (*kubernetesIdentity, error) {
	m.raw = raw
	return m.id, m.err
}

func doKubernetesLogin(h http.Handler, method, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/v1/auth/kubernetes/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestKubernetesLoginHandler(t *testing.T) {
	captureLogs(t)
	keys := newTestKeys(t)
	settings.tokenExpirationDuration = time.Hour
	t.Cleanup(func() { initSettings() })

	cluster := newTestCluster(t, "prod-eu", "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE")
	other := newTestCluster(t, "dev", "https://oidc.eks.eu-central-1.amazonaws.com/id/DEV")
	h := &kubernetesLoginHandler{
		keys:      &staticKeyProvider{keys: keys},
		verifier:  newTestVerifier(t, cluster, other),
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
			if claims["sub"] != "k8s:prod-eu:payments:payments-api" || claims["aud"] != "payments-api" || claims["team"] != "payments" {
				t.Errorf("unexpected claims: %v", claims)
			}
			k8s, _ := claims["kubernetes"].(map[string]interface{})
			if k8s["cluster"] != "prod-eu" || k8s["namespace"] != "payments" || k8s["service_account"] != "payments-api" || k8s["pod_name"] != "pod-1" {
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
		{"other cluster, same names", map[string]any{"jwt": saToken(other, "payments", "payments-api"), "role": "payments-api"}},
		{"other service account", map[string]any{"jwt": saToken(cluster, "payments", "default"), "role": "payments-api"}},
		{"other audience", map[string]any{"jwt": saToken(cluster, "payments", "payments-api"), "role": "billing-api"}},
		{"invalid token", map[string]any{"jwt": "not-a-token", "role": "payments-api"}},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			if w := login(http.MethodPost, tc.body); w.Code != http.StatusUnauthorized {
				t.Errorf("status %d, want 401", w.Code)
			}
		})
	}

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

// capturingValidator records the policy input.
type capturingValidator struct{ input map[string]interface{} }

func (c *capturingValidator) HasAccess(requestData map[string]interface{}, audience string, id *identity) ValidatorResult {
	c.input = buildValidationInput(requestData, audience, id)
	return Allow(nil)
}

func TestKubernetesLoginHandlerCredentialHandling(t *testing.T) {
	buf := captureLogs(t)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() { log.SetLevel(log.InfoLevel) })

	validator := &capturingValidator{}
	verifier := &mockVerifier{id: &kubernetesIdentity{cluster: "c", namespace: "n", serviceAccount: "s", expiry: time.Now().Add(time.Minute)}}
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
	requested := validator.input["requested"].(map[string]interface{})
	if _, ok := requested["jwt"]; ok || requested["team"] != "visible" {
		t.Errorf("unexpected requested input: %v", requested)
	}
	if validator.input["auth_method"] != "kubernetes" || validator.input["sts"] != nil {
		t.Errorf("unexpected policy input: %v", validator.input)
	}
	if validator.input["kubernetes"].(map[string]interface{})["cluster"] != "c" {
		t.Errorf("unexpected policy input: %v", validator.input)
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
