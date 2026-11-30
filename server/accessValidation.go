package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown/print"
)

// policyEvaluationTimeout bounds a policy evaluation. The precheck runs with
// unauthenticated input, so a slow policy (e.g. regex or http.send on requested
// fields) must not tie up the server.
var policyEvaluationTimeout = 5 * time.Second

type AccessValidatior struct {
	rego     *rego.PreparedEvalQuery
	precheck *rego.PreparedEvalQuery
	context  context.Context
}

type validator interface {
	// Precheck decides with the unverified request, before the server contacts STS
	// or the issuer of a service account token, whether the login may proceed.
	Precheck(requestData map[string]interface{}, audience string, req *precheckRequest) bool
	// HasAccess decides about the authenticated caller.
	HasAccess(requestData map[string]interface{}, audience string, id *identity) ValidatorResult
}

// precheckRequest is the unverified part of a login request the precheck sees.
type precheckRequest struct {
	method string
	// input is merged into the precheck input, e.g. {"kubernetes": {"issuer": ...}}.
	input map[string]interface{}
	// requireRule denies if the policy has no precheck rule. Logins whose
	// verification contacts a server chosen by the caller (the issuer of a service
	// account token) require it, AWS logins don't, for backward compatibility.
	requireRule bool
}

type ValidatorResult struct {
	Allowed          bool
	AdditionalClaims map[string]interface{}
}

func Deny() ValidatorResult {
	return ValidatorResult{
		Allowed: false,
	}
}

func Allow(claims map[string]interface{}) ValidatorResult {
	return ValidatorResult{
		Allowed:          true,
		AdditionalClaims: claims,
	}
}

type regoLogWrapper struct{}

func (l regoLogWrapper) Print(ctx print.Context, s string) error {
	log.WithFields(log.Fields{"location": ctx.Location}).Debug(s)
	return nil
}

func NewAccessValidatorInternal(moduleLoader func(r *rego.Rego)) *AccessValidatior {
	ctx := context.Background()

	// precheck is collected into an array, which is empty if the rule is undefined
	precheck, err := rego.New(
		rego.Query(`precheck = [p | p := data.awsauthjwt.authz.precheck]`),
		moduleLoader,
		rego.EnablePrintStatements(settings.getLogLevel() == log.DebugLevel),
		rego.PrintHook(&regoLogWrapper{}),
	).PrepareForEval(ctx)
	if err != nil {
		log.Fatalf("Failed to prepare precheck query: %v", err)
		return nil
	}

	query, err := rego.New(
		// allow and claims are evaluated independently: a policy without (or with an
		// undefined) claims rule only means "no additional claims" and must not deny.
		// The comprehension collects claims into an array that is empty when undefined.
		rego.Query(`
		allow = data.awsauthjwt.authz.allow
		claims = [c | c := data.awsauthjwt.authz.claims]
		`),
		moduleLoader,
		rego.EnablePrintStatements(settings.getLogLevel() == log.DebugLevel),
		rego.PrintHook(&regoLogWrapper{}),
	).PrepareForEval(ctx)

	if err != nil {
		log.Fatalf("Failed to prepare query: %v", err)
		return nil
	}

	return &AccessValidatior{
		rego:     &query,
		precheck: &precheck,
		context:  ctx,
	}
}

func NewAccessValidator() *AccessValidatior {
	if settings.hasCustomPolicy() {
		return NewAccessValidatorFromFile(settings.policyFolder)
	} else {
		return NewAccessValidatorFromDefault()
	}
}

func NewAccessValidatorFromFile(filePath string) *AccessValidatior {
	log.Infof("Load rego policy from: %s", filePath)

	onlyFirstLevel := func(abspath string, info fs.FileInfo, depth int) bool {
		// we only want to load the first level of the directory
		// because in a kube environment, the directory is a symlink
		// and we don't want to load the symlinked files as this would
		// cause loading the same file twice
		return depth > 1 // return true to skip the path
	}

	return NewAccessValidatorInternal(rego.Load([]string{filePath}, onlyFirstLevel))
}

func NewAccessValidatorFromDefault() *AccessValidatior {
	log.Warn("No OPA policy configured, the built-in default policy denies every login")

	return NewAccessValidatorInternal(rego.Module("awsauthjwt.rego", `
	package awsauthjwt.authz

	default allow := false
	`))
}

func (v *AccessValidatior) Precheck(requestData map[string]interface{}, audience string, req *precheckRequest) bool {
	defer measureTime(policyEvaluationDuration)()

	input := buildPolicyInput(requestData, audience, req.method, req.input)
	ctx, cancel := context.WithTimeout(v.context, policyEvaluationTimeout)
	defer cancel()
	results, err := v.precheck.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		log.Warnf("Failed to evaluate precheck: %v", err)
		return false
	} else if len(results) == 0 {
		log.Debug("Precheck query has no result, denying")
		return false
	}
	values, _ := results[0].Bindings["precheck"].([]interface{})
	if len(values) == 0 {
		if req.requireRule {
			log.Debugf("No precheck rule in the policy, denying the %s login", req.method)
			return false
		}
		return true
	}
	allowed, ok := values[0].(bool)
	if !ok {
		log.Warnf("precheck is not a bool: %v", values[0])
		return false
	}
	return allowed
}

func (v *AccessValidatior) HasAccess(requestData map[string]interface{}, audience string, id *identity) ValidatorResult {
	defer measureTime(policyEvaluationDuration)()

	input := buildValidationInput(requestData, audience, id)

	ctx, cancel := context.WithTimeout(v.context, policyEvaluationTimeout)
	defer cancel()
	results, err := v.rego.Eval(ctx, rego.EvalInput(input))

	if err != nil {
		log.Warnf("Failed to evaluate policy: %v", err)
		return Deny()
	} else if len(results) == 0 {
		log.Debug("Access denied, allow is undefined")
		return Deny()
	} else if allowResult, ok := results[0].Bindings["allow"].(bool); !ok {
		log.Warnf("allowResult is not a bool: %v", allowResult)
		return Deny()
	} else if !allowResult {
		log.Debug("Access denied by policy")
		return Deny()
	} else if additionalClaimsResult, ok := firstClaims(results[0].Bindings["claims"]); ok {
		log.Debugf("Access allowed by policy, additional claims: %v", additionalClaimsResult)
		return Allow(additionalClaimsResult)
	} else {
		log.Debug("Access allowed by policy. No additional claims.")
		return Allow(map[string]interface{}{})
	}
}

// firstClaims extracts the claims object from the claims binding of the query, which
// is an array holding the value of the claims rule, or empty if the rule is undefined.
func firstClaims(binding interface{}) (map[string]interface{}, bool) {
	values, ok := binding.([]interface{})
	if !ok || len(values) == 0 {
		return nil, false
	}
	claims, ok := values[0].(map[string]interface{})
	return claims, ok
}

// buildValidationInput builds the policy input. audience is the effective audience,
// i.e. the value the token's aud claim will have. Credential fields of the request
// are not passed to the policy.
func buildValidationInput(requestData map[string]interface{}, audience string, id *identity) map[string]interface{} {
	return buildPolicyInput(requestData, audience, id.method, id.policyInput)
}

func buildPolicyInput(requestData map[string]interface{}, audience, method string, extra map[string]interface{}) map[string]interface{} {
	inputRequested := map[string]interface{}{}
	for key, value := range requestData {
		if !isCredentialField(key) {
			inputRequested[key] = value
		}
	}

	input := map[string]interface{}{
		"auth_method": method,
		"audience":    audience,
		"requested":   inputRequested,
	}
	for key, value := range extra {
		input[key] = value
	}
	return input
}

// maxCanaryLiterals caps the string literals of the policy tried in canaries.
const maxCanaryLiterals = 1000

// maxCanaryEvaluations caps the policy evaluations of the startup check per login
// method. Above it, fewer combinations of the canary's fields are tried.
const maxCanaryEvaluations = 20000

// permissiveFor returns the login methods for which the policy allows canary
// identities nobody can have configured: an AWS role of an unknown account and a
// Kubernetes service account of an unknown issuer. Besides random values, the
// canaries use the string literals of the policy as audience, AWS role name and
// Kubernetes namespace / service account, in combination. A policy allowing one,
// e.g. "allow := true", "allow if input.audience == \"payments-api\"" or
// "allow if endswith(input.sts.arn, \":role/deploy\")", issues tokens to every AWS
// account or cluster. The precheck isn't evaluated.
func (v *AccessValidatior) permissiveFor(methods []string) []string {
	random := make([]byte, 8)
	_, _ = rand.Read(random)
	canary := "aws-auth-jwt-canary-" + hex.EncodeToString(random)
	literals := v.stringLiterals(maxCanaryLiterals)

	values := append([]string{canary}, literals...)
	roleNames := []string{canary}
	seen := map[string]bool{canary: true}
	for _, literal := range literals {
		// ":role/deploy" or "role/deploy" in an ARN check becomes the role name "deploy"
		name := literal[strings.LastIndex(literal, "/")+1:]
		for _, n := range []string{literal, name} {
			if n != "" && !seen[n] {
				seen[n] = true
				roleNames = append(roleNames, n)
			}
		}
	}

	allows := map[string]func(fields []string) bool{
		// fields: audience, role name
		authMethodAWS: func(fields []string) bool {
			id := awsIdentity(&UpstreamResponseSuccess{
				RoleArn:   "arn:aws:iam::000000000000:role/" + fields[1],
				AccountId: "000000000000",
				UserId:    "AROA" + canary,
			})
			return v.HasAccess(map[string]interface{}{"role": fields[0]}, fields[0], id).Allowed
		},
		// fields: audience, namespace, service account
		authMethodKubernetes: func(fields []string) bool {
			id := (&kubernetesIdentity{
				issuer:         "https://" + canary + ".invalid",
				namespace:      fields[1],
				serviceAccount: fields[2],
			}).toIdentity()
			return v.HasAccess(map[string]interface{}{"role": fields[0]}, fields[0], id).Allowed
		},
	}
	dimensions := map[string][][]string{
		authMethodAWS:        {values, roleNames},
		authMethodKubernetes: {values, values, values},
	}

	var permissive []string
	for _, method := range methods {
		if anyCombination(dimensions[method], maxCanaryEvaluations, allows[method]) {
			permissive = append(permissive, method)
		}
	}
	return permissive
}

// anyCombination reports whether f is true for a combination of one value per
// dimension; the first value of each dimension is its neutral one. All combinations
// are tried if they fit into budget, otherwise those varying at most two dimensions,
// otherwise those varying one.
func anyCombination(dimensions [][]string, budget int, f func([]string) bool) bool {
	for varied := len(dimensions); varied >= 1; varied-- {
		subsets := subsetsOfSize(len(dimensions), varied)
		total := 0
		for _, subset := range subsets {
			n := 1
			for _, d := range subset {
				n *= len(dimensions[d])
			}
			total += n
		}
		if total > budget && varied > 1 {
			continue
		}
		for _, subset := range subsets {
			fields := make([]string, len(dimensions))
			for d := range dimensions {
				fields[d] = dimensions[d][0]
			}
			if tryCombinations(dimensions, subset, fields, f) {
				return true
			}
		}
		return false
	}
	return false
}

// tryCombinations sets the dimensions in subset to each of their values in turn.
func tryCombinations(dimensions [][]string, subset []int, fields []string, f func([]string) bool) bool {
	if len(subset) == 0 {
		return f(fields)
	}
	d := subset[0]
	for _, value := range dimensions[d] {
		fields[d] = value
		if tryCombinations(dimensions, subset[1:], fields, f) {
			return true
		}
	}
	fields[d] = dimensions[d][0]
	return false
}

// subsetsOfSize returns the subsets of {0, ..., n-1} with k elements.
func subsetsOfSize(n, k int) [][]int {
	if k == 0 {
		return [][]int{{}}
	}
	var subsets [][]int
	for first := 0; first <= n-k; first++ {
		for _, rest := range subsetsOfSize(n-first-1, k-1) {
			subset := []int{first}
			for _, r := range rest {
				subset = append(subset, first+1+r)
			}
			subsets = append(subsets, subset)
		}
	}
	return subsets
}

// stringLiterals returns up to limit distinct string literals of the policy modules.
func (v *AccessValidatior) stringLiterals(limit int) []string {
	seen := map[string]bool{}
	for _, module := range v.rego.Modules() {
		ast.WalkTerms(module, func(term *ast.Term) bool {
			if str, ok := term.Value.(ast.String); ok && str != "" {
				seen[string(str)] = true
			}
			return false
		})
	}
	literals := make([]string, 0, len(seen))
	for literal := range seen {
		literals = append(literals, literal)
	}
	sort.Strings(literals)
	if len(literals) > limit {
		literals = literals[:limit]
	}
	return literals
}
