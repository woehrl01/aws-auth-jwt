package main

import (
	"context"
	"io/fs"

	log "github.com/sirupsen/logrus"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown/print"
)

type AccessValidatior struct {
	rego    *rego.PreparedEvalQuery
	context context.Context
}

type validator interface {
	HasAccess(requestData map[string]interface{}, audience string, upstreamResponse *UpstreamResponseSuccess) ValidatorResult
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
		rego:    &query,
		context: ctx,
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

func (v *AccessValidatior) HasAccess(requestData map[string]interface{}, audience string, upstreamResponse *UpstreamResponseSuccess) ValidatorResult {
	defer measureTime(policyEvaluationDuration)()

	input := buildValidationInput(requestData, audience, upstreamResponse)

	results, err := v.rego.Eval(v.context, rego.EvalInput(input))

	if err != nil || len(results) == 0 {
		log.Warnf("Failed to evaluate policy: %v", err)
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
// i.e. the value the token's aud claim will have.
func buildValidationInput(requestData map[string]interface{}, audience string, upstreamResponse *UpstreamResponseSuccess) map[string]interface{} {
	inputRequested := map[string]interface{}{}
	for key, value := range requestData {
		switch key {
		case "iam_http_request_method", "iam_request_url", "iam_request_body", "iam_request_headers":
			continue
		default:
			inputRequested[key] = value
		}
	}

	input := map[string]interface{}{
		"audience":  audience,
		"requested": inputRequested,
		"sts": map[string]interface{}{
			"arn":        upstreamResponse.RoleArn,
			"account_id": upstreamResponse.AccountId,
			"user_id":    upstreamResponse.UserId,
		},
	}

	return input
}
