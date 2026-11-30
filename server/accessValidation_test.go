package main

import (
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
)

func TestAccessValidatior_HasAccess(t *testing.T) {
	captureLogs(t)

	testCases := []struct {
		name string
		// The input data for the rego query
		rule        string
		requestData map[string]interface{}
		audience    string
		// The expected result
		expectedResult bool
		expectedClaims map[string]interface{}
	}{
		{
			name: "Test allow with claims",
			rule: `
				allow = true
				claims = {"foo": "bar"}
			`,
			expectedResult: true,
			expectedClaims: map[string]interface{}{
				"foo": "bar",
			},
		},
		{
			name: "Test deny without claims",
			rule: `
				allow = false
				claims = {}
			`,
			expectedResult: false,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Test deny with claims",
			rule: `
				allow = false
				claims = {"foo": "bar"}
			`,
			expectedResult: false,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Test allow without claims",
			rule: `
				allow = true
				claims = {}
			`,
			expectedResult: true,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Test allow with claims and input",
			rule: `
				allow = input.requested.foo == "bar"
				claims = {"foo": "bar"}
			`,
			requestData: map[string]interface{}{
				"foo": "bar",
			},
			expectedResult: true,
			expectedClaims: map[string]interface{}{
				"foo": "bar",
			},
		},
		{
			name: "Test deny without claims and input",
			rule: `
				allow = input.requested.foo == "foo"
				claims = {}
			`,
			requestData: map[string]interface{}{
				"foo": "bar",
			},
			expectedResult: false,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Invalid rule",
			rule: `
				other = true
				claimZ = {"foo": "bar"}
			`,
			requestData:    map[string]interface{}{},
			expectedResult: false,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Invalid claims",
			rule: `
				allow = true
				claims = "foo"
			`,
			requestData:    map[string]interface{}{},
			expectedResult: true,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Invalid allow",
			rule: `
				allow = "foo"
				claims = {"foo": "bar"}
			`,
			requestData:    map[string]interface{}{},
			expectedResult: false,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Allow without claims rule",
			rule: `
				allow = true
			`,
			expectedResult: true,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Allow with undefined claims",
			rule: `
				allow = true
				claims = {"foo": "bar"} if { input.requested.foo == "nope" }
			`,
			requestData:    map[string]interface{}{"foo": "bar"},
			expectedResult: true,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Undefined allow",
			rule: `
				allow if { input.requested.foo == "nope" }
				claims = {"foo": "bar"}
			`,
			requestData:    map[string]interface{}{"foo": "bar"},
			expectedResult: false,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Evaluation error denies",
			rule: `
				allow = true
				allow = false
			`,
			expectedResult: false,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Allow based on effective audience",
			rule: `
				allow if { input.audience == "my-audience" }
				claims = {"aud_seen": input.audience}
			`,
			requestData:    map[string]interface{}{"role": "my-audience"},
			audience:       "my-audience",
			expectedResult: true,
			expectedClaims: map[string]interface{}{"aud_seen": "my-audience"},
		},
		{
			name: "Deny based on effective audience",
			rule: `
				allow if { input.audience == "my-audience" }
			`,
			audience:       "other",
			expectedResult: false,
			expectedClaims: map[string]interface{}{},
		},
		{
			name: "Signed request is not part of the input",
			rule: `
				allow if { not input.requested.iam_request_headers; input.sts.account_id == "123456789012" }
			`,
			requestData:    map[string]interface{}{"iam_request_headers": "secret"},
			expectedResult: true,
			expectedClaims: map[string]interface{}{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {

			v := NewAccessValidatorInternal(rego.Module("test.rego", "package awsauthjwt.authz\n"+tc.rule+"\n"))

			requestData := tc.requestData
			upstreamResponse := &UpstreamResponseSuccess{
				RoleArn:   "arn:aws:sts::123456789012:assumed-role/role-name/role-session-name",
				AccountId: "123456789012",
				UserId:    "AIDAJQABLZS4A3QDU576Q",
			}
			result := v.HasAccess(requestData, tc.audience, awsIdentity(upstreamResponse))
			if result.Allowed != tc.expectedResult {
				t.Errorf("Unexpected result: %v", result)
			}
			if len(result.AdditionalClaims) != len(tc.expectedClaims) {
				t.Errorf("Unexpected additional claims: %v", result.AdditionalClaims)
			}
			for k, v := range tc.expectedClaims {
				if result.AdditionalClaims[k] != v {
					t.Errorf("Unexpected additional claims: %v", result.AdditionalClaims)
				}
			}
		})
	}
}

func TestDefaultPolicyDeniesEverything(t *testing.T) {
	captureLogs(t)

	v := NewAccessValidatorFromDefault()
	result := v.HasAccess(map[string]interface{}{"role": "generic"}, "generic", awsIdentity(&UpstreamResponseSuccess{
		RoleArn:   "arn:aws:iam::123456789012:role/role-name",
		AccountId: "123456789012",
		UserId:    "AIDAJQABLZS4A3QDU576Q",
	}))
	if result.Allowed {
		t.Errorf("default policy must deny")
	}
}
