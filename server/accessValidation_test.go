package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
	log "github.com/sirupsen/logrus"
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

func TestPermissiveFor(t *testing.T) {
	both := []string{authMethodAWS, authMethodKubernetes}
	for name, tc := range map[string]struct {
		policy string
		want   []string
	}{
		"allow all":               {"allow := true", both},
		"any AWS identity":        {`allow if input.auth_method == "aws"`, []string{authMethodAWS}},
		"any service account":     {`allow if input.auth_method == "kubernetes"`, []string{authMethodKubernetes}},
		"deny list":               {`allow if input.sts.account_id != "999999999999"`, []string{authMethodAWS}},
		"any ARN":                 {`allow if startswith(input.sts.arn, "arn:aws:iam::")`, []string{authMethodAWS}},
		"any https issuer":        {`allow if startswith(input.kubernetes.issuer, "https://")`, []string{authMethodKubernetes}},
		"default deny":            {"default allow := false", nil},
		"one account":             {`allow if input.sts.account_id == "123456789012"`, nil},
		"one audience":            {`allow if input.audience == "payments-api"`, both},
		"audience set":            {`allow if input.audience in {"a", "payments-api"}`, both},
		"AWS audience":            {`allow if { input.auth_method == "aws"; input.requested.role == "payments-api" }`, []string{authMethodAWS}},
		"one account, audience":   {`allow if { input.sts.account_id == "123456789012"; input.audience == "payments-api" }`, nil},
		"role name":               {`allow if endswith(input.sts.arn, ":role/deploy")`, []string{authMethodAWS}},
		"role name, audience":     {`allow if { endswith(input.sts.arn, ":role/deploy"); input.audience == "api" }`, []string{authMethodAWS}},
		"role contains":           {`allow if contains(input.sts.arn, "deploy")`, []string{authMethodAWS}},
		"account ARN prefix":      {`allow if startswith(input.sts.arn, "arn:aws:iam::123456789012:role/")`, nil},
		"one user id":             {`allow if input.sts.user_id == "AROAEXAMPLE"`, nil},
		"namespace and account":   {`allow if { input.kubernetes.namespace == "prod"; input.kubernetes.service_account == "client"; input.audience == "api" }`, []string{authMethodKubernetes}},
		"service account, issuer": {`allow if { input.kubernetes.issuer == "https://oidc.example.com"; input.kubernetes.service_account == "client" }`, nil},
		"precheck only":           {"precheck := true", nil},
	} {
		t.Run(name, func(t *testing.T) {
			v := NewAccessValidatorInternal(rego.Module("policy.rego", "package awsauthjwt.authz\n\n"+tc.policy+"\n"))
			if got := v.permissiveFor(both); !slices.Equal(got, tc.want) {
				t.Errorf("permissiveFor = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("example policy", func(t *testing.T) {
		if got := NewAccessValidatorInternal(rego.Module("policy.rego", examplePolicy)).permissiveFor(both); len(got) != 0 {
			t.Errorf("permissiveFor = %v, want none", got)
		}
	})
}

func TestAnyCombination(t *testing.T) {
	dims := [][]string{{"a0", "a1", "a2"}, {"b0", "b1"}, {"c0", "c1", "c2"}}
	var calls int
	want := []string{"a2", "b1", "c2"}
	if !anyCombination(dims, 100, func(f []string) bool { calls++; return slices.Equal(f, want) }) {
		t.Error("full product must find the combination")
	}
	calls = 0
	// all 18 combinations and the 21 pair combinations exceed the budget of 12: single dimensions are varied
	if anyCombination(dims, 12, func(f []string) bool { calls++; return slices.Equal(f, want) }) {
		t.Error("the combination varies 3 dimensions, which doesn't fit the budget")
	}
	if calls != 3+2+3 {
		t.Errorf("calls = %d, want %d", calls, 3+2+3)
	}
	if !anyCombination(dims, 21, func(f []string) bool { return slices.Equal(f, []string{"a0", "b1", "c2"}) }) {
		t.Error("a combination varying two dimensions must be found")
	}
}

func TestPermissiveForLargePolicyIsFast(t *testing.T) {
	captureLogs(t)
	var policy strings.Builder
	policy.WriteString("package awsauthjwt.authz\n\nnames := {")
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&policy, "%q, ", fmt.Sprintf("name-%d", i))
	}
	policy.WriteString(`"x"}

allow if {
	input.sts.account_id == "123456789012"
	input.audience in names
}
`)
	v := NewAccessValidatorInternal(rego.Module("policy.rego", policy.String()))
	start := time.Now()
	if got := v.permissiveFor([]string{authMethodAWS, authMethodKubernetes}); len(got) != 0 {
		t.Errorf("permissiveFor = %v, want none", got)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("startup check took %v", elapsed)
	}
	t.Logf("startup check took %v", time.Since(start))
}

func TestCheckPolicyNotPermissive(t *testing.T) {
	captureLogs(t)
	fatal := false
	log.StandardLogger().ExitFunc = func(int) { fatal = true }
	t.Cleanup(func() {
		log.StandardLogger().ExitFunc = nil
		initSettings()
	})
	allowAll := NewAccessValidatorInternal(rego.Module("policy.rego", "package awsauthjwt.authz\n\nallow := true\n"))

	checkPolicyNotPermissive(allowAll)
	if !fatal {
		t.Errorf("an allow-all policy must stop the server")
	}

	fatal = false
	settings.allowPermissivePolicy = true
	checkPolicyNotPermissive(allowAll)
	if fatal {
		t.Errorf("ALLOW_PERMISSIVE_POLICY=true must allow it")
	}

	fatal = false
	settings.allowPermissivePolicy = false
	checkPolicyNotPermissive(NewAccessValidatorInternal(rego.Module("policy.rego", "package awsauthjwt.authz\n\nallow if input.auth_method == \"kubernetes\"\n")))
	if fatal {
		t.Errorf("Kubernetes rules must not be checked while the Kubernetes login is disabled")
	}
}

func TestPolicyEvaluationTimeout(t *testing.T) {
	captureLogs(t)
	defer func(d time.Duration) { policyEvaluationTimeout = d }(policyEvaluationTimeout)
	policyEvaluationTimeout = 200 * time.Millisecond

	// a policy that doesn't finish in time: 10^9 iterations
	v := NewAccessValidatorInternal(rego.Module("policy.rego", `package awsauthjwt.authz

r := numbers.range(1, 1000)

allow if {
	some a in r
	some b in r
	some c in r
	a + b + c < 0
}
`))
	start := time.Now()
	result := v.HasAccess(map[string]interface{}{}, "a", awsIdentity(&UpstreamResponseSuccess{AccountId: "123456789012"}))
	if result.Allowed {
		t.Error("a timed out evaluation must deny")
	}
	if elapsed := time.Since(start); elapsed > policyEvaluationTimeout+2*time.Second {
		t.Errorf("evaluation took %v", elapsed)
	}
}

// The scopes example of docs/policies.md: the requested scopes intersected
// with the scopes allowed for the identity and audience.
func TestScopesPolicyExample(t *testing.T) {
	v := NewAccessValidatorInternal(rego.Module("policy.rego", `package awsauthjwt.authz

allow if input.sts.account_id == "123456789012"

allowed_scopes := {
    "arn:aws:iam::123456789012:role/role-name": {
        "payments-api": {"payments.read", "payments.write"},
    },
}

requested_scopes := {s | some s in split(input.requested.scope, " "); s != ""}

granted_scopes := allowed_scopes[input.sts.arn][input.audience] & requested_scopes

claims["scope"] := concat(" ", sort(granted_scopes)) if {
    input.auth_method == "aws"
    count(granted_scopes) > 0
}
`))
	// the upstream reports assumed role sessions as their canonical role ARN
	id := awsIdentity(&UpstreamResponseSuccess{
		RoleArn:   "arn:aws:iam::123456789012:role/role-name",
		AccountId: "123456789012",
		UserId:    "AROAEXAMPLE",
	})
	cases := []struct {
		name, audience string
		request        map[string]interface{}
		want           interface{}
	}{
		{"allowed subset", "payments-api", map[string]interface{}{"scope": "payments.write admin payments.read"}, "payments.read payments.write"},
		{"nothing allowed requested", "payments-api", map[string]interface{}{"scope": "admin"}, nil},
		{"no scope requested", "payments-api", map[string]interface{}{}, nil},
		{"other audience", "orders-api", map[string]interface{}{"scope": "payments.read"}, nil},
		{"scope not a string", "payments-api", map[string]interface{}{"scope": 1}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := v.HasAccess(tc.request, tc.audience, id)
			if !result.Allowed {
				t.Fatalf("login denied")
			}
			if got := result.AdditionalClaims["scope"]; got != tc.want {
				t.Errorf("scope = %#v, want %#v", got, tc.want)
			}
		})
	}
}

// The role pattern example of docs/policies.md.
func TestRolePatternPolicyExample(t *testing.T) {
	v := NewAccessValidatorInternal(rego.Module("policy.rego", `package awsauthjwt.authz

allow if {
    input.auth_method == "aws"
    regex.match(`+"`^arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_[0-9a-f]{16}$`"+`, input.sts.arn)
    input.audience == "admin-api"
}
`))
	cases := []struct {
		arn, account string
		want         bool
	}{
		{"arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7a8b", "123456789012", true},
		{"arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_ffffffffffffffff", "123456789012", true},
		{"arn:aws:iam::123456789012:role/AWSReservedSSO_ReadOnlyAccess_1a2b3c4d5e6f7a8b", "123456789012", false},
		{"arn:aws:iam::123456789012:role/NotAWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7a8b", "123456789012", false},
		{"arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7a8b-x", "123456789012", false},
		{"arn:aws:iam::999999999999:role/AWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7a8b", "999999999999", false},
	}
	for _, tc := range cases {
		t.Run(tc.arn, func(t *testing.T) {
			id := awsIdentity(&UpstreamResponseSuccess{RoleArn: tc.arn, AccountId: tc.account, UserId: "AROAEXAMPLE"})
			if got := v.HasAccess(map[string]interface{}{}, "admin-api", id).Allowed; got != tc.want {
				t.Errorf("allowed = %v, want %v", got, tc.want)
			}
		})
	}
	if got := v.permissiveFor([]string{"aws"}); len(got) != 0 {
		t.Errorf("example is flagged as permissive: %v", got)
	}
}

// docsRegoBlock returns the first rego code block after the heading in docs/policies.md.
func docsRegoBlock(t *testing.T, heading string) string {
	t.Helper()
	doc, err := os.ReadFile("../docs/policies.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(doc), "\n"+heading+"\n")
	if !ok {
		t.Fatalf("heading %q not found", heading)
	}
	_, block, ok := strings.Cut(section, "```rego\n")
	if !ok {
		t.Fatalf("no rego block after %q", heading)
	}
	block, _, _ = strings.Cut(block, "```")
	return block
}

// The service map example of docs/policies.md, read from the docs.
func TestServiceMapPolicyExample(t *testing.T) {
	v := NewAccessValidatorInternal(rego.Module("policy.rego", docsRegoBlock(t, "### Services and scopes by role pattern")))
	const (
		admin    = "arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7a8b"
		readOnly = "arn:aws:iam::123456789012:role/AWSReservedSSO_ReadOnlyAccess_0f0f0f0f0f0f0f0f"
		service  = "arn:aws:iam::123456789012:role/payments-service"
		foreign  = "arn:aws:iam::999999999999:role/AWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7a8b"
	)
	cases := []struct {
		name, arn, audience, scope string
		allowed                    bool
		want                       interface{}
	}{
		{"admin gets requested scopes", admin, "admin-api", "admin.read admin.write", true, "admin.read admin.write"},
		{"admin on second service", admin, "payments-api", "payments.write", true, "payments.write"},
		{"read only can't get write", readOnly, "admin-api", "admin.read admin.write", true, "admin.read"},
		{"no scope requested", readOnly, "admin-api", "", true, nil},
		{"service not in the map", readOnly, "orders-api", "orders.read", false, nil},
		{"exact role", service, "orders-api", "orders.read", true, "orders.read"},
		{"exact role, other service", service, "admin-api", "admin.read", false, nil},
		{"other account", foreign, "admin-api", "admin.read", false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := awsIdentity(&UpstreamResponseSuccess{RoleArn: tc.arn, AccountId: strings.Split(tc.arn, ":")[4], UserId: "AROAEXAMPLE"})
			result := v.HasAccess(map[string]interface{}{"scope": tc.scope}, tc.audience, id)
			if result.Allowed != tc.allowed {
				t.Fatalf("allowed = %v, want %v", result.Allowed, tc.allowed)
			}
			if got := result.AdditionalClaims["scope"]; tc.allowed && got != tc.want {
				t.Errorf("scope = %#v, want %#v", got, tc.want)
			}
		})
	}
	if got := v.permissiveFor([]string{"aws"}); len(got) != 0 {
		t.Errorf("example is flagged as permissive: %v", got)
	}
}
