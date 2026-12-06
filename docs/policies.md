# Policies with OPA

Authentication tells you **who** is calling. A policy written in [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/) for the [Open Policy Agent](https://www.openpolicyagent.org/) decides **whether** they get a token and **what** goes in it. The policy is evaluated in two phases:

1. **`precheck`** (optional for AWS, required for Kubernetes) runs *before* the server contacts anything, with the unverified request. It lets you reject requests for unknown audiences or from untrusted clusters without calling STS or fetching keys from the issuer named in a token. See [Precheck](#precheck).
2. **`allow`** and **`claims`** run *after* the caller has been verified (by STS, or against the cluster's keys for [Kubernetes logins](kubernetes.md)), so `input.sts` and `input.kubernetes` hold verified data.

`input.requested` is client-supplied and should be treated as untrusted in both phases.

The package name must be `awsauthjwt.authz`. Logins are **denied by default**: without a policy folder (`OPA_POLICY_FOLDER`), the built-in policy denies everything, and a policy must define `allow` to issue tokens. The Helm chart takes the policy from `opa.policyInline` (and `opa.additionalFiles`), see [Deployment](deployment.md#policy).

## Input

```json
{
  "auth_method": "aws",
  "audience": "awesome-role",
  "requested": {
    "role": "awesome-role",
    "someclaim": "ABC"
  },
  "sts": {
    "arn": "arn:aws:iam::123456789012:role/admin",
    "account_id": "123456789012",
    "user_id": "AROAW6U6EEXAMPLE"
  }
}
```

- `auth_method`: `aws` or `kubernetes`. One policy decides about both login methods, so **check it in every `allow` rule** once the Kubernetes login is enabled.
- `audience`: the audience the token is issued for, i.e. the value its `aud` claim will have: the requested `audience`, otherwise the requested `role`, otherwise `generic`. **Write audience checks against `input.audience`**, not `input.requested.role`; a request that sets `audience` and `role` to different values is rejected before the policy runs.
- `requested`: everything the client sent (`role`, `audience`, custom claims), unverified. The signed STS request (`iam_*` fields) and the service account token (`jwt`) are left out.
- `sts`: the identity verified by STS (AWS logins only). `arn` is the canonical ARN: an assumed role session is reported as its role (`arn:aws:iam::<account>:role/<name>`), and paths are dropped. `user_id` is the caller's unique id (`AROA…` for roles, `AIDA…` for users) **without** the role session name; the session name isn't available to the policy. See [AWS identities](aws.md#the-verified-identity).
- `aws`: `precheck` only. `account_id` is decoded from the unverified access key id (`""` if it contains none), and `account_id_known` says whether it could be decoded. See [Precheck](#precheck).
- `kubernetes`: the verified service account (Kubernetes logins only), see [Kubernetes input](#kubernetes-input).

## Output

- `precheck` (boolean, optional): whether the login may proceed to verification, see [Precheck](#precheck).
- `allow` (boolean): whether a token is issued. If `false`, undefined or not a boolean, the request is denied.
- `claims` (object, optional): additional claims added to the token. If undefined, no claims are added. Built-in claims (`sub`, `client_id`, `iss`, `aud`, `jti`, `account_id`, `kubernetes`, …) can't be overridden: a policy claim with the same name is skipped and a warning is logged.

Claims whose value comes from `input.requested` ("pass-through" claims) are chosen by the caller. Consumers must not use them for authorization decisions unless the policy restricts the allowed values (see [Consuming tokens](consuming-tokens.md#pass-through-claims)).

## Example

```rego
package awsauthjwt.authz

# Deny unless a rule below allows the request
default allow := false

# Only issue tokens to identities from our AWS account, and only for known audiences
allow if {
    input.auth_method == "aws"
    input.sts.account_id == "123456789012"
    input.audience in {"payments-api", "orders-api"}
}

# Claim based on the verified caller
claims["admin"] := true if {
    input.sts.arn == "arn:aws:iam::123456789012:role/admin"
}

# Static claim based on the audience
claims["customerid"] := 1234 if {
    input.audience == "payments-api"
}

# Pass through a claim from the request: the caller chooses its value
claims["someclaim"] := input.requested.someclaim
```

## Matching roles by pattern

Some roles have generated names. AWS IAM Identity Center (SSO) creates a role per permission set and account, named `AWSReservedSSO_<permission set>_<random suffix>`. The suffix differs per account and changes when the permission set is provisioned again. Match such roles with `regex.match` instead of a fixed ARN:

```rego
# SSO users with the permission set "AdministratorAccess" in our account
allow if {
    input.auth_method == "aws"
    regex.match(`^arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_[0-9a-f]{16}$`, input.sts.arn)
    input.audience == "admin-api"
}
```

- `input.sts.arn` is the [canonical ARN](aws.md#the-verified-identity). An SSO session `arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7a8b/jane@example.com` arrives as `arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7a8b`, without the `aws-reserved/sso.amazonaws.com/` path and without the session name, so the pattern needs neither.
- **Anchor the pattern** with `^` and `$`. Without them, it also matches a role named `NotAWSReservedSSO_AdministratorAccess_…`.
- **Pin the account** in the pattern, or check `input.sts.account_id` in the same rule. The [allow-all check](#the-allow-all-check) only tries the literal strings of the policy, not strings matching its patterns, so it can't detect a pattern that matches roles in any account.
- The SSO user (the session name) isn't available to the policy, so all users of the permission set get the same decision. Consumers see the session in the `display_name` claim.

## Scopes

Use `aud` for *which* API a token is for, and a `scope` claim for *what* the caller may do there. `scope` is a space-separated string ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068#section-2.2.3)), which API gateways and frameworks such as Envoy, Spring Security and ASP.NET Core understand without custom code. The server doesn't set it; the policy does.

To issue the scopes the caller asks for, but only those it is allowed, intersect the requested scopes with an allowlist per identity and audience:

```rego
allowed_scopes := {
    "arn:aws:iam::123456789012:role/payments-service": {
        "payments-api": {"payments.read", "payments.write"},
    },
}

requested_scopes := {s | some s in split(input.requested.scope, " "); s != ""}

granted_scopes := allowed_scopes[input.sts.arn][input.audience] & requested_scopes

claims["scope"] := concat(" ", sort(granted_scopes)) if {
    input.auth_method == "aws"
    count(granted_scopes) > 0
}
```

The client sends `"scope": "payments.read"` in the login request. `input.requested.scope` is chosen by the caller, but the intersection with `allowed_scopes` makes the issued value safe to authorize on. Consumers then check `aud` and the scope they need. For Kubernetes logins, key the allowlist by `input.kubernetes.issuer`, `namespace` and `service_account` instead.

### Services and scopes by role pattern

With generated role names such as [SSO roles](#matching-roles-by-pattern), key the map by a pattern instead of an ARN. One table then decides both which services a role may get a token for and which scopes it carries:

```rego
package awsauthjwt.authz

# role pattern -> service (audience) -> scopes
role_grants := [
    {
        "pattern": `^arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_[0-9a-f]{16}$`,
        "services": {
            "admin-api": {"admin.read", "admin.write"},
            "payments-api": {"payments.read", "payments.write"},
        },
    },
    {
        "pattern": `^arn:aws:iam::123456789012:role/AWSReservedSSO_ReadOnlyAccess_[0-9a-f]{16}$`,
        "services": {
            "admin-api": {"admin.read"},
            "payments-api": {"payments.read"},
        },
    },
    {
        "pattern": `^arn:aws:iam::123456789012:role/payments-service$`,
        "services": {"orders-api": {"orders.read"}},
    },
]

# the scopes of the requested service, from every pattern the caller matches
allowed_scopes contains scope if {
    input.auth_method == "aws"
    some grant in role_grants
    regex.match(grant.pattern, input.sts.arn)
    some scope in grant.services[input.audience]
}

# a token only for services the caller has at least one scope for
allow if count(allowed_scopes) > 0

requested_scopes := {s | some s in split(input.requested.scope, " "); s != ""}

granted_scopes := allowed_scopes & requested_scopes

claims["scope"] := concat(" ", sort(granted_scopes)) if count(granted_scopes) > 0
```

- A caller matching several patterns gets the union of their scopes for the service.
- A service missing from all matching entries gets no token at all, so the table is also the audience allowlist.
- As in [Matching roles by pattern](#matching-roles-by-pattern), anchor each pattern and pin the account in it: `allow` relies on the patterns alone.

## Precheck

`precheck` is evaluated before the credential is verified, with the same input **except** the verified parts: there is no `input.sts`, and `input.kubernetes` only holds `issuer`, `namespace` and `service_account` **as claimed by the unverified token**. AWS logins get `input.aws` instead, decoded from the access key id of the signed request. It is a gate against useless work, not an authorization decision: base `allow` only on verified data.

**AWS account in the precheck.** AWS encodes the account in access key ids (`AKIA…`, `ASIA…`) created since 2019, and the server decodes it without contacting AWS. For older keys and key ids without an account, `input.aws.account_id_known` is `false` and `account_id` is `""`. Allow `not input.aws.account_id_known` if such keys must keep working, or leave it out to deny them. After STS has verified the request, the server checks that a decoded account is the account STS returned, and denies the login otherwise. Still check `input.sts.account_id` in `allow`: the precheck only filters, and a forged request can claim any account's key id. More in [AWS identities](aws.md#account-id-in-the-precheck).

```rego
# deny AWS logins no rule below matches before STS is called (without it, AWS
# logins proceed if precheck is undefined)
default precheck := false

# don't call STS for other accounts, or audiences nobody may get
precheck if {
    input.auth_method == "aws"
    aws_account_trusted
    input.audience in {"payments-api", "orders-api"}
}

aws_account_trusted if input.aws.account_id in {"123456789012"}

# access keys created before 2019 don't contain the account
aws_account_trusted if not input.aws.account_id_known

# only fetch the keys of trusted clusters
precheck if {
    input.auth_method == "kubernetes"
    input.kubernetes.issuer in {"https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"}
}
```

- If `precheck` is `false` (or not a boolean), the login fails with `401` and `aws_auth_jwt_precheck_denied_total` is incremented.
- If it is **undefined**, AWS logins proceed (policies written before it existed keep working), Kubernetes logins are **denied**. Add `default precheck := false` to deny AWS logins that no rule matches as well.
- A forged AWS request that passes the precheck still reaches STS. Rate limit the login endpoint (e.g. at the ingress) if that matters to you.

## Kubernetes policies

A cluster is identified by its **service account issuer**, the `iss` of its tokens (how to find it is described in [Kubernetes workloads](kubernetes.md#finding-a-clusters-issuer)). The `precheck` lists the trusted issuers, and only for those does the server fetch keys; `allow` decides about the verified service account:

```rego
package awsauthjwt.authz

# the trusted clusters: issuer -> your name for the cluster
issuers := {
    "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE": "prod-eu",
    "https://k8s.onprem.example.com": "onprem",
}

# only fetch keys of trusted issuers
precheck if {
    input.auth_method == "kubernetes"
    issuers[input.kubernetes.issuer]
}

default allow := false

# the payments-api service account of prod-eu may get tokens for payments-api
allow if {
    input.auth_method == "kubernetes"
    issuers[input.kubernetes.issuer] == "prod-eu"
    input.kubernetes.namespace == "payments"
    input.kubernetes.service_account == "payments-api"
    input.audience == "payments-api"
}

# require a pod-bound token
# allow if { ...; input.kubernetes.pod_name }

# a friendly cluster name in the issued token
claims["cluster"] := issuers[input.kubernetes.issuer] if input.auth_method == "kubernetes"
```

**Always check the issuer in `allow`**: namespaces and service accounts in different clusters can have the same names. `allow` sees the issuer of the verified token; it is the same value `precheck` saw, now proven by the signature.

### Kubernetes input

The input of `allow` and `claims` (for `precheck`, `kubernetes` only holds the unverified `issuer`, `namespace` and `service_account`):

```json
{
  "auth_method": "kubernetes",
  "audience": "payments-api",
  "requested": { "role": "payments-api" },
  "kubernetes": {
    "issuer": "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE",
    "namespace": "payments",
    "service_account": "payments-api",
    "service_account_uid": "4f3f0c3e-...",
    "pod_name": "payments-api-7d9c5b",
    "pod_uid": "8a1e...",
    "node_name": "ip-10-0-1-23.eu-central-1.compute.internal"
  }
}
```

`pod_name`, `pod_uid` and `node_name` are only set for pod-bound tokens, which is what projected volumes are. Tokens from `kubectl create token` are not pod-bound unless `--bound-object-kind Pod` is used. The service account token itself (`jwt`) is never passed to the policy.

## The allow-all check

At startup, the server evaluates `allow` for identities nobody can have configured: an AWS role with a random name in the account `000000000000` and, if the Kubernetes login is enabled, a random service account of a random issuer (`https://<random>.invalid`). Besides random values, every distinct string literal of the policy files (up to 1000, in sorted order) is tried as the audience, as the AWS role name (for a literal containing `/`, also the part after the last `/`, so `":role/deploy"` becomes the role `deploy`), and as the Kubernetes namespace and service account, in combination. If that would take more than 20000 evaluations per login method, only combinations of two of these fields are tried, then single fields. If the policy allows any of them (e.g. `allow := true`, `allow if input.auth_method == "aws"`, `allow if input.audience == "payments-api"` or `allow if endswith(input.sts.arn, ":role/deploy")` without an account or issuer check), the server refuses to start unless `ALLOW_PERMISSIVE_POLICY=true` (chart: `opa.allowPermissivePolicy`).

The check only catches policies that allow these synthetic identities. Know its limits:

- **It ignores `precheck`.** A policy that relies on `precheck` alone to restrict accounts or issuers passes the check but issues tokens to anyone `precheck` lets through, and `precheck` only sees unverified data. Restrict `allow`.
- **It doesn't prove the policy is restrictive enough.** A rule that allows every account but requires a property the synthetic identity can't have, e.g. a regular expression on the role name (`regex.match("^deploy-", ...)`), a role path, or a `user_id`, passes the check and may still issue tokens to identities of *any* AWS account. Always check `input.sts.account_id` (AWS) or `input.kubernetes.issuer` (Kubernetes) in `allow`.
- **Values outside the policy's literals** aren't tried, e.g. audiences that come from a data file in the policy folder or are built at evaluation time.
- **It only runs at startup**, against the policy loaded then.

## Rego v1

Policies are compiled as Rego v1 (OPA 1.x): rules need `if` (and multi-value rules `contains`), and keywords such as `in`, `every` and `contains` are available without `import future.keywords` or `import rego.v1`. A policy written for OPA 0.x without them fails to compile, and the server exits at startup (see [Upgrading](upgrading.md#upgrading-to-100)). `opa fmt --v0-v1` can rewrite an old policy, and `opa check` with OPA 1.x shows whether it compiles.

With `LOG_LEVEL=debug`, `print()` calls in the policy are logged.
