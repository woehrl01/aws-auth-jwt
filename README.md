<h1 align="center">🔐 AWS Auth JWT</h1>

<p align="center">
  <strong>Turn any AWS IAM identity into a signed, verifiable JWT. No static secrets or shared API keys, and no Vault cluster to run.</strong>
</p>

<p align="center">
  <a href="https://github.com/woehrl01/aws-auth-jwt/releases"><img alt="Release" src="https://img.shields.io/github/v/release/woehrl01/aws-auth-jwt?style=flat-square"></a>
  <a href="https://github.com/woehrl01/aws-auth-jwt/actions/workflows/test.yaml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/woehrl01/aws-auth-jwt/test.yaml?branch=main&label=tests&style=flat-square"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/woehrl01/aws-auth-jwt?style=flat-square"></a>
  <a href="https://github.com/woehrl01/aws-auth-jwt/pkgs/container/aws-auth-jwt%2Faws-auth-jwt"><img alt="Container" src="https://img.shields.io/badge/ghcr.io-amd64%20%7C%20arm64-blue?style=flat-square&logo=docker"></a>
</p>

<!-- START doctoc generated TOC please keep comment here to allow auto update -->
<!-- DON'T EDIT THIS SECTION, INSTEAD RE-RUN doctoc TO UPDATE -->
<!-- param::isFolding::false:: -->
<!-- param::isNotitle::true:: -->
<!-- param::isCustomMode::true:: -->

<p align="center">
<a href="#why">Why?</a>
<span>|</span>
<a href="#how-it-works">How it works</a>
<span>|</span>
<a href="#quick-start">Quick start</a>
<span>|</span>
<a href="#configuration">Configuration</a>
<span>|</span>
<a href="#policies-with-opa">Policies with OPA</a>
<span>|</span>
<a href="#deploying-on-kubernetes">Deploying on Kubernetes</a>
<span>|</span>
<a href="#kubernetes-workloads-cross-cluster">Kubernetes workloads (cross-cluster)</a>
<span>|</span>
<a href="#security">Security</a>
<span>|</span>
<a href="#client-usage">Client usage</a>
<span>|</span>
<a href="#observability">Observability</a>
<span>|</span>
<a href="#local-development">Local development</a>
<span>|</span>
<a href="#testing">Testing</a>
<span>|</span>
<a href="#prior-art">Prior art</a>
<span>|</span>
<a href="#disclaimer">Disclaimer</a>
</p>

<!-- END doctoc generated TOC please keep comment here to allow auto update -->

---

## Why?

Your workloads on AWS already have an identity: the IAM role of the EC2 instance, the EKS pod (IRSA / Pod Identity), the Lambda function, or the ECS task. **AWS Auth JWT lets every service you run trust that identity**, including services that aren't AWS APIs at all.

Without it, calling your own internal API or a third-party system from an AWS workload usually means:

- 🔑 minting long-lived API keys and copying them into secrets managers,
- 🔁 rotating those keys by hand and hoping nothing breaks,
- 🏗️ or running a full HashiCorp Vault deployment just to use its AWS auth method.

**AWS Auth JWT replaces all of that with one small stateless service.** A workload proves who it is using its existing AWS credentials and gets back a short-lived, RS256-signed JWT. Anything that can validate a JWT against a JWKS endpoint can then authorize it. That covers API gateways, service meshes, OPA, Envoy, NGINX, and nearly every web framework.

### ✨ Highlights

|     |                                                                                                                                      |
| --- | ------------------------------------------------------------------------------------------------------------------------------------ |
| 🪪  | **Zero secrets.** Workloads authenticate with the IAM credentials they already have, so there is nothing to distribute or rotate.     |
| 🌐  | **Kubernetes workloads too, across clusters.** Pods of any cluster (EKS, GKE, AKS, on-prem, kind) exchange an audience-bound service account token for the same kind of JWT. Trusted clusters are listed in the policy and verified offline, so no credentials for remote clusters. See [Kubernetes workloads](#kubernetes-workloads-cross-cluster). |
| ✅  | **Proven verification.** Identity is checked by AWS STS itself, using the same battle-tested mechanism as Vault and `aws-iam-authenticator`. |
| 🔏  | **Standard JWTs + JWKS.** Tokens are RS256-signed, and a `/.well-known/jwks.json` endpoint lets any consumer verify them offline.     |
| 📜  | **Policy as code.** [Open Policy Agent](https://www.openpolicyagent.org/) policies decide *who* may get a token and *which claims* it carries. Deny by default. |
| 🧩  | **Drop-in Vault compatibility.** Speaks the Vault AWS auth API, so existing Vault SDKs and clients work unchanged.                    |
| ☸️  | **Kubernetes native.** Ships with a Helm chart and [rotates its signing keys automatically](#key-rotation) with zero downtime, no cert-manager or mounted secrets needed. |
| 🛡️  | **Secure defaults.** Deny-by-default policies, audience binding, optional replay protection via an IAM server ID, and a non-root, read-only container. See [Security](#security). |
| 📈  | **Observable.** Prometheus metrics for logins, failures, policy latency, STS latency and key rotation, plus `/healthz` and `/readyz` endpoints. |
| 🧪  | **Tested end to end.** Every change runs against a real Kubernetes cluster: logins, key rotation across replicas, leader failover and the upgrade from the last release. |
| 🪶  | **Tiny footprint.** Single static Go binary in a `scratch` image, multi-arch (`amd64` / `arm64`).                                    |

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant W as Workload<br/>(EC2 / EKS / Lambda / ECS)
    participant A as AWS Auth JWT
    participant S as AWS STS
    participant R as Your service

    W->>W: Sign sts:GetCallerIdentity request<br/>with its IAM credentials (not sent to STS)
    W->>A: PUT /v1/auth/aws/login (signed request)
    A->>S: Forward signed GetCallerIdentity
    S-->>A: Caller ARN, account ID, user ID
    A->>A: Evaluate OPA policy (allow? extra claims?)
    A-->>W: RS256-signed JWT
    W->>R: Request with Authorization: Bearer <JWT>
    R->>A: GET /.well-known/jwks.json (cached)
    R->>R: Verify signature & claims
```

The workload never hands over its AWS credentials. It only sends a **pre-signed** STS request, which AWS Auth JWT forwards to STS. STS confirms the caller's identity, so nobody has to trust what the client claims about itself.

### What's in the token?

```json
{
  "sub": "arn:aws:iam::123456789012:role/payments-service",
  "iss": "aws-auth-jwt",
  "aud": "payments-api",
  "azp": "payments-api",
  "account_id": "123456789012",
  "user_id": "AROAW6U6EEXAMPLE:i-0abc123",
  "display_name": "...",
  "kid": "...",
  "iat": 1735689600,
  "nbf": 1735689600,
  "exp": 1735693200,
  "team": "payments"
}
```

`aud` is taken from the requested `audience` (or `role`) and defaults to `generic`; empty values count as unset. A request that sets both `audience` and `role` to different values is rejected with `400`. Any additional claims (such as `team` above) come from your OPA policy.

## Quick start

**1. Run the server**

Without a policy, every login is denied. For a first try, allow every authenticated AWS identity:

```bash
mkdir -p policy
cat > policy/policy.rego <<'EOF'
package awsauthjwt.authz

# for trying things out only: every authenticated AWS identity gets a token
allow := true
EOF

docker run --rm -p 8081:8081 -v "$PWD/policy:/policy:ro" -e OPA_POLICY_FOLDER=/policy/ \
  -e ALLOW_PERMISSIVE_POLICY=true \
  ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt:<version>
```

Without `ALLOW_PERMISSIVE_POLICY=true`, the server refuses to start with this policy. Before using it for real, restrict the policy (see [Policies with OPA](#policies-with-opa)). With no keys configured, a fresh RSA key pair is generated at startup, which is ideal for trying things out. In production on Kubernetes, keys are persisted and rotated automatically (see [Key rotation](#key-rotation)).

**2. Get a token** from any machine with AWS credentials (env vars, profile, instance role, IRSA, …):

```bash
# download the client from the GitHub releases page, or:
go run ./client --addr http://localhost:8081 --role my-api
```

**3. Verify it** using the public keys:

```bash
curl -s http://localhost:8081/.well-known/jwks.json | jq .
```

That's it. Your workload now has a verifiable identity token. 🎉

## Configuration

All configuration is done via environment variables.

| Variable                    | Default        | Description                                                                                                  |
| --------------------------- | -------------- | ------------------------------------------------------------------------------------------------------------ |
| `ISSUER`                    | `aws-auth-jwt` | Value of the `iss` claim. Identifies who issued the token. Set it to the https URL the server is reachable at to enable [OIDC discovery](#endpoints). |
| `PRIVATE_KEY_FILE`          | *(generated)*  | Path to the PEM private key used to sign tokens. Keep it secret.                                             |
| `PUBLIC_KEY_FILE`           | *(generated)*  | Path to the matching PEM public key, published via JWKS. If either key is missing, a key pair is generated at startup. |
| `TOKEN_EXPIRATION_DURATION` | `1h`           | Token lifetime as a Go duration (e.g. `15m`, `1h`, `12h`). An invalid or non-positive value stops the server at startup. |
| `TOKEN_EXPIRATION_HOURS`    | -              | Legacy: token lifetime in hours. Ignored when `TOKEN_EXPIRATION_DURATION` is set. Validated the same way.    |
| `OPA_POLICY_FOLDER`         | -              | Path to a folder of `.rego` policies. If unset, the built-in policy denies every login.                      |
| `OPA_POLICY_FILE`           | -              | Legacy alias for `OPA_POLICY_FOLDER`.                                                                        |
| `ALLOW_PERMISSIVE_POLICY`   | `false`        | `true` lets the server start with a policy that allows any identity, e.g. `allow := true`. For testing only, see [Security](#security). |
| `IAM_SERVER_ID`             | -              | If set, the signed login request must contain this value in the `X-Vault-AWS-IAM-Server-ID` header (like Vault's `iam_server_id_header_value`). Prevents a request signed for another service from being replayed here. |
| `SHUTDOWN_DELAY`            | `5s`           | On `SIGTERM`, `/readyz` fails immediately and the server keeps serving for this long (Go duration) before it shuts down, so load balancers stop sending traffic first. |
| `KUBERNETES_AUTH_ENABLED`   | `false`        | `true` enables the [Kubernetes login](#kubernetes-workloads-cross-cluster) at `/v1/auth/kubernetes/login`. The trusted clusters are defined by the policy. |
| `KUBERNETES_AUTH_AUDIENCE`  | `aws-auth-jwt` | The only audience accepted in presented service account tokens. API server audiences and URLs are refused at startup. |
| `KUBERNETES_AUTH_MAX_TOKEN_TTL` | `1h`       | Longest accepted lifetime (`exp - iat`) of a presented service account token. |
| `KUBERNETES_AUTH_CA_FILE`   | -              | PEM file with CAs trusted for OIDC discovery in addition to the system roots. |
| `LOG_LEVEL`                 | `info`         | One of `debug`, `info`, `warn`, `error`. `debug` also enables `print()` output from Rego policies and verbose Kubernetes client logs. |

### Key rotation variables

These only apply when `KEY_ROTATION_ENABLED=true` (the Helm chart's default). See [Key rotation](#key-rotation).

| Variable                          | Default                    | Description                                                                                                  |
| --------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `KEY_ROTATION_ENABLED`            | `false`                    | Store the signing keys as Kubernetes secrets and rotate them automatically. Replaces `PRIVATE_KEY_FILE` / `PUBLIC_KEY_FILE`. |
| `KEY_ROTATION_INTERVAL`           | `720h`                     | How long a key is used for signing before it is replaced.                                                    |
| `KEY_ROTATION_PREPUBLISH`         | `24h`                      | How long a new key is published in the JWKS before it signs tokens. Minimum `1h`. Keep your consumers' JWKS cache time below ½ of it. |
| `KEY_ROTATION_RETENTION_GRACE`    | `1h`                       | How long a retired key stays published after the last token signed with it expired.                         |
| `KEY_ROTATION_SECRET_PREFIX`      | `aws-auth-jwt`             | Name prefix and label value of the key secrets.                                                              |
| `KEY_ROTATION_LEASE_NAME`         | `<prefix>-key-rotation`    | Name of the leader election Lease.                                                                           |
| `KEY_ROTATION_IMPORT_SECRET`      | -                          | Existing secret whose key pair is imported once as the first key (see [migration](#migrating-from-a-mounted-secret-eg-cert-manager)). |
| `KEY_ROTATION_IMPORT_PRIVATE_KEY` | `tls.key`                  | Data key of the private key in the import secret.                                                            |
| `KEY_ROTATION_IMPORT_PUBLIC_KEY`  | `tls.crt`                  | Data key of the public key or certificate in the import secret.                                             |
| `POD_NAMESPACE`, `POD_NAME`       | *(service account, hostname)* | Namespace and instance identity, set by the chart via the downward API.                                   |

### Endpoints

| Endpoint                     | Purpose                                                              |
| ---------------------------- | -------------------------------------------------------------------- |
| `PUT /v1/auth/aws/login`     | Exchange a signed STS `GetCallerIdentity` request for a JWT.         |
| `PUT`/`POST /v1/auth/kubernetes/login` | Exchange a Kubernetes service account token for a JWT. Only if `KUBERNETES_AUTH_ENABLED=true`. |
| `GET /.well-known/jwks.json` | Public keys (JWKS) for verifying issued tokens.                      |
| `GET /.well-known/openid-configuration` | Minimal OpenID Connect discovery document (`issuer`, `jwks_uri`, RS256), for consumers that only take an issuer URL, such as AWS IAM OIDC providers, GCP workload identity federation, Azure federated credentials, Kubernetes structured authentication and Vault JWT auth. Only served when `ISSUER` is an https URL without query or fragment, otherwise 404. `jwks_uri` is `<ISSUER>/.well-known/jwks.json`, so an issuer with a path needs a proxy that strips it. |
| `GET /metrics`               | Prometheus metrics.                                                  |
| `GET /healthz`               | Liveness probe.                                                      |
| `GET /readyz`                | Readiness probe: the pod can serve a correct JWKS. Fails while no key is available, while the key cache is [stale](#how-replicas-stay-consistent) for more than `prePublish / 2`, and during the shutdown delay. |

## Policies with OPA

Authentication tells you **who** is calling. A policy decides **whether** they get a token and **what** goes in it. The policy is evaluated in two phases:

1. **`precheck`** (optional for AWS, required for Kubernetes) runs *before* the server contacts anything, with the unverified request. It lets you reject requests for unknown audiences or from untrusted clusters without calling STS or fetching keys from the issuer named in a token. See [Precheck](#precheck).
2. **`allow`** and **`claims`** run *after* the caller has been verified (by STS, or against the cluster's keys for [Kubernetes logins](#kubernetes-workloads-cross-cluster)), so `input.sts` and `input.kubernetes` hold verified data.

`input.requested` is client-supplied and should be treated as untrusted in both phases.

The package name must be `awsauthjwt.authz`. Policies are compiled as Rego v1 (OPA 1.x). Logins are **denied by default**: without a policy folder, the built-in policy denies everything, and a policy must define `allow` to issue tokens.

### Input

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
    "user_id": "AROAW6U6EEXAMPLE:admin"
  }
}
```

- `auth_method`: `aws` or `kubernetes`. One policy decides about both login methods, so **check it in every `allow` rule** once the Kubernetes login is enabled.
- `audience`: the audience the token is issued for, i.e. the value its `aud` claim will have: the requested `audience`, otherwise the requested `role`, otherwise `generic`. **Write audience checks against `input.audience`**, not `input.requested.role`; a request that sets `audience` and `role` to different values is rejected before the policy runs.
- `requested`: everything the client sent (`role`, `audience`, custom claims), unverified.
- `sts`: the identity verified by STS (AWS logins only).
- `aws`: `precheck` only. `account_id` is decoded from the unverified access key id (`""` if it contains none), and `account_id_known` says whether it could be decoded. See [Precheck](#precheck).
- `kubernetes`: the verified service account (Kubernetes logins only), see [below](#policy-input-and-token).

### Output

- `precheck` (boolean, optional): whether the login may proceed to verification, see [Precheck](#precheck).
- `allow` (boolean): whether a token is issued. If `false` or undefined, the request is denied.
- `claims` (object, optional): additional claims added to the token. If undefined, no claims are added. Built-in claims (`sub`, `iss`, `aud`, …) can't be overridden.

Claims whose value comes from `input.requested` ("pass-through" claims) are chosen by the caller. Consumers must not use them for authorization decisions unless the policy restricts the allowed values.

### Example

```rego
package awsauthjwt.authz

# Deny unless a rule below allows the request
default allow := false

# Only issue tokens to identities from our AWS account, and only for known audiences
allow if {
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

### Precheck

`precheck` is evaluated before the credential is verified, with the same input **except** the verified parts: there is no `input.sts`, and `input.kubernetes` only holds `issuer`, `namespace` and `service_account` **as claimed by the unverified token**. AWS logins get `input.aws.account_id` instead, decoded from the access key id of the signed request. It is a gate against useless work, not an authorization decision: base `allow` only on verified data.

**AWS account in the precheck.** AWS encodes the account in access key ids (`AKIA…`, `ASIA…`) created since 2019, and the server decodes it without contacting AWS. For older keys and key ids without an account, `input.aws.account_id_known` is `false` and `account_id` is `""`. Allow `not input.aws.account_id_known` if such keys must keep working, or leave it out to deny them. After STS has verified the request, the server checks that a decoded account is the account STS returned, and denies the login otherwise. Still check `input.sts.account_id` in `allow`: the precheck only filters, and a forged request can claim any account's key id. STS emulators with random key ids may produce key ids that decode to another account; those logins are denied.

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

## Deploying on Kubernetes

A Helm chart lives in [`chart/`](chart/):

Install it into a **dedicated namespace** (see [Key rotation](#key-rotation) for why), with a policy:

```bash
cat > values.yaml <<'EOF'
jwt:
  issuer: https://auth.example.com
opa:
  policyInline: |
    package awsauthjwt.authz

    default allow := false

    allow if {
        input.sts.account_id == "123456789012"
        input.audience == "my-api"
    }
EOF

helm install aws-auth-jwt ./chart --namespace aws-auth-jwt --create-namespace -f values.yaml
```

That's all you need for signing keys: the chart enables [key rotation](#key-rotation), so keys are created, rotated and cleaned up automatically. No cert-manager and no mounted secret.

The chart's default policy (`opa.policyInline` in [`values.yaml`](chart/values.yaml)) denies every login, so you always have to provide your own. Additional files can be added via `opa.additionalFiles`. Set `jwt.iamServerId` to require the `X-Vault-AWS-IAM-Server-ID` header (`IAM_SERVER_ID`), and `shutdownDelay` / `terminationGracePeriodSeconds` to tune graceful shutdown.

### Upgrading to 1.0.0

This release contains breaking changes:

- **The default policy denies every login.** Previously `opa.policyInline` allowed every authenticated AWS identity to get a token for any audience. If you didn't set `opa.policyInline`, all logins now fail with `401` until you add a policy. The server's built-in policy (no `OPA_POLICY_FOLDER`) denies too.
- **Audience and role must agree.** A login that sets both `audience` and `role` to different values is rejected with `400`. Policies should check `input.audience` (the token's `aud`) instead of `input.requested.role`.
- **The pod runs as non-root** (uid/gid `65532`) with a read-only root filesystem, no capabilities and the `RuntimeDefault` seccomp profile. Files mounted via `additionalVolumes` must be readable by that user or group (`fsGroup: 65532` covers secrets and configmaps). The service account token is no longer mounted when `keyRotation.enabled=false`.
- **`serviceAccount.create=false` requires `serviceAccount.name`** when key rotation and `rbac.create` are enabled. The chart no longer binds the Role to the `default` ServiceAccount.
- **PodDisruptionBudget:** defaults to `maxUnavailable: 1` (was `minAvailable: 1`) and sets `unhealthyPodEvictionPolicy: AlwaysAllow`. A budget that blocks every voluntary eviction at the lowest replica count (`replicaCount`, or `autoscaling.minReplicas`) now fails the render: `pdb.minAvailable` at or above that count (percentages rounded up, as Kubernetes does), or `pdb.maxUnavailable` of `0` / `0%`.
- **`jwt.tokenExpirationHours`** now takes effect when set; before, the default `jwt.tokenExpirationDuration: 1h` always overrode it.
- **`terminationGracePeriodSeconds`** must be greater than `shutdownDelay` + 10s (defaults: `30` and `5s`).
- The config checksum moved to the pod template, so the pods restart once on upgrade, and from then on whenever the policy changes.

### Key rotation

The signing keys are managed by the service itself. Each key is stored as a Kubernetes Secret (label `aws-auth-jwt.woehrl01.github.io/key-set=<release fullname>`). Nothing is mounted into the pod: every replica watches the key secrets through an informer, so key changes take effect without a restart.

One replica, elected via the Lease `<fullname>-key-rotation`, manages the lifecycle:

1. **Bootstrap.** If no key exists, a key is created and used right away.
2. **Rotation.** `keyRotation.prePublish` (default `24h`) before a key has been signing for `keyRotation.interval` (default `720h`), a new key is created. It shows up in `/.well-known/jwks.json` immediately but only starts signing tokens once its activation time is reached, so consumers that cache the JWKS already know it. All replicas switch at the same moment.
3. **Cleanup.** A retired key's Secret is deleted once no token signed with it can still be valid: the longest token lifetime used with that key plus `keyRotation.retentionGrace` (default `1h`) after its successor became active. Every pod records its token lifetime on the current key (annotation `max-token-ttl`, which only ever grows), so shortening `jwt.tokenExpirationDuration` never deletes a key that older, longer-lived tokens still need.

Any replica can sign, so losing the leader only delays the next rotation step. On shutdown the leader releases the Lease, so another replica takes over right away instead of waiting for it to expire. A new leader first confirms its key cache against the API server, so it doesn't create a duplicate of a key the previous leader created just before it stepped down.

#### How replicas stay consistent

No pod ever signs with a key that another pod's JWKS doesn't contain:

- **Pre-publishing.** A new key is in every pod's JWKS for `prePublish` (at least `1h`) before any pod signs with it. Activation is based on the key's `active-at` time, so a pod that heard about the key late still switches at the same moment as the others. A pod that is late in the other direction keeps signing with the previous key, which stays published everywhere until its tokens have expired.
- **Stale cache protection.** A broken watch looks exactly like a quiet one, so every pod lists the key secrets from the API server once a minute and compares them with its informer cache. If a pod hasn't been able to confirm its cache for longer than `prePublish / 4` (6h by default), it stops signing (logins get `503`). After `prePublish / 2` (12h by default) it also fails `/readyz`, which takes it out of the Service until it recovers. Until then it keeps serving the JWKS, so consumers can still verify tokens. The leader also stops creating or deleting keys while its cache is stale. The threshold is deliberately generous: during a control plane outage no keys can change anyway, so a short outage doesn't affect logins.

Because a ready pod may serve a JWKS that lags by up to `prePublish / 2`, consumers should cache the JWKS for less than `½ × prePublish` (12h by default).

The chart creates the required permissions (`rbac.create`): `secrets` get/list/watch/create/update/delete, `leases` create, and get/update on the Lease `<fullname>-key-rotation` only. Kubernetes RBAC can't restrict access by label, so the secret permissions cover **every** secret in the namespace. **Install the chart into a dedicated namespace** that holds nothing else. With `serviceAccount.create=false`, `serviceAccount.name` must be set; the chart refuses to bind the Role to the namespace's `default` ServiceAccount. Key secrets are not removed by `helm uninstall`; delete them via the label above if needed.

### Migrating from a mounted secret (e.g. cert-manager)

Earlier versions mounted a secret configured via `certificateSecretName`, typically one issued by cert-manager. Upgrading needs no changes to your values, apart from the [1.0.0 breaking changes](#upgrading-to-100):

- On first start, the existing key pair is imported **byte for byte** as the first managed key. The key id stays the same, so tokens issued before the upgrade stay valid, and old and new pods sign with the same key during the rolling update.
- The chart imports from `certificateSecretName` if `jwt.privateKeyFile` and `jwt.publicKeyFile` point into its `/certs` mount, using their file names as data keys. Key files from `additionalVolumes` stay mounted and are imported from there. To configure it explicitly, use `keyRotation.importSecret`, `keyRotation.importPrivateKey` and `keyRotation.importPublicKey`. Outside of the chart, set `KEY_ROTATION_IMPORT_SECRET`, or keep `PRIVATE_KEY_FILE` / `PUBLIC_KEY_FILE`.
- The import happens **once**. It is recorded on the leader election Lease (annotation `aws-auth-jwt.woehrl01.github.io/legacy-key-imported`), and it is also skipped while the namespace has any managed key secret (of any release). In both cases a fresh key is generated instead and a warning is logged, so a stale secret is never imported again, even if all managed key secrets are lost later. The kid of the imported key is logged at `info`. Afterwards the imported key is rotated like any other, and the original secret is never modified or deleted.
- If a configured import source is missing, unreadable or invalid, no key is generated. The error is logged and the import retried, so you never silently end up with a different key. To start with a fresh key instead, remove the import configuration.

Before and after the upgrade:

- **Restart the old pods after the last cert-manager renewal, before upgrading.** Old versions read the key files only at startup, so after a renewal the running pods still sign with the previous key while the secret already holds the new one. The upgrade imports what is in the secret, and the kid would change: tokens signed by the old pods during the rollout would not verify.
- **Remove `certificateSecretName`** (and `keyRotation.importSecret`) from your values once a `<fullname>-signing-key-*` secret exists. Then you can delete the cert-manager `Certificate` and its secret.
- Use a **dedicated namespace**: the Role covers all secrets in the namespace, and the import guard looks at every managed key secret in it.

To keep the old behaviour (mounted secret, no rotation), set `keyRotation.enabled=false`.

## Kubernetes workloads (cross-cluster)

Pods of any Kubernetes cluster, not only EKS and not only the one the server runs in, can get a token with their **service account**. The pod sends a projected service account token. Which clusters are trusted is decided by the **policy**, just like AWS accounts: the `precheck` rule lists the trusted service account issuers, and only for those does the server fetch the public keys (JWKS) via OIDC discovery. It verifies the token **offline** against them, then runs `allow` and signs the same kind of JWT. Consumers keep trusting one issuer and one JWKS for AWS and Kubernetes workloads alike, and the trusted clusters live in a single place: the policy.

```mermaid
sequenceDiagram
    autonumber
    participant P as Pod in cluster "prod-eu"
    participant A as AWS Auth JWT (any cluster)
    participant I as Issuer of prod-eu<br/>(OIDC discovery)
    participant R as Your service

    P->>P: kubelet mounts a projected token<br/>with aud=aws-auth-jwt, rotated automatically
    P->>A: POST /v1/auth/kubernetes/login {"jwt": "...", "role": "payments-api"}
    A->>A: policy precheck: is the token's iss trusted?
    A->>I: discovery + JWKS (only if trusted, cached)
    A->>A: verify signature, aud, exp, lifetime
    A->>A: policy allow (verified namespace, service account, ...)
    A-->>P: RS256-signed JWT
    P->>R: Authorization: Bearer <JWT>
```

Enable it with `kubernetesAuth.enabled: true` in the Helm values (`KUBERNETES_AUTH_ENABLED=true`).

### The token is not the pod's API credential

The pod does **not** send the token it uses to talk to the Kubernetes API. It requests a separate projected token whose **only** audience is `aws-auth-jwt`. API servers reject tokens that aren't issued for their own audience, so this token has no permissions on any cluster. The server only accepts tokens whose `aud` is **exactly** the configured audience, so a token that would also work against an API server is rejected, as are long-lived tokens (`maxTokenTTL`).

```yaml
# in the workload's pod spec
spec:
  serviceAccountName: payments-api
  containers:
    - name: app
      volumeMounts:
        - name: aws-auth-jwt-token
          mountPath: /var/run/secrets/aws-auth-jwt
          readOnly: true
  volumes:
    - name: aws-auth-jwt-token
      projected:
        sources:
          - serviceAccountToken:
              audience: aws-auth-jwt  # must match kubernetesAuth.audience
              expirationSeconds: 600  # minimum 600, must not exceed maxTokenTTL
              path: token
```

Then log in with the [SDK](#go-sdk) (`awsjwt.WithKubernetesTokenFile(awsjwt.DefaultKubernetesTokenFile)`), the [CLI](#cli) (`--kubernetes-token-file /var/run/secrets/aws-auth-jwt/token`), or any HTTP client:

```bash
curl -s -X POST https://auth.example.com/v1/auth/kubernetes/login \
  -H 'Content-Type: application/json' \
  -d "{\"jwt\": \"$(cat /var/run/secrets/aws-auth-jwt/token)\", \"role\": \"payments-api\"}"
```

The request has the shape of Vault's Kubernetes auth login (`jwt` and `role`). `audience`, `role` and custom claims work as for the AWS login.

### Trusting clusters in the policy

A cluster is identified by its **service account issuer**, the `iss` of its tokens:

- EKS: `aws eks describe-cluster --name <cluster> --query cluster.identity.oidc.issuer` (the discovery endpoint is public, also for clusters with a private API endpoint)
- GKE: `https://container.googleapis.com/v1/projects/<project>/locations/<location>/clusters/<cluster>`
- AKS: the cluster's OIDC issuer URL (`--enable-oidc-issuer`)
- any cluster: `kubectl get --raw /.well-known/openid-configuration`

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

How keys are fetched:

- Keys are discovered via `<issuer>/.well-known/openid-configuration` and its `jwks_uri`, over HTTPS only. The discovery document must name the same issuer. `KUBERNETES_AUTH_CA_FILE` (chart: `kubernetesAuth.caFile`, mount it via `additionalVolumes`) adds CAs, e.g. for an API server serving discovery itself.
- Fetched keys are cached for an hour. A token with an unknown key id refreshes them, at most every 10 seconds per issuer. If a refresh fails, the previous keys keep being used. If an issuer's keys were never fetched, its logins get `503`.
- The server never connects to loopback, link-local (e.g. `169.254.169.254`), multicast or unspecified addresses, also not after DNS resolution or a redirect, and doesn't use a proxy. Responses are capped at 1 MiB. At most 100 issuers are cached, and new issuers are discovered at most once per second (burst 10), so even a permissive `precheck` can't make the server fetch arbitrary URLs at a high rate. Keep `precheck` an explicit list.

**Every trusted cluster needs a unique issuer.** kubeadm, kind and many self-managed clusters default to `https://kubernetes.default.svc.cluster.local`. Tokens of two such clusters can't be told apart, so don't trust that issuer if more than one cluster has it. Give self-managed clusters a unique `--service-account-issuer` (the API server keeps accepting tokens of the previous issuer if you list both) and set `--service-account-jwks-uri` to a URL reachable by the server. Managed clusters (EKS, GKE, AKS) already have unique issuers.

A self-managed API server serving its own discovery documents needs anonymous access to them: `kubectl create clusterrolebinding oidc-reviewer --clusterrole=system:service-account-issuer-discovery --group=system:unauthenticated`. Its CA (e.g. `certificate-authority-data` of a kubeconfig, or the `kube-root-ca.crt` ConfigMap for the cluster the server runs in) goes into `caFile`.

### Policy input and token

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

`pod_name`, `pod_uid` and `node_name` are only set for pod-bound tokens, which is what projected volumes are. Tokens from `kubectl create token` are not pod-bound unless `--bound-object-kind Pod` is used. The service account token itself (`jwt`) is never passed to the policy, and it's redacted from logs.

The issued token (`sub` is `<issuer>#system:serviceaccount:<namespace>:<service account>`, unique across clusters):

```json
{
  "sub": "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE#system:serviceaccount:payments:payments-api",
  "iss": "aws-auth-jwt",
  "aud": "payments-api",
  "azp": "payments-api",
  "kubernetes": {
    "issuer": "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE",
    "namespace": "payments",
    "service_account": "payments-api",
    "service_account_uid": "4f3f0c3e-...",
    "pod_name": "payments-api-7d9c5b",
    "pod_uid": "8a1e..."
  },
  "cluster": "prod-eu",
  "iat": 1735689600, "nbf": 1735689600, "exp": 1735690200
}
```

The token expires with the service account token it was exchanged for, or after `TOKEN_EXPIRATION_DURATION`, whichever comes first.

### Limitations

- **No revocation.** Verification is offline, so deleting a pod or service account doesn't invalidate its tokens before they expire. Keep `expirationSeconds` (and `maxTokenTTL`) short.
- **Bearer token.** Anyone who obtains a pod's projected token can exchange it until it expires, but can't use it for anything else. Serve the login endpoint over TLS only.
- **The issuer must be reachable.** The server fetches the keys from the issuer's discovery endpoint; static key sets aren't supported. For a cluster without a reachable endpoint, publish its discovery document and JWKS on any HTTPS host and set the cluster's `--service-account-issuer` to that URL.

## Security

What the service does for you, and what you need to configure:

- **No accidental allow-all.** At startup, the server evaluates `allow` for random identities nobody can have configured: an AWS role of an unknown account and, if the Kubernetes login is enabled, a service account of an unknown issuer, each for a random audience. If the policy allows them (e.g. `allow := true`, or `allow if input.auth_method == "aws"`), the server refuses to start unless `ALLOW_PERMISSIVE_POLICY=true` (chart: `opa.allowPermissivePolicy`).
- **Deny by default.** Without a policy, no tokens are issued. Restrict `allow` to your AWS accounts and audiences, and check the audience via `input.audience`, which is always the token's `aud`.
- **Replay protection.** A signed login request is valid for about 15 minutes, and anyone who receives it could replay it, including another service that accepts the same login API. Set `IAM_SERVER_ID` (chart: `jwt.iamServerId`) so that only requests signed for this server are accepted. Presigned GET logins with an `X-Amz-Expires` parameter are rejected, because it would let the signer extend that window to up to 7 days.
- **Request limits.** Login bodies are limited to 1 MiB, the HTTP server enforces read, write and idle timeouts, and the STS round trip is bounded to 10 seconds.
- **Precheck before outbound calls.** The policy's [`precheck`](#precheck) runs before the server calls STS or fetches the keys of a service account issuer, so requests for unknown audiences or from untrusted clusters cause no outbound traffic. Kubernetes logins are denied without a `precheck` rule.
- **Kubernetes tokens are audience-bound.** The [Kubernetes login](#kubernetes-workloads-cross-cluster) only accepts service account tokens whose sole audience is the configured one, with a lifetime of at most `maxTokenTTL`. A token that is valid for an API server is rejected. Check `input.auth_method` and `input.kubernetes.issuer` in your policy. Key discovery never connects to loopback or link-local addresses (e.g. the cloud metadata endpoint) and is rate limited.
- **No credentials in logs.** The signed STS request and the service account token are redacted from debug logs, and the client never forwards a `VAULT_TOKEN` from its environment.
- **Hardened container.** The image runs as non-root (`65532`), and the chart defaults to a read-only root filesystem, no capabilities and the `RuntimeDefault` seccomp profile.
- **Dedicated namespace.** With key rotation, the service account can read and write every secret in its namespace. Kubernetes RBAC can't narrow that down by label (see [Key rotation](#key-rotation)).
- **Standard verification.** Consumers should check the signature against the JWKS, plus `iss`, `aud` and `exp`. The JWKS is standard RFC 7517: `x5c` is only present for keys imported from a certificate, so libraries such as go-jose and go-oidc can parse it. With an https `ISSUER`, libraries can also find the JWKS via `<ISSUER>/.well-known/openid-configuration`. Cloud federation (AWS, GCP, Azure) fetches it from the internet, so the issuer must be publicly reachable there.

## Client usage

### Go SDK

The Go SDK is a separate module with a small dependency footprint (AWS SDK v2 and `golang.org/x/oauth2`, no Vault). It requires Go 1.24 or newer.

```bash
go get github.com/woehrl01/aws-auth-jwt/sdk
```

AWS credentials are picked up the usual way (environment, shared config and SSO, IRSA, EKS Pod Identity, ECS and EC2 roles). Pass `WithAWSConfig(cfg)` or `WithCredentials(provider)`, for example an assume role provider, to use others.

**One token**, for scripts and jobs:

```go
import awsjwt "github.com/woehrl01/aws-auth-jwt/sdk"

tok, err := awsjwt.Login(ctx, "https://auth.example.com",
    awsjwt.WithAudience("my-api"),                        // the token's aud, default "generic"
    awsjwt.WithClaims(map[string]string{"someclaim": "ABC"}), // input.requested.* in the policy
    // awsjwt.WithIAMServerID("auth.example.com"),        // if the server sets IAM_SERVER_ID
)
// tok.Value is the JWT, tok.Expiry its exp
```

**Long-running services** use a `TokenSource`. It caches the token, gets a new one shortly before it expires (1 minute, or 20% of the lifetime for short-lived tokens), and lets concurrent callers share one login. If a refresh fails while the cached token is still valid, the cached token keeps being used.

```go
src := awsjwt.NewTokenSource("https://auth.example.com", awsjwt.WithAudience("payments-api"))

// every request carries "Authorization: Bearer <token>"
client := &http.Client{Transport: src.Transport(nil)}
resp, err := client.Get("https://payments.example.com/v1/orders")

// or hand it to anything that takes an oauth2.TokenSource
client = oauth2.NewClient(ctx, src.OAuth2())
```

**Kubernetes pods** log in with their [projected service account token](#kubernetes-workloads-cross-cluster) instead of AWS credentials. The file is read on every login, as the kubelet rotates it:

```go
src := awsjwt.NewTokenSource("https://auth.example.com",
    awsjwt.WithAudience("payments-api"),
    awsjwt.WithKubernetesTokenFile(awsjwt.DefaultKubernetesTokenFile), // /var/run/secrets/aws-auth-jwt/token
)
```

A rejected login returns an `*awsjwt.LoginError` with the HTTP status. `Temporary()` reports whether a retry may help (429 and 5xx). Errors from resolving the AWS credentials or reading the service account token wrap `awsjwt.ErrCredentials`. The SDK only obtains tokens; to verify them, use the JWKS with a JOSE library such as go-jose or go-oidc.

### CLI

Prebuilt Linux binaries (`amd64` / `arm64`) are attached to every [release](https://github.com/woehrl01/aws-auth-jwt/releases), and a container image is available at `ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt-client`.

```bash
curl -sLo aws_auth_jwt_client https://github.com/woehrl01/aws-auth-jwt/releases/latest/download/linux-client-amd64
chmod +x aws_auth_jwt_client
./aws_auth_jwt_client --addr https://auth.example.com --role my-api --claims someclaim=ABC
```

If the server sets `IAM_SERVER_ID`, pass the same value with `--iam-server-id` (or `AWS_AUTH_JWT_IAM_SERVER_ID`). In a Kubernetes pod, `--kubernetes-token-file /var/run/secrets/aws-auth-jwt/token` (or `AWS_AUTH_JWT_KUBERNETES_TOKEN_FILE`) logs in with the projected service account token instead. Network errors and temporary server errors (429, 5xx) are retried twice.

The CLI is built on the [Go SDK](#go-sdk). Of the Vault client variables earlier versions read, only the TLS ones below are still honored; others such as `VAULT_SKIP_VERIFY` or `VAULT_CLIENT_TIMEOUT` are ignored.

To verify the server against a private CA, use `--ca-cert` (a PEM file) or `--ca-path` (a directory of PEM files). For mutual TLS, use `--client-cert` and `--client-key`. To verify the certificate against a different host name than the one in `--addr` (for example when connecting through an IP address or a tunnel), use `--tls-server-name`. Each flag can also be set with an environment variable: `AWS_AUTH_JWT_CA_CERT`, `AWS_AUTH_JWT_CA_PATH`, `AWS_AUTH_JWT_CLIENT_CERT`, `AWS_AUTH_JWT_CLIENT_KEY` and `AWS_AUTH_JWT_TLS_SERVER_NAME`. The Vault client variables `VAULT_CACERT`, `VAULT_CAPATH`, `VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY` and `VAULT_TLS_SERVER_NAME` are also honored. The client won't follow redirects from HTTPS to HTTP.

The token is printed to stdout, so it's easy to use in scripts:

```bash
TOKEN=$(./aws_auth_jwt_client --addr https://auth.example.com --role my-api)
curl -H "Authorization: Bearer $TOKEN" https://my-api.example.com/
```

### Go (via the Vault SDK)

Because the login API is Vault-compatible, the official Vault client works too, if you already depend on it:

```go
package main

import (
    "context"
    "fmt"

    vault "github.com/hashicorp/vault/api"
    auth "github.com/hashicorp/vault/api/auth/aws"
)

func main() {
    config := vault.DefaultConfig()
    config.Address = "https://your-aws-auth-jwt-server"
    client, err := vault.NewClient(config)
    if err != nil {
        fmt.Println(err)
        return
    }
    // NewClient picks up VAULT_TOKEN from the environment; don't send it to this server
    client.ClearToken()

    awsAuth, _ := auth.NewAWSAuth(
        auth.WithRole("my-api"), // becomes the token's aud
        // auth.WithIAMServerIDHeader("auth.example.com"), // if the server sets IAM_SERVER_ID
    )
    authInfo, err := awsAuth.Login(context.TODO(), client)
    if err != nil {
        fmt.Println(err)
        return
    }
    fmt.Printf("Token: %s", authInfo.Auth.ClientToken)
}
```

### JavaScript / TypeScript, PHP and .NET

Client libraries that behave like the Go SDK: a one-shot login, and a cached, self-refreshing token source that plugs into the usual HTTP client.

| Language | Package | HTTP integration | Docs |
| --- | --- | --- | --- |
| JavaScript / TypeScript (Node.js ≥ 20, Bun, Deno) | [`@woehrl01/aws-auth-jwt`](https://www.npmjs.com/package/@woehrl01/aws-auth-jwt) | `tokens.fetch`, `wrapFetch(fetch)` | [sdks/js](sdks/js/README.md) |
| PHP ≥ 8.1 | [`woehrl01/aws-auth-jwt`](https://packagist.org/packages/woehrl01/aws-auth-jwt) | Guzzle middleware, PSR-18 decorator, optional PSR-16 cache | [sdks/php](sdks/php/README.md) |
| .NET 8+ / .NET Standard 2.0 | [`AwsAuthJwt.Client`](https://www.nuget.org/packages/AwsAuthJwt.Client) | `BearerTokenHandler`, `IHttpClientFactory` (`AwsAuthJwt.Client.Extensions.Http`) | [sdks/dotnet](sdks/dotnet/README.md) |

```ts
// npm install @woehrl01/aws-auth-jwt
import { TokenSource } from "@woehrl01/aws-auth-jwt";

const tokens = new TokenSource("https://auth.example.com", { audience: "my-api" });
const resp = await tokens.fetch("https://my-api.example.com/things"); // Authorization: Bearer <token>
```

```php
// composer require woehrl01/aws-auth-jwt
$tokens = new Woehrl01\AwsAuthJwt\TokenSource('https://auth.example.com', new Woehrl01\AwsAuthJwt\LoginOptions(audience: 'my-api'));
$stack = GuzzleHttp\HandlerStack::create();
$tokens->pushTo($stack); // outside redirect handling, so the token is not sent to other origins
$api = new GuzzleHttp\Client(['base_uri' => 'https://my-api.example.com', 'handler' => $stack]);
```

```csharp
// dotnet add package AwsAuthJwt.Client.Extensions.Http
services.AddSingleton(new TokenSource("https://auth.example.com", new TokenSourceOptions { Audience = "my-api" }));
services.AddHttpClient("my-api").AddAwsAuthJwt(sp => sp.GetRequiredService<TokenSource>());
```

These libraries don't support the [Kubernetes login](#kubernetes-workloads-cross-cluster) yet. In a pod, use the Go SDK, the CLI or a plain HTTP request (see [`sdks/SPEC.md`](sdks/SPEC.md#kubernetes-login)).

### Other languages

Any language with an AWS SDK can do it: sign an STS `GetCallerIdentity` request (without sending it) and `PUT` the method, URL, body and headers to `/v1/auth/aws/login`. If the server sets `IAM_SERVER_ID`, add the `X-Vault-AWS-IAM-Server-ID` header **before** signing. See [`sdk/sign.go`](sdk/sign.go) (signing) and [`sdk/login.go`](sdk/login.go) (the login request) for a reference implementation, and [`sdks/SPEC.md`](sdks/SPEC.md) for the behaviour all SDKs share, including a signature test vector. Send the audience as both `audience` and `role`, so that policies and servers using either field work.

The Kubernetes login needs no signing: `POST` (or `PUT`) `{"jwt": "<projected service account token>", "audience": "...", "role": "..."}` to `/v1/auth/kubernetes/login`, reading the token file on every login.

## Observability

| Metric                                            | Type      | Description                         |
| ------------------------------------------------- | --------- | ----------------------------------- |
| `aws_auth_jwt_login_requests_total`               | counter   | All login attempts                  |
| `aws_auth_jwt_successful_login_total`             | counter   | Tokens issued, labelled `role` with the token's audience. After 50 distinct values, further ones are counted as `_other`. |
| `aws_auth_jwt_failed_login_total`                 | counter   | Rejected logins                     |
| `aws_auth_jwt_jwks_total`                         | counter   | JWKS requests                       |
| `aws_auth_jwt_policy_evaluation_duration_seconds` | histogram | OPA policy evaluation latency       |
| `aws_auth_jwt_sts_backend_duration_seconds`       | histogram | Latency of the upstream STS call    |
| `aws_auth_jwt_signing_keys`                       | gauge     | Signing keys currently published in the JWKS |
| `aws_auth_jwt_signing_keys_created_total`         | counter   | Signing keys created by this instance |
| `aws_auth_jwt_signing_keys_deleted_total`         | counter   | Retired signing keys deleted by this instance |
| `aws_auth_jwt_key_rotation_leader`                | gauge     | `1` if this instance manages the signing keys |
| `aws_auth_jwt_precheck_denied_total`              | counter   | Logins denied by the policy's `precheck`, before any STS or discovery call, labelled `method` (`aws` / `kubernetes`) |
| `aws_auth_jwt_kubernetes_jwks_refresh_total`      | counter   | JWKS refreshes of Kubernetes service account issuers, labelled `issuer` (at most 50 distinct values, then `_other`) and `result` (`success` / `error`) |
| `aws_auth_jwt_signing_keys_cache_age_seconds`     | gauge     | Seconds since the key cache was last confirmed against the API server. Alert well before `prePublish / 4`. |

## Local development

```bash
make server         # build & run the server via docker-compose
make client         # request a token from the local server
make jwks           # fetch the JWKS
make test           # run the test suite
```

The Go SDK in [`sdk/`](sdk/) is its own module (`github.com/woehrl01/aws-auth-jwt/sdk`); the main module uses it through a `replace` directive. Keep it on Go 1.24 and on the oldest dependency versions that work, because importers inherit them as minimums (CI tests it on Go 1.24 and the latest Go). SDK releases are tagged separately and by hand, as `sdk/vX.Y.Z`. These tags don't trigger the image release.

The other SDKs live in [`sdks/`](sdks/) and follow [`sdks/SPEC.md`](sdks/SPEC.md). Each has its own toolchain (`bun` in `sdks/js`, `composer` at the repository root for `sdks/php`, `dotnet` in `sdks/dotnet`) and CI job. Releases:

- **npm and NuGet:** push a tag `sdks/js/vX.Y.Z` or `sdks/dotnet/vX.Y.Z`. [`release-sdks.yaml`](.github/workflows/release-sdks.yaml) takes the version from the tag and publishes with trusted publishing. Set up trusted publishing for this repository and workflow on npmjs.com and nuget.org first; NuGet also needs the `NUGET_USER` repository variable.
- **Packagist** only reads a `composer.json` at the repository root, so the PHP package is versioned by the regular `vX.Y.Z` release tags. [`.gitattributes`](.gitattributes) keeps everything but the PHP sources out of its archive; add new top-level files and directories there.

## Testing

```bash
make test           # unit tests
make e2e            # end-to-end tests in a kind cluster
```

The end-to-end suite in [`e2e/`](e2e/) installs the chart into a [kind](https://kind.sigs.k8s.io/) cluster, with [floci](https://github.com/floci-io/floci) emulating AWS STS and IAM. The service is not reconfigured for it: the cluster DNS points `sts.amazonaws.com` at a TLS proxy in front of floci. The suite covers:

- logins with IAM roles and users, OPA policies and claims (including `input.audience` and reserved claims the policy cannot override), and rejected, tampered or forged requests, with every token verified against the JWKS parsed by go-jose
- the IAM server ID header binding (`jwt.iamServerId`)
- the cross-cluster Kubernetes login: a second kind cluster with its own service account issuer, trusted by the policy and discovered via its API server (CA via `caFile`), pod-bound tokens, the server's own cluster as an untrusted issuer that is never contacted, rejected API server audiences and long-lived tokens, and AWS logins denied by the precheck without an STS call
- the key lifecycle with two replicas: bootstrap, pre-publishing, activation, the retention window, leader failover and cleanup
- the migration from the last release image (pulled by digest), both with a cert-manager issued key (`helm upgrade` with unchanged values) and with key files mounted via `additionalVolumes`

It needs `docker`, `kind`, `kubectl`, `helm` and the git tags (`git fetch --tags`), from which the legacy chart is taken. A full run takes about 10 minutes.

| Variable            | Effect                                                                                       |
| ------------------- | -------------------------------------------------------------------------------------------- |
| `E2E_KEEP_CLUSTER`  | `true` keeps the kind cluster after the run.                                                 |
| `E2E_REUSE_CLUSTER` | `true` reuses an existing cluster. The test namespaces are deleted first, and the cluster is kept. |
| `E2E_SKIP_BUILD`    | `true` skips rebuilding the server image, which must then exist locally.                     |
| `E2E_CLUSTER_NAME`  | Name of the kind cluster (default `aws-auth-jwt-e2e`). The Kubernetes login test creates a second cluster `<name>-remote`. |
| `E2E_LEGACY_REF`    | Release the migration test upgrades from (default `v0.10.3`).                                |

On Ctrl-C, or shortly before the `go test` timeout, the suite prints diagnostics and deletes the cluster it created. In CI, the kind logs are uploaded as an artifact when the job fails.

## Prior art

- [hashicorp/vault](https://github.com/hashicorp/vault): the login API and the STS request validation follow Vault's AWS auth method, so Vault clients work unchanged.
- [kubernetes-sigs/aws-iam-authenticator](https://github.com/kubernetes-sigs/aws-iam-authenticator): uses the same mechanism to authenticate IAM identities to Kubernetes.

## Disclaimer

This project is not affiliated with HashiCorp, Inc. or Amazon Web Services (AWS) in any way.

---

<p align="center">If this project saves you from managing one more API key, consider giving it a ⭐</p>
