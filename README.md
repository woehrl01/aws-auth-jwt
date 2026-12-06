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

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/configuration.md">Configuration</a> ·
  <a href="docs/api.md">API</a> ·
  <a href="docs/policies.md">Policies</a> ·
  <a href="docs/aws.md">AWS</a> ·
  <a href="docs/kubernetes.md">Kubernetes workloads</a> ·
  <a href="docs/deployment.md">Deployment</a> ·
  <a href="docs/key-rotation.md">Key rotation</a> ·
  <a href="docs/consuming-tokens.md">Consuming tokens</a> ·
  <a href="docs/clients.md">Clients</a> ·
  <a href="docs/security.md">Security</a> ·
  <a href="docs/upgrading.md">Upgrading</a>
</p>

---

## Why?

Your workloads on AWS already have an identity: the IAM role of the EC2 instance, the EKS pod (IRSA / Pod Identity), the Lambda function, or the ECS task. **AWS Auth JWT lets every service you run trust that identity**, including services that aren't AWS APIs at all, instead of minting long-lived API keys, rotating them by hand, or running a full HashiCorp Vault deployment just for its AWS auth method.

A workload proves who it is using its existing AWS credentials (or, in any Kubernetes cluster, its service account) and gets back a short-lived, signed JWT (RS256 by default, ES256 optional). Anything that can validate a JWT against a JWKS endpoint can then authorize it: API gateways, service meshes, OPA, Envoy, NGINX, and nearly every web framework.

### ✨ Highlights

|     |     |
| --- | --- |
| 🪪  | **Zero secrets.** Workloads authenticate with the IAM credentials they already have, verified by AWS STS itself, so there is nothing to distribute or rotate. See [AWS identities](docs/aws.md). |
| 🌐  | **Kubernetes workloads too, across clusters.** Pods of any cluster (EKS, GKE, AKS, on-prem, kind) exchange an audience-bound service account token for the same kind of JWT, verified offline. See [Kubernetes workloads](docs/kubernetes.md). |
| 📜  | **Policy as code.** [Open Policy Agent](https://www.openpolicyagent.org/) policies decide *who* may get a token and *which claims* it carries. Deny by default. See [Policies](docs/policies.md). |
| 🔏  | **Standard JWTs + JWKS.** RS256 (or ES256) tokens, a `/.well-known/jwks.json` endpoint and OIDC discovery let any consumer verify them offline. See [Consuming tokens](docs/consuming-tokens.md). |
| 🧩  | **Client SDKs.** First-party clients for [Go, JavaScript/TypeScript, PHP and .NET](docs/clients.md) with cached, self-refreshing tokens, plus a CLI. |
| ☸️  | **Kubernetes native.** A Helm chart, [automatic key rotation](docs/key-rotation.md) with zero downtime, Prometheus metrics and health probes. See [Deployment](docs/deployment.md). |
| 🛡️  | **Secure defaults.** Deny-by-default policies, a startup check against allow-all policies, audience binding, optional replay protection and a non-root, read-only `scratch` container. See [Security](docs/security.md). |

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

Kubernetes pods send a projected service account token instead, which the server verifies against the keys of the cluster's issuer:

```mermaid
sequenceDiagram
    participant P as Pod (any cluster)
    participant A as AWS Auth JWT
    participant I as Cluster's issuer<br/>(OIDC discovery)

    P->>A: POST /v1/auth/kubernetes/login (projected token)
    A->>A: Policy precheck: is the issuer trusted?
    A->>I: Discovery + JWKS (cached)
    A->>A: Verify token, evaluate OPA policy
    A-->>P: RS256-signed JWT
```

The workload never hands over its AWS credentials: it only sends a **pre-signed** STS request, which the server forwards to STS, so nobody has to trust what the client claims about itself. The policy then decides whether the verified identity gets a token for the requested audience, and which extra claims it carries. Consumers verify the token offline against the server's JWKS, the same way for AWS and Kubernetes workloads.

### What's in the token?

```json
{
  "sub": "arn:aws:iam::123456789012:role/payments-service",
  "iss": "aws-auth-jwt",
  "aud": "payments-api",
  "client_id": "arn:aws:iam::123456789012:role/payments-service",
  "account_id": "123456789012",
  "user_id": "AROAW6U6EEXAMPLE",
  "display_name": "payments-service/i-0abc123",
  "kid": "...",
  "jti": "4ZQKXN7VJ3HB2YTW5MRC6DFGLP",
  "iat": 1735689600,
  "nbf": 1735689600,
  "exp": 1735693200,
  "team": "payments"
}
```

`aud` is the requested audience (default `generic`), and `team` comes from the policy. All claims are described in [Consuming tokens](docs/consuming-tokens.md#claims).

## Quick start

Run the server with a policy that issues tokens for the audience `my-api` to identities of your AWS account:

```bash
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
mkdir -p policy
cat > policy/policy.rego <<EOF
package awsauthjwt.authz

allow if {
    input.sts.account_id == "$ACCOUNT"
    input.audience == "my-api"
}
EOF
docker run --rm -p 8081:8081 -v "$PWD/policy:/policy:ro" -e OPA_POLICY_FOLDER=/policy/ \
  ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt:v1.0.0
```

In a second terminal with the same AWS credentials, get a token with the CLI from a clone of this repository (needs Go, see [`go.mod`](go.mod); prebuilt [CLI binaries](docs/clients.md#cli) are Linux only), and fetch the public keys to verify it:

```bash
git clone https://github.com/woehrl01/aws-auth-jwt && cd aws-auth-jwt
go run ./client --role my-api
curl -s http://localhost:8081/.well-known/jwks.json
```

With no keys configured, the server generates a fresh key pair at startup, which is fine for trying things out. On Kubernetes, keys are persisted and [rotated automatically](docs/key-rotation.md).

## Deploy on Kubernetes

```bash
helm install aws-auth-jwt oci://ghcr.io/woehrl01/aws-auth-jwt/charts/aws-auth-jwt \
  --version 1.0.0 --namespace aws-auth-jwt --create-namespace -f values.yaml
```

Put your policy into `opa.policyInline` and the server's https URL into `jwt.issuer` in `values.yaml`; the chart's default policy denies every login. Use a dedicated namespace, and terminate TLS in front of the server, as the chart has no Ingress: see [Deployment](docs/deployment.md).

## Clients

| Client | Install | Docs |
| --- | --- | --- |
| Go SDK | `go get github.com/woehrl01/aws-auth-jwt/sdk` | [sdk/README.md](sdk/README.md) |
| CLI | [release binaries](https://github.com/woehrl01/aws-auth-jwt/releases) (Linux), `ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt-client` | [docs/clients.md](docs/clients.md#cli) |
| JavaScript / TypeScript | `npm install @woehrl01/aws-auth-jwt` | [sdks/js](sdks/js/README.md) |
| PHP | `composer require woehrl01/aws-auth-jwt` | [sdks/php](sdks/php/README.md) |
| .NET | `dotnet add package AwsAuthJwt.Client` | [sdks/dotnet](sdks/dotnet/README.md) |
| Other languages | sign a `GetCallerIdentity` request with your AWS SDK | [docs/api.md](docs/api.md#other-languages) |

## Documentation

| Page | For |
| --- | --- |
| [Configuration](docs/configuration.md) | Operators: environment variables, startup validation, key files, network. |
| [HTTP API](docs/api.md) | Client authors: endpoints, request and response formats, status codes. |
| [Policies](docs/policies.md) | Policy authors: input, output, precheck, Kubernetes rules, the allow-all check. |
| [AWS identities](docs/aws.md) | Everyone using AWS logins: how a login is verified, account ids, replay protection, supported endpoint. |
| [Kubernetes workloads](docs/kubernetes.md) | Operators trusting clusters: setup, issuer discovery, the issued token, limitations. |
| [Deployment](docs/deployment.md) | Operators: Helm chart, values, TLS, metrics, health checks, graceful shutdown. |
| [Key rotation](docs/key-rotation.md) | Operators: static vs. rotated keys, how replicas stay consistent, RBAC. |
| [Consuming tokens](docs/consuming-tokens.md) | Service owners: claims, verification, JWKS caching, OIDC discovery. |
| [Clients](docs/clients.md) | Workload owners: SDKs and the CLI. |
| [Security](docs/security.md) | Everyone: trust boundaries and what you need to configure. |
| [Upgrading](docs/upgrading.md) | Operators of earlier versions: breaking changes, cert-manager migration. |
| [Contributing](CONTRIBUTING.md) | Contributors: local development, tests, releases. |

## Prior art

- [hashicorp/vault](https://github.com/hashicorp/vault): the login API and the STS request validation follow Vault's AWS auth method.
- [kubernetes-sigs/aws-iam-authenticator](https://github.com/kubernetes-sigs/aws-iam-authenticator): uses the same mechanism to authenticate IAM identities to Kubernetes.

## Disclaimer

This project is not affiliated with HashiCorp, Inc. or Amazon Web Services (AWS) in any way.

---

<p align="center">If this project saves you from managing one more API key, consider giving it a ⭐</p>
