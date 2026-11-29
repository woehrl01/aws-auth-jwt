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
<a href="#client-usage">Client usage</a>
<span>|</span>
<a href="#observability">Observability</a>
<span>|</span>
<a href="#local-development">Local development</a>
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
| ✅  | **Proven verification.** Identity is checked by AWS STS itself, using the same battle-tested mechanism as Vault and `aws-iam-authenticator`. |
| 🔏  | **Standard JWTs + JWKS.** Tokens are RS256-signed, and a `/.well-known/jwks.json` endpoint lets any consumer verify them offline.     |
| 📜  | **Policy as code.** Optional [Open Policy Agent](https://www.openpolicyagent.org/) policies decide *who* may get a token and *which claims* it carries. |
| 🧩  | **Drop-in Vault compatibility.** Speaks the Vault AWS auth API, so existing Vault SDKs and clients work unchanged.                    |
| ☸️  | **Kubernetes native.** Ships with a Helm chart and works with [cert-manager](https://cert-manager.io/) for automatic key rotation.   |
| 📈  | **Observable.** Prometheus metrics for logins, failures, policy latency and STS latency, plus a `/healthz` endpoint.              |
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

`aud` is taken from the requested `audience` (or `role`) and defaults to `generic`. Any additional claims (such as `team` above) come from your OPA policy.

## Quick start

**1. Run the server**

```bash
docker run --rm -p 8081:8081 ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt:<version>
```

With no keys configured, a fresh RSA key pair is generated at startup, which is ideal for trying things out. In production, mount persistent keys (see [cert-manager](#signing-keys-with-cert-manager)).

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
| `ISSUER`                    | `aws-auth-jwt` | Value of the `iss` claim. Identifies who issued the token.                                                   |
| `PRIVATE_KEY_FILE`          | *(generated)*  | Path to the PEM private key used to sign tokens. Keep it secret.                                             |
| `PUBLIC_KEY_FILE`           | *(generated)*  | Path to the matching PEM public key, published via JWKS. If either key is missing, a key pair is generated at startup. |
| `TOKEN_EXPIRATION_DURATION` | `1h`           | Token lifetime as a Go duration (e.g. `15m`, `1h`, `12h`).                                                   |
| `TOKEN_EXPIRATION_HOURS`    | -              | Legacy: token lifetime in hours. Ignored when `TOKEN_EXPIRATION_DURATION` is set.                            |
| `OPA_POLICY_FOLDER`         | -              | Path to a folder of `.rego` policies. If unset, every successfully authenticated identity gets a token.     |
| `OPA_POLICY_FILE`           | -              | Legacy alias for `OPA_POLICY_FOLDER`.                                                                        |
| `LOG_LEVEL`                 | `info`         | One of `debug`, `info`, `warn`, `error`. `debug` also enables `print()` output from Rego policies.          |

### Endpoints

| Endpoint                     | Purpose                                                              |
| ---------------------------- | -------------------------------------------------------------------- |
| `PUT /v1/auth/aws/login`     | Exchange a signed STS `GetCallerIdentity` request for a JWT.         |
| `GET /.well-known/jwks.json` | Public keys (JWKS) for verifying issued tokens.                      |
| `GET /metrics`               | Prometheus metrics.                                                  |
| `GET /healthz`               | Health check for liveness/readiness probes.                          |

## Policies with OPA

Authentication tells you **who** is calling. A policy decides **whether** they get a token and **what** goes in it. The policy runs *after* STS has verified the caller, so `input.sts` holds verified data. `input.requested` is client-supplied and should be treated as untrusted.

The package name must be `awsauthjwt.authz`.

### Input

```json
{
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

### Output

- `allow` (boolean): whether a token is issued. If `false`, the request is denied.
- `claims` (object): additional claims added to the token. Built-in claims (`sub`, `iss`, `aud`, …) can't be overridden.

### Example

```rego
package awsauthjwt.authz

import future.keywords.if

default allow := false
default claims := {}

# Only issue tokens to identities from our AWS account
allow if {
    {"123456789012"}[input.sts.account_id]
}

# Role-based flags
claims[name] if {
    input.sts.arn == "arn:aws:iam::123456789012:role/admin"
    name := "admin"
}

# Static claim based on the requested role
claims[name] = val if {
    input.requested.role == "awesome-role"
    name := "customerid"
    val := 1234
}

# Pass through a claim from the request
claims[name] = val if {
    name := "someclaim"
    val := input.requested.someclaim
}
```

## Deploying on Kubernetes

A Helm chart lives in [`chart/`](chart/):

```bash
helm install aws-auth-jwt ./chart \
  --set jwt.issuer=https://auth.example.com \
  --set certificateSecretName=issuer-certificate \
  --set jwt.privateKeyFile=/certs/tls.key \
  --set jwt.publicKeyFile=/certs/tls.crt
```

The secret is mounted at `/certs`, so the key pair created by cert-manager (below) is used directly.

Policies can be provided inline via `opa.policyInline` in [`values.yaml`](chart/values.yaml).

### Signing keys with cert-manager

Let cert-manager create and rotate the signing key pair for you:

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: jwt-issuer
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: jwt-certificate
spec:
  commonName: AWS AUTH JWT
  issuerRef:
    group: cert-manager.io
    kind: Issuer
    name: jwt-issuer
  privateKey:
    algorithm: RSA
    encoding: PKCS1
    size: 4096
  duration: 8760h
  renewBefore: 168h
  secretName: issuer-certificate
  usages:
    - signing
```

## Client usage

### CLI

Prebuilt Linux binaries (`amd64` / `arm64`) are attached to every [release](https://github.com/woehrl01/aws-auth-jwt/releases), and a container image is available at `ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt-client`.

```bash
curl -sLo aws_auth_jwt_client https://github.com/woehrl01/aws-auth-jwt/releases/latest/download/linux-client-amd64
chmod +x aws_auth_jwt_client
./aws_auth_jwt_client --addr https://auth.example.com --role my-api --claims someclaim=ABC
```

The token is printed to stdout, so it's easy to use in scripts:

```bash
TOKEN=$(./aws_auth_jwt_client --addr https://auth.example.com --role my-api)
curl -H "Authorization: Bearer $TOKEN" https://my-api.example.com/
```

### Go (via the Vault SDK)

Because the login API is Vault-compatible, you can use the official Vault client:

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
    config.Address = "http://your-aws-auth-jwt-server"
    client, _ := vault.NewClient(config)
    awsAuth, _ := auth.NewAWSAuth()
    authInfo, err := awsAuth.Login(context.TODO(), client)
    if err != nil {
        fmt.Println(err)
        return
    }
    fmt.Printf("Token: %s", authInfo.Auth.ClientToken)
}
```

### Other languages

Any language with an AWS SDK can do it: sign an STS `GetCallerIdentity` request (without sending it) and `PUT` the method, URL, body and headers to `/v1/auth/aws/login`. The algorithm is documented step by step in [`client/main.go`](client/main.go).

## Observability

| Metric                                            | Type      | Description                         |
| ------------------------------------------------- | --------- | ----------------------------------- |
| `aws_auth_jwt_login_requests_total`               | counter   | All login attempts                  |
| `aws_auth_jwt_successful_login_total`             | counter   | Tokens issued (by audience)         |
| `aws_auth_jwt_failed_login_total`                 | counter   | Rejected logins                     |
| `aws_auth_jwt_jwks_total`                         | counter   | JWKS requests                       |
| `aws_auth_jwt_policy_evaluation_duration_seconds` | histogram | OPA policy evaluation latency       |
| `aws_auth_jwt_sts_backend_duration_seconds`       | histogram | Latency of the upstream STS call    |

## Local development

```bash
make server         # build & run the server via docker-compose
make client         # request a token from the local server
make jwks           # fetch the JWKS
make test           # run the test suite
```

## Prior art

- [hashicorp/vault](https://github.com/hashicorp/vault): this project reuses Vault's AWS auth method for STS-based validation.
- [kubernetes-sigs/aws-iam-authenticator](https://github.com/kubernetes-sigs/aws-iam-authenticator): uses the same mechanism to authenticate IAM identities to Kubernetes.

## Disclaimer

This service wraps the Vault AWS auth method for token validation. This project is not affiliated with HashiCorp, Inc. or Amazon Web Services (AWS) in any way.

---

<p align="center">If this project saves you from managing one more API key, consider giving it a ⭐</p>
