# HTTP API

All endpoints are served over plain HTTP on port 8081, except `/metrics` on port 9090 (see [Network](configuration.md#network)).

## Endpoints

| Endpoint                                 | Purpose |
| ---------------------------------------- | ------- |
| `PUT /v1/auth/aws/login`                 | Exchange a signed STS `GetCallerIdentity` request for a JWT. See [AWS login](#aws-login). |
| `PUT` / `POST /v1/auth/kubernetes/login` | Exchange a Kubernetes service account token for a JWT. Only if `KUBERNETES_AUTH_ENABLED=true`, otherwise `404`. See [Kubernetes login](#kubernetes-login). |
| `GET /.well-known/jwks.json`             | Public keys (JWKS) for verifying issued tokens. See [Consuming tokens](consuming-tokens.md). |
| `GET /.well-known/openid-configuration`  | Minimal OpenID Connect discovery document. Only served when `ISSUER` is an https URL, otherwise `404`. See [OIDC discovery](consuming-tokens.md#oidc-discovery). |
| `GET /metrics`                           | Prometheus metrics, see [Observability](deployment.md#observability). |
| `GET /healthz`                           | Liveness probe. |
| `GET /readyz`                            | Readiness probe: the pod can serve a correct JWKS. See [Health checks](deployment.md#health-checks). |

## Login requests

Both login endpoints take a JSON object. A `Content-Type` header is optional, but if it is sent it must be `application/json` (parameters such as `charset` are fine). Bodies are limited to 1 MiB.

Fields shared by both logins:

| Field      | Description |
| ---------- | ----------- |
| `audience` | The requested audience, i.e. the `aud` claim of the token. Must be a string. |
| `role`     | Alias of `audience`, kept for older clients. Must be a string. |
| any other  | Requested claims. The policy sees them as `input.requested.<name>` and decides which ones end up in the token. |

### Audience and role

The token's audience is `audience` if set, otherwise `role`, otherwise `generic`. Empty strings and `null` count as unset. If `audience` and `role` are both set to different values, the request is rejected with `400`, so a policy written against either field sees the value that ends up in the token. Policies should check [`input.audience`](policies.md#input).

Clients should send the audience as both `audience` and `role`, as the SDKs do.

### Response

A successful login answers `200` with:

```json
{"auth": {"client_token": "<jwt>"}}
```

What the token contains is described in [Consuming tokens](consuming-tokens.md#claims).

## AWS login

`PUT /v1/auth/aws/login` takes the parts of a signed, never sent, `sts:GetCallerIdentity` request:

| Field                     | Description |
| ------------------------- | ----------- |
| `iam_http_request_method` | `POST` or `GET`. |
| `iam_request_url`         | Base64 (standard, padded) of the URL the request was signed for. Must be absolute, with a host and an absolute path. |
| `iam_request_body`        | Base64 of the body. Required for `POST`, where it may only contain `Action=GetCallerIdentity` and `Version`. |
| `iam_request_headers`     | The signed headers: a JSON object of `name -> value` or `name -> [values]`, or a string with such an object, optionally base64 encoded. |

The server checks the request before it forwards it to STS:

- `POST` requests must not have a query string. `GET` requests (presigned URLs) must have exactly one `Action=GetCallerIdentity` query parameter.
- Of the `X-Amz-*` headers (and, for `GET`, query parameters) only `X-Amz-Algorithm`, `X-Amz-Content-Sha256`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Security-Token`, `X-Amz-Signature`, `X-Amz-SignedHeaders` and `X-Amz-User-Agent` are allowed. `X-Amz-Expires` is rejected, because it would let the signer extend the validity of a presigned request to up to 7 days.
- With `IAM_SERVER_ID` set, the `X-Vault-AWS-IAM-Server-ID` header must carry that value and be part of the signature (see [Replay protection](aws.md#replay-protection-with-an-iam-server-id)).
- The request is always sent to `https://sts.amazonaws.com`: only the path and query of `iam_request_url` are used, its scheme and host are not. Sign for the global endpoint in `us-east-1` (see [Supported endpoint](aws.md#supported-sts-endpoint)).

How the server verifies the request and what the policy sees is described in [AWS identities](aws.md).

## Kubernetes login

`PUT` or `POST /v1/auth/kubernetes/login` takes a projected service account token in `jwt`, plus the usual `audience`, `role` and requested claims:

```bash
curl -s -X POST https://auth.example.com/v1/auth/kubernetes/login \
  -H 'Content-Type: application/json' \
  -d "{\"jwt\": \"$(cat /var/run/secrets/aws-auth-jwt/token)\", \"audience\": \"payments-api\", \"role\": \"payments-api\"}" \
  | jq -r .auth.client_token
```

`jwt` must be a non-empty string. It is never passed to the policy and is redacted from logs. How the token must be issued and how it is verified is described in [Kubernetes workloads](kubernetes.md).

## Status codes

| Status | When |
| ------ | ---- |
| `200`  | A token was issued. |
| `400`  | The body isn't JSON (or is larger than 1 MiB); `audience` or `role` isn't a string, or both are set to different values; for the Kubernetes login, `jwt` is missing, empty or not a string. |
| `401`  | Every denial: the policy's `precheck` or `allow` denied the login, STS rejected the request or couldn't be reached, the request failed one of the checks above, the account decoded from the access key id doesn't match the one STS returned, the service account token is invalid, or the credential expired. The response has no body; the reason is logged at `warn`. |
| `404`  | Wrong HTTP method, a `Content-Type` other than `application/json`, the Kubernetes login while it is disabled, or the discovery document while `ISSUER` isn't an https URL. |
| `500`  | The token could not be signed. |
| `503`  | No signing key is available (no key yet, or the key cache is [stale](key-rotation.md#how-replicas-stay-consistent)); for the Kubernetes login, the keys of the token's issuer could not be fetched (or too many new issuers are being discovered at once). |

STS being unavailable results in `401`, not `503`: the server retries STS itself (see [AWS identities](aws.md#how-a-login-is-verified)).

## Other languages

The [SDKs](clients.md) implement the client side for Go, JavaScript/TypeScript, PHP and .NET. In any other language with an AWS SDK:

1. Sign an STS `GetCallerIdentity` request for `https://sts.amazonaws.com/` in `us-east-1` without sending it. If the server sets `IAM_SERVER_ID`, add the `X-Vault-AWS-IAM-Server-ID` header **before** signing.
2. `PUT` its method, URL, body and headers as described in [AWS login](#aws-login) to `/v1/auth/aws/login`, with the audience as both `audience` and `role`.
3. Read the token from `auth.client_token`.

The exact algorithm, including a signature test vector to check your implementation against, is in [`sdks/SPEC.md`](../sdks/SPEC.md); the Go SDK's [`sdk/sign.go`](../sdk/sign.go) and [`sdk/login.go`](../sdk/login.go) are the reference implementation.

The Kubernetes login needs no signing: send the projected service account token as `jwt` (see [above](#kubernetes-login)), reading the token file on every login because the kubelet rotates it. See [`sdks/SPEC.md`](../sdks/SPEC.md#kubernetes-login).
