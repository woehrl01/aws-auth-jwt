# Consuming tokens

Services that receive tokens verify them offline against the server's public keys. Nothing has to be called per request, and any library that verifies JWTs against a JWKS works.

## Claims

Both login methods issue the same kind of token, following the JWT profile for OAuth 2.0 access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)). The header carries the `alg`, the `kid` of the signing key and `"typ": "at+jwt"`. The algorithm is `RS256` by default, or `ES256` if the server is configured for it (see [Changing the signing algorithm](key-rotation.md#changing-the-signing-algorithm)).

| Claim | Value |
| --- | --- |
| `iss` | The server's `ISSUER` (default `aws-auth-jwt`). |
| `aud` | The requested audience (default `generic`), see [Audience and role](api.md#audience-and-role). A single string. |
| `sub` | AWS: the canonical ARN of the caller. Kubernetes: `<issuer>#system:serviceaccount:<namespace>:<service account>`. |
| `client_id` | Same as `sub`: the workload is its own OAuth client. |
| `jti` | A random, unique token id. Use it to detect replayed tokens. |
| `iat`, `nbf` | The time of issue. |
| `exp` | `iat` + `TOKEN_EXPIRATION_DURATION` (default 1 hour). For Kubernetes logins, at most the expiry of the presented service account token. |
| `kid` | The key id, also in the payload. |
| `scope` | Only if the policy sets it, see [Scopes](policies.md#scopes). |
| any other | Claims added by the [policy](policies.md#output). |

AWS logins add:

| Claim | Value |
| --- | --- |
| `account_id` | The AWS account id. |
| `user_id` | The unique id of the role or user (`AROA…` / `AIDA…`), without the role session name. |
| `display_name` | `<role>/<session>` for assumed role sessions, otherwise the user or role name. |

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

Kubernetes logins add a `kubernetes` object with `issuer`, `namespace` and `service_account`, plus `service_account_uid`, `pod_name` and `pod_uid` when the service account token had them. An example is in [Kubernetes workloads](kubernetes.md#the-issued-token).

The built-in claims above can't be overridden by the policy.

### Pass-through claims

A policy can copy values from the login request into the token, e.g. `claims["someclaim"] := input.requested.someclaim`. Such claims are chosen by the caller. **Don't base authorization decisions on them** unless the policy restricts the values it lets through. Claims based on verified data (`input.sts`, `input.kubernetes`, `input.audience`) or set to constants are safe.

## Verifying

Check:

- the **signature**, against the key in the JWKS with the token's `kid`. Accept the token's `alg` only if it equals that key's `alg` and is on your allowlist. Allow `RS256` and `ES256`, so that changing the server's algorithm needs no change on your side. Never accept `none` or an HMAC algorithm such as `HS256`,
- **`iss`**, equal to the server's `ISSUER`,
- **`aud`**, equal to your service's audience. Without this check, a token issued for any other service is accepted too,
- **`exp`** and **`nbf`**, with a small clock skew allowance.

Then authorize on `sub`, `account_id`, `kubernetes.*` or the policy's claims. Login methods share one issuer, so if a service only expects one of them, tell them apart by the presence of `account_id` or `kubernetes`.

The JWKS is standard RFC 7517 (`kty`, `kid`, `alg`, `use`, plus `n`, `e` for RSA or `crv`, `x`, `y` for EC keys). `x5c` is only present for keys imported from a certificate, so libraries such as go-jose, go-oidc, `jose` (JavaScript), firebase/php-jwt and Microsoft.IdentityModel can parse it.

```go
// Go, with github.com/coreos/go-oidc/v3 (needs an https ISSUER for discovery)
provider, err := oidc.NewProvider(ctx, "https://auth.example.com")
// checks aud. Set the algorithms explicitly: without SupportedSigningAlgs they are
// taken from the discovery document, which NewProvider only reads once.
verifier := provider.Verifier(&oidc.Config{ClientID: "my-api", SupportedSigningAlgs: []string{"RS256", "ES256"}})
token, err := verifier.Verify(ctx, rawJWT)
```

Snippets for the other languages are in the SDK READMEs: [JavaScript/TypeScript](../sdks/js/README.md#verifying-tokens), [PHP](../sdks/php/README.md#verifying-tokens), [.NET](../sdks/dotnet/README.md#verifying-tokens).

## Caching the JWKS

Fetch `/.well-known/jwks.json` once and cache it; refetch when a token arrives with an unknown `kid` (rate limited, so bogus tokens can't make you refetch constantly).

With [key rotation](key-rotation.md), a new key is published `prePublish` (default 24h) before it signs, and a ready server may serve a JWKS that lags by up to `prePublish / 2`. **Cache the JWKS for less than `½ × prePublish`** (12h by default) and you always know a key before the first token signed with it reaches you.

With [static keys](key-rotation.md#static-keys) generated at startup, every restart changes the key.

## OIDC discovery

If `ISSUER` is an https URL without query or fragment (e.g. `https://auth.example.com`), the server also serves a minimal OpenID Connect discovery document at `/.well-known/openid-configuration`:

```json
{
  "issuer": "https://auth.example.com",
  "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
  "response_types_supported": ["id_token"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"]
}
```

`id_token_signing_alg_values_supported` lists the configured `SIGNING_ALGORITHM`, `RS256`, and the algorithm of every published key. With `SIGNING_ALGORITHM=ES256` it is `["ES256", "RS256"]`, because RSA keys imported or created before the switch can still be signing. A static or imported EC key adds `ES256` under the default setting.

It is for consumers that only take an issuer URL, such as AWS IAM OIDC providers, GCP workload identity federation, Azure federated credentials, Kubernetes structured authentication and Vault JWT auth, and for libraries like go-oidc. There are no OAuth2 endpoints. For any other `ISSUER`, the path answers `404`.

- `jwks_uri` is derived from `ISSUER`, not from the request: `<ISSUER>/.well-known/jwks.json`. An issuer with a path (`https://example.com/auth`) therefore needs a proxy that maps `<ISSUER>/.well-known/…` to the server's `/.well-known/…`.
- Cloud federation (AWS, GCP, Azure) fetches both documents from the internet, so the issuer must be publicly reachable for them (see [TLS and ingress](deployment.md#tls-and-ingress)).
