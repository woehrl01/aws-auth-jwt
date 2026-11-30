# aws-auth-jwt Go SDK

Go client for [aws-auth-jwt](https://github.com/woehrl01/aws-auth-jwt): it exchanges the caller's AWS identity (a signed, never sent `sts:GetCallerIdentity` request) or a Kubernetes service account token for a JWT issued by an aws-auth-jwt server.

The SDK is a separate module, `github.com/woehrl01/aws-auth-jwt/sdk`, with a small dependency footprint (AWS SDK v2 and `golang.org/x/oauth2`). It requires Go 1.24 or newer.

```bash
go get github.com/woehrl01/aws-auth-jwt/sdk
```

AWS credentials are picked up the usual way (environment, shared config and SSO, IRSA, EKS Pod Identity, ECS and EC2 roles). Pass `WithAWSConfig(cfg)` or `WithCredentials(provider)`, for example an assume role provider, to use others. The request is always signed for the global STS endpoint in `us-east-1`, whatever region is configured.

## One token

For scripts and jobs:

```go
import awsjwt "github.com/woehrl01/aws-auth-jwt/sdk"

tok, err := awsjwt.Login(ctx, "https://auth.example.com",
    awsjwt.WithAudience("my-api"),                            // the token's aud, default "generic"
    awsjwt.WithClaims(map[string]string{"someclaim": "ABC"}), // input.requested.* in the policy
    // awsjwt.WithIAMServerID("auth.example.com"),            // if the server sets IAM_SERVER_ID
)
// tok.Value is the JWT, tok.Expiry its exp
```

`Login` does not retry and does not cache.

## Long-running services

Use a `TokenSource`. It caches the token, gets a new one shortly before it expires (1 minute, or 20% of the lifetime for short-lived tokens; `WithRefreshBefore` changes it), and lets concurrent callers share one login. If a refresh fails while the cached token is still valid, the cached token keeps being used and the login is retried at most every 5 seconds. If the local clock is behind the server's (the token's `iat` is in the future), the token is treated as expiring that much earlier; `Token.Expiry` stays the token's `exp`.

```go
src := awsjwt.NewTokenSource("https://auth.example.com", awsjwt.WithAudience("payments-api"))

// every request carries "Authorization: Bearer <token>"
client := &http.Client{Transport: src.Transport(nil)}
resp, err := client.Get("https://payments.example.com/v1/orders")

// or hand it to anything that takes an oauth2.TokenSource
client = oauth2.NewClient(ctx, src.OAuth2())
```

The token goes to every host the client is used for, so only use it for services that should receive it.

## Kubernetes pods

Pods log in with their [projected service account token](../docs/kubernetes.md#the-token-is-not-the-pods-api-credential) instead of AWS credentials. The file is read on every login, as the kubelet rotates it:

```go
src := awsjwt.NewTokenSource("https://auth.example.com",
    awsjwt.WithAudience("payments-api"),
    awsjwt.WithKubernetesTokenFile(awsjwt.DefaultKubernetesTokenFile), // /var/run/secrets/aws-auth-jwt/token
)
```

AWS options are ignored then.

## Options

| Option | Description |
| --- | --- |
| `WithAudience(aud)` | Requested audience (`aud`), default `DefaultAudience` (`"generic"`). Sent as both `audience` and `role`. |
| `WithClaims(map[string]string)` | Requested claims, seen by the policy as `input.requested.<name>`. `audience`, `role`, `jwt` and names starting with `iam_` are reserved. |
| `WithIAMServerID(id)` | Adds the signed `X-Vault-AWS-IAM-Server-ID` header; must match the server's `IAM_SERVER_ID`. |
| `WithKubernetesTokenFile(path)` | Use the Kubernetes login with the token in `path`. |
| `WithAWSConfig(cfg)` | Use the credentials of an `aws.Config` instead of loading the default config. |
| `WithCredentials(provider)` | Use an `aws.CredentialsProvider`; takes precedence over `WithAWSConfig`. Wrap providers that don't cache in `aws.NewCredentialsCache`. |
| `WithHTTPClient(c)` | HTTP client for the login request. The default has a 30s timeout and refuses redirects from https to http, which would resend the signed login request in plain text; a custom client should do the same. |
| `WithRefreshBefore(d)` | How long before expiry a `TokenSource` replaces a token, capped at half the lifetime. |

## Errors

A rejected login returns an `*awsjwt.LoginError` with the HTTP status (`StatusCode`) and the truncated response body (`Message`). `Temporary()` reports whether a retry may help (429 and 5xx). Errors from resolving the AWS credentials or reading the service account token wrap `awsjwt.ErrCredentials`; the server was not contacted then.

## Verifying tokens

The SDK only obtains tokens; `Token.Expiry` is read without verifying the signature. To verify tokens in the receiving service, use the JWKS with a JOSE library such as go-jose or go-oidc, see [Consuming tokens](../docs/consuming-tokens.md#verifying).

## Development

The SDK is its own module; the main module uses it through a `replace` directive. See [CONTRIBUTING.md](../CONTRIBUTING.md#go-sdk).
