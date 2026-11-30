# AwsAuthJwt.Client

.NET client for [aws-auth-jwt](https://github.com/woehrl01/aws-auth-jwt): it exchanges the caller's AWS IAM
identity, or a Kubernetes service account token (see [Kubernetes pods](#kubernetes-pods)), for a JWT. The client signs
an `sts:GetCallerIdentity` request with its AWS credentials (it never sends it to AWS itself) and the server verifies
it with STS and issues a token.

This library only *obtains* tokens; see [Verifying tokens](#verifying-tokens) for the receiving side.

Targets `net8.0` and `netstandard2.0`. Requires the AWS SDK for .NET v4 (`AWSSDK.Core` and `AWSSDK.SecurityToken` 4.x); projects still on AWSSDK v3 can't use it.

## Install

```sh
dotnet add package AwsAuthJwt.Client
# optional, for IHttpClientFactory:
dotnet add package AwsAuthJwt.Client.Extensions.Http
```

## One token

```csharp
using AwsAuthJwt;

var token = await AwsAuthJwtClient.LoginAsync("https://auth.example.com", new LoginOptions
{
    Audience = "my-api",
});
Console.WriteLine(token.Expiry);   // the token's exp, read without verifying it
// send token.Value as "Authorization: Bearer <token>"
```

`LoginAsync` does not retry and does not cache.

## Long-running services

A `TokenSource` caches the token and gets a new one shortly before it expires. It is thread-safe; concurrent
callers share a single login. Create one per server and audience and keep it for the application's lifetime.

```csharp
var source = new TokenSource("https://auth.example.com", new TokenSourceOptions { Audience = "my-api" });

// every request gets "Authorization: Bearer <token>"
var http = new HttpClient(new BearerTokenHandler(source, new HttpClientHandler()));

// or ask for the token directly
Token token = await source.GetTokenAsync(cancellationToken);
```

With `IHttpClientFactory` (package `AwsAuthJwt.Client.Extensions.Http`):

```csharp
services.AddSingleton(new TokenSource("https://auth.example.com", new TokenSourceOptions { Audience = "my-api" }));
services.AddHttpClient("my-api", c => c.BaseAddress = new Uri("https://api.example.com"))
    .AddAwsAuthJwt(sp => sp.GetRequiredService<TokenSource>());
```

Without that package: `.AddHttpMessageHandler(() => new BearerTokenHandler(source))`.

The token goes to every host the client is used for, so only use the client (or `BaseAddress`) for the APIs
that should receive it. Redirects are followed by the inner handler (`HttpClientHandler`/`SocketsHttpHandler`),
which removes the `Authorization` header on every redirect (.NET and .NET Framework alike): a redirect to another
origin never carries the token. Unlike the Go SDK, a redirect to the same origin does not carry it either (the
handler sits outside the redirect loop), so such an API answers 401; call the final URL instead.

Refresh behaviour:

- A token is replaced `RefreshBefore` before its expiry; by default the smaller of 1 minute and 20% of its
  lifetime, always at most half of it. A token without `exp` is used for 5 minutes.
- If a refresh fails while the cached token is still valid, the cached token is returned and the login is retried
  at most every 5 seconds.
- If there is no valid token, the error is thrown, and for 1 second the same error is thrown without contacting
  the server again.
- A login cancelled through the caller's `CancellationToken` is not cached; other waiting callers start a new one.
- Clock skew: the server sets the token's `iat` to its own time. If `iat` is in the future (the local clock is
  behind the server's), the token is treated as expiring that much earlier, so it is replaced before the server
  considers it expired. A local clock ahead of the server's only makes the refresh early. `Token.Expiry` is always
  the token's `exp`.

## Kubernetes pods

Pods log in with their [projected service account token](https://github.com/woehrl01/aws-auth-jwt/blob/main/docs/kubernetes.md#the-token-is-not-the-pods-api-credential)
instead of AWS credentials:

```csharp
var source = new TokenSource("https://auth.example.com", new TokenSourceOptions
{
    Audience = "my-api",
    KubernetesTokenFile = LoginOptions.DefaultKubernetesTokenFile, // "/var/run/secrets/aws-auth-jwt/token"
});
```

The token must be issued for the audience the server is configured with (a projected volume, not the default token
mounted for the API server). The login goes to `/v1/auth/kubernetes/login`. The file is read on every login, as the
kubelet rotates it; an unreadable or empty file is a `CredentialsException`. AWS credentials are not resolved and
nothing is signed, so `Credentials` and `IamServerId` are ignored. Everything else (`TokenSource`,
`BearerTokenHandler`, `IHttpClientFactory`) works as with the AWS login.

## Options

`LoginOptions` (and `TokenSourceOptions`, which adds `RefreshBefore`):

| Option | Default | |
|---|---|---|
| `Audience` | `"generic"` | Requested audience (`aud`), sent as `audience` and `role`. |
| `Claims` | none | Requested claims; the server's policy sees them as `input.requested.<name>`. Names starting with `iam_` and `audience`/`role`/`jwt` are reserved. |
| `IamServerId` | none | Value of the signed `X-Vault-AWS-IAM-Server-ID` header; must match the server's `IAM_SERVER_ID`. |
| `KubernetesTokenFile` | none | Log in with the Kubernetes service account token in this file (read on every login) instead of AWS credentials. Conventional path: `LoginOptions.DefaultKubernetesTokenFile`. See [Kubernetes pods](#kubernetes-pods). |
| `Credentials` | AWS SDK default chain | Any `Amazon.Runtime.AWSCredentials`, e.g. `AssumeRoleAWSCredentials`. Asked on every login, so rotating credentials (IRSA, ECS, instance profiles) keep working. |
| `HttpClient` | shared client | Client for the login request. Must not be a client that adds this library's token itself. See [Redirects](#redirects). |
| `Timeout` | 30 s | Per login; `Timeout.InfiniteTimeSpan` disables it. Also applies to a custom `HttpClient`. |
| `TimeProvider` | `TimeProvider.System` | Clock for signing and token lifetimes (tests). |
| `RefreshBefore` | see above | `TokenSource` only. |

### Credential sources

Without `Credentials`, the AWS SDK default chain is used: environment variables, shared credentials/config
profiles (static keys, `credential_process`, `role_arn` assume-role), web identity (`AWS_WEB_IDENTITY_TOKEN_FILE`,
e.g. EKS IRSA), EKS Pod Identity, ECS container credentials and EC2 instance profiles. The package depends on
`AWSSDK.SecurityToken`, which the SDK needs at runtime for web identity and assume-role profiles.

SSO (IAM Identity Center) profiles additionally need the `AWSSDK.SSO` and `AWSSDK.SSOOIDC` packages, which this
library does not reference because SSO is mostly used on developer machines:

```sh
dotnet add package AWSSDK.SSO
dotnet add package AWSSDK.SSOOIDC
```

The chain's own STS calls (web identity / IRSA, `role_arn` profiles) need a region: the AWS SDK uses the
configured one (`AWS_REGION`, `AWS_DEFAULT_REGION`, the profile's `region`, EC2 instance metadata) and falls back to
`us-east-1` if there is none (`AssumeRoleWithWebIdentityCredentials`/`AssumeRoleAWSCredentials` do that
themselves), so this library sets no region and changes no global AWS settings.

The STS request is always signed for the global endpoint `https://sts.amazonaws.com/` in `us-east-1`, whatever
region is configured.

### Redirects

The default client follows at most 10 redirects of the login request (301/302/303 become a `GET` without body,
307/308 resend the request) and never one from `https` to `http`: for 307/308 that would send the signed, replayable
login request in plain text. It fails with `aws-auth-jwt: refusing to follow redirect from https to http`.

A custom `HttpClient` follows redirects by its own rules and should refuse `https` → `http` too. `SocketsHttpHandler`
(.NET Core / .NET 5+) does; .NET Framework's `HttpClientHandler` does not, so set `AllowAutoRedirect = false` there.

## Errors

All messages start with `aws-auth-jwt: `.

- `ArgumentException`: invalid server address (must be `http(s)://host[:port][/prefix]`) or reserved/empty claim
  name, thrown before any I/O (by `TokenSource`'s constructor already).
- `CredentialsException`: the AWS credentials could not be resolved, or the Kubernetes token file is unreadable or
  empty; the cause (if any) is the `InnerException`.
- `LoginException`: the server rejected the login. `StatusCode`, `ResponseMessage` (trimmed body, at most 512
  characters) and `IsTransient` (429 or 5xx), message like `aws-auth-jwt: login failed: 401 Unauthorized: ...`.
  The status decides: an error response whose body can't be read completely is still a `LoginException`, with what
  was read.
- `AwsAuthJwtException` (base of the above): transport error, timeout, refused or too many redirects, invalid or
  oversized (> 1 MiB) response, response without token, already expired token.
- `OperationCanceledException`: the caller's `CancellationToken` was cancelled.

Neither exceptions nor `Token.ToString()` contain credentials or the token value.

## Verifying tokens

`Token.Expiry` is read without verifying the token and only used to decide when to get a new one. Services that
receive the tokens verify them against the server's JWKS, for example in ASP.NET Core with
`Microsoft.AspNetCore.Authentication.JwtBearer`, which finds the JWKS via OIDC discovery when the server's `ISSUER`
is its https URL:

```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.Authority = "https://auth.example.com"; // the server's ISSUER
        o.Audience = "my-api";
    });
```

What to check and how long to cache the JWKS is described in
[Consuming tokens](https://github.com/woehrl01/aws-auth-jwt/blob/main/docs/consuming-tokens.md).
