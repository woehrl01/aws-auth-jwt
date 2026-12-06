# @woehrl01/aws-auth-jwt

JavaScript/TypeScript client for [aws-auth-jwt](https://github.com/woehrl01/aws-auth-jwt): exchange
the caller's AWS identity (a signed, never executed `sts:GetCallerIdentity` request), or its
Kubernetes service account token (see [Kubernetes](#kubernetes)), for a JWT issued by an
aws-auth-jwt server.

ESM only, ships TypeScript types, runs on Node.js ≥ 20 (and Bun / Deno with npm support).

```sh
npm install @woehrl01/aws-auth-jwt
```

AWS credentials come from the AWS SDK's default Node.js credential chain (environment, shared
config and SSO, IRSA / web identity, EKS Pod Identity, ECS and EC2 roles) unless you pass
`credentials`. The chain's own STS calls (assume role profiles, web identity) use the configured
region (`AWS_REGION`, `AWS_DEFAULT_REGION` or the profile's `region`), or `us-east-1` if there is
none; the AWS SDK then logs a warning about the default STS region.

## One token

```ts
import { login } from "@woehrl01/aws-auth-jwt";

const token = await login("https://auth.example.com", { audience: "my-api" });
console.log(token.value, token.expiry);
```

`login` does not retry. Use `TokenSource` in long-running processes.

## Long-running services

`TokenSource` caches the token, gets a new one shortly before it expires, and shares a single
login between concurrent callers. Its `fetch` adds `Authorization: Bearer <token>` to every request:

```ts
import { TokenSource } from "@woehrl01/aws-auth-jwt";

const tokens = new TokenSource("https://auth.example.com", { audience: "my-api" });

const resp = await tokens.fetch("https://my-api.example.com/things");

// or wrap another fetch, or build the header yourself
const apiFetch = tokens.wrapFetch(myFetch);
const headers = { Authorization: await tokens.authHeader() };
const { value } = await tokens.token(AbortSignal.timeout(5_000));
```

If a refresh fails while the cached token is still valid, the cached token is returned and the
login is retried at most every 5 seconds. Without a valid token the error is thrown, and for one
second the same error is thrown again without contacting the server. A login aborted by the
caller's `AbortSignal` (`token(signal)`, or the request's `signal` with `fetch`) only fails that
caller; it is not cached. While a still valid token is being refreshed, other callers get the
cached token right away.

The server sets the token's `iat` to its own time. If the local clock is behind the server's, the
`TokenSource` treats the token as expiring that much earlier, so a slow clock does not keep using
an expired token. `token.expiry` is always the token's `exp`.

`token.value` is the raw JWT. Its debug forms never contain it: `console.log` / `util.inspect`,
`String(token)` and `JSON.stringify(token)` show `REDACTED` and the expiry only.

The token goes to every host the wrapped `fetch` is called for, so only use it for services that
should receive it. On redirects, `fetch` (Node.js, Bun, Deno) drops the `Authorization` header when
the origin (scheme, host, port) changes and keeps it on the same origin; a custom `fetch` passed to
`wrapFetch` should do the same.

## Kubernetes

In a Kubernetes pod, log in with a projected service account token instead of AWS credentials:

```ts
import { DEFAULT_KUBERNETES_TOKEN_FILE, TokenSource } from "@woehrl01/aws-auth-jwt";

const tokens = new TokenSource("https://auth.example.com", {
  audience: "my-api",
  kubernetesTokenFile: DEFAULT_KUBERNETES_TOKEN_FILE, // "/var/run/secrets/aws-auth-jwt/token"
});
```

The token must be issued for the audience the server is configured with (a projected volume, not
the default token mounted for the API server). The login goes to `/v1/auth/kubernetes/login`. The
file is read on every login, since the kubelet rotates it; an unreadable or empty file is a
`CredentialsError`. AWS credentials are not resolved, and the AWS options (`credentials`,
`iamServerId`) are ignored. Everything else works as with the AWS login.

## Options

| Option                | Applies to    | Description                                                                                                                                                                                                  |
| --------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `audience`            | both          | Requested audience (`aud` claim). Default `DEFAULT_AUDIENCE` (`"generic"`). Sent as `audience` and `role`.                                                                                                   |
| `claims`              | both          | Requested claims (`Record<string, string>`), seen by the server's policy as `input.requested.<name>`. Names starting with `iam_`, and `audience`, `role` and `jwt` are reserved.                             |
| `kubernetesTokenFile` | both          | Log in with the Kubernetes service account token in this file (read on every login) instead of AWS credentials. Conventional path: `DEFAULT_KUBERNETES_TOKEN_FILE`. See [Kubernetes](#kubernetes).          |
| `iamServerId`         | both          | Adds the signed `X-Vault-AWS-IAM-Server-ID` header. Must match the server's `IAM_SERVER_ID`, if it sets one.                                                                                                 |
| `credentials`         | both          | Static `AwsCredentialIdentity` or an `AwsCredentialIdentityProvider` (for example `fromTemporaryCredentials` from `@aws-sdk/credential-providers`). It is called on every login, so it should cache.        |
| `fetch`               | both          | `fetch` used to call the server. Default `globalThis.fetch`. See [Redirects](#redirects).                                                                                                                    |
| `timeoutMs`           | both          | Login request timeout, including redirects and reading the response. Default `30000`; `0` disables it.                                                                                                      |
| `signal`              | `login`       | Aborts the login. With `TokenSource`, pass the signal to `token(signal)` instead.                                                                                                                            |
| `refreshBeforeMs`     | `TokenSource` | How long before expiry a token is replaced. Default: the smaller of 1 minute and 20% of its lifetime; always capped at half the lifetime. A token without `exp` is used for 5 minutes.                        |

The request is always signed for the global STS endpoint in `us-east-1`; your configured region
does not matter.

### Redirects

The login request is sent with `redirect: "manual"` (also to a custom `fetch`) and the SDK follows
redirects itself, at most 10: 307 and 308 resend the `PUT` with its body, 301, 302 and 303 continue
with a `GET` without body. A redirect from `https` to `http` is refused
(`aws-auth-jwt: login: refusing to follow redirect from https to http`): for 307/308 it would send
the signed, replayable login request in plain text. A custom `fetch` must return redirect
responses as they are; one returning opaque redirects (browsers) fails, as this package targets
server runtimes.

## Errors

All error messages start with `aws-auth-jwt: `.

- `LoginError`: the server answered with a non-2xx status. `statusCode`, `body` (response body,
  truncated to 512 bytes) and `temporary` (`true` for 429 and 5xx, where retrying may help). The
  status decides: a non-2xx response whose body can't be read completely is still a `LoginError`,
  with whatever was read.
- `CredentialsError`: no usable AWS credentials, or the Kubernetes token file is unreadable or
  empty; the original error, if any, is in `cause`. Nothing was sent to the server.
- Aborting via your `AbortSignal` rejects with the signal's `reason`.
- Anything else (invalid address, reserved claim, network failure, timeout, malformed response) is
  a plain `Error`.

```ts
import { LoginError } from "@woehrl01/aws-auth-jwt";

try {
  await login(addr);
} catch (err) {
  if (err instanceof LoginError && err.temporary) {
    // retry later
  }
  throw err;
}
```

## Verifying tokens

This package only **obtains** tokens; `token.expiry` is read without verifying the signature. To
verify tokens in the receiving service, for example with [`jose`](https://github.com/panva/jose):

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const jwks = createRemoteJWKSet(new URL("https://auth.example.com/.well-known/jwks.json"));
const { payload } = await jwtVerify(token, jwks, {
  issuer: "https://auth.example.com", // the server's ISSUER
  audience: "my-api",
  algorithms: ["RS256", "ES256"],
});
```

What to check and how long to cache the JWKS is described in
[Consuming tokens](https://github.com/woehrl01/aws-auth-jwt/blob/main/docs/consuming-tokens.md).

## Development

```sh
bun install
bun run typecheck
bun test
bun run build
```

## License

MIT
