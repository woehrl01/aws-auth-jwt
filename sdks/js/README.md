# @woehrl01/aws-auth-jwt

JavaScript/TypeScript client for [aws-auth-jwt](https://github.com/woehrl01/aws-auth-jwt): exchange
the caller's AWS identity (a signed, never executed `sts:GetCallerIdentity` request) for a JWT
issued by an aws-auth-jwt server.

ESM only, ships TypeScript types, runs on Node.js ≥ 20 (and Bun / Deno with npm support).

```sh
npm install @woehrl01/aws-auth-jwt
```

AWS credentials come from the AWS SDK's default Node.js credential chain (environment, shared
config and SSO, IRSA / web identity, EKS Pod Identity, ECS and EC2 roles) unless you pass
`credentials`.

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
caller; it is not cached.

## Options

| Option            | Applies to          | Description                                                                                                                                                                                                  |
| ----------------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `audience`        | both                | Requested audience (`aud` claim). Default `DEFAULT_AUDIENCE` (`"generic"`). Sent as `audience` and `role`.                                                                                                   |
| `claims`          | both                | Requested claims (`Record<string, string>`), seen by the server's policy as `input.requested.<name>`. Names starting with `iam_`, and `audience` and `role` are reserved.                                    |
| `iamServerId`     | both                | Adds the signed `X-Vault-AWS-IAM-Server-ID` header. Must match the server's `IAM_SERVER_ID`, if it sets one.                                                                                                 |
| `credentials`     | both                | Static `AwsCredentialIdentity` or an `AwsCredentialIdentityProvider` (for example `fromTemporaryCredentials` from `@aws-sdk/credential-providers`). It is called on every login, so it should cache. |
| `fetch`           | both                | `fetch` used to call the server. Default `globalThis.fetch`.                                                                                                                                                 |
| `timeoutMs`       | both                | Login request timeout. Default `30000`; `0` disables it.                                                                                                                                                     |
| `signal`          | `login`             | Aborts the login. With `TokenSource`, pass the signal to `token(signal)` instead.                                                                                                                            |
| `refreshBeforeMs` | `TokenSource`       | How long before expiry a token is replaced. Default: the smaller of 1 minute and 20% of its lifetime; always capped at half the lifetime. A token without `exp` is used for 5 minutes.                        |

The request is always signed for the global STS endpoint in `us-east-1`; your configured region
does not matter.

## Errors

All error messages start with `aws-auth-jwt: `.

- `LoginError`: the server answered with a non-2xx status. `statusCode`, `body` (response body,
  truncated to 512 bytes) and `temporary` (`true` for 429 and 5xx, where retrying may help).
- `CredentialsError`: no usable AWS credentials; the original error is in `cause`. Nothing was
  sent to the server.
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

This package only **obtains** tokens. `token.expiry` is read without verifying the signature and
only meant for deciding when to refresh. Services receiving the tokens must verify them against the
server's JWKS (`/.well-known/jwks.json`), for example with [`jose`](https://github.com/panva/jose):

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const jwks = createRemoteJWKSet(new URL("https://auth.example.com/.well-known/jwks.json"));
const { payload } = await jwtVerify(token, jwks, { audience: "my-api" });
```

## Development

```sh
bun install
bun run typecheck
bun test
bun run build
```

## License

MIT
