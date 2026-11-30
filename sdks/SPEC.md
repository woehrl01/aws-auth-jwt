# Client SDK behaviour (all languages)

Every SDK in `sdks/` ports the Go SDK in [`../sdk`](../sdk) (read `login.go`, `sign.go`,
`source.go`, `token.go`, `errors.go`, `options.go` and their tests). Same behaviour, idiomatic API.

## Login (one shot)

`login(addr, options)` → `Token { value: string, expiry: Date|null }`. No retries.

1. `addr` must be `http(s)://host[...]`; the login URL is `addr` with trailing `/` trimmed + `/v1/auth/aws/login`
   (a path prefix is kept; query and fragment dropped). Invalid → error before any I/O.
2. Requested claims: names must not be empty, `audience`, `role` or start with `iam_` → error before any I/O.
3. Resolve AWS credentials (default chain of the language's AWS SDK, or a user-given provider / static
   credentials). Failure → a distinct *credentials error* type, wrapping the cause.
   The default chain needs a region for its own STS calls (assume role profiles, web identity / IRSA):
   if none is configured, it falls back to `us-east-1`; a configured region is kept.
4. Sign (SigV4, never send) `POST https://sts.amazonaws.com/` with body
   `Action=GetCallerIdentity&Version=2011-06-15`, `Content-Type: application/x-www-form-urlencoded; charset=utf-8`,
   service `sts`, region **always** `us-east-1`. If an IAM server ID is configured, set
   `X-Vault-AWS-IAM-Server-ID: <id>` **before** signing so it is signed.
   Signed headers must be exactly: `content-length;content-type;host;x-amz-date[;x-amz-security-token][;x-vault-aws-iam-server-id]`
   (no `x-amz-content-sha256`, no user-agent), so signatures match the Go SDK byte for byte.
5. Body (JSON): `iam_http_request_method: "POST"`, `iam_request_url`, `iam_request_body`, `iam_request_headers`,
   all base64 (std, padded) — headers as JSON object of `name -> [value]` (or `name -> value`, server accepts both),
   containing `Authorization`, `Content-Type`, `X-Amz-Date`, `X-Amz-Security-Token` (if any),
   `X-Vault-AWS-IAM-Server-ID` (if any). Host/Content-Length may be omitted. Plus the requested claims as
   string fields, plus `audience` and `role` both set to the audience (default `"generic"`).
6. `PUT` it with `Content-Type: application/json`, `Accept: application/json`. Default HTTP timeout 30s.
   The default HTTP client never follows a redirect from `https` to `http` (for 307/308 that would resend
   the signed, replayable login request in plain text); it fails with an error instead. Other redirects
   follow the language's usual rules (at most 10). Document that a custom HTTP client should do the same.
   Where the HTTP client can't follow redirects safely (JS `fetch`, PHP PSR-18 clients, .NET's default
   client), the SDK follows them itself like net/http: 301/302/303 continue with a `GET` without body,
   307/308 resend the `PUT` with the same body and headers, at most 10 requests like net/http (.NET:
   10 redirects, i.e. 11 requests) (`aws-auth-jwt: login: stopped after 10 redirects`), https → non-https refused
   (`aws-auth-jwt: login: refusing to follow redirect from https to http`), a redirect without `Location`
   is the response (a *login error*).
7. Non-2xx → *login error* with `statusCode` and `message` (response body trimmed, truncated to 512 chars + `…`),
   and `temporary`/`isTemporary` = status is 429 or ≥ 500. Message format like Go:
   `aws-auth-jwt: login failed: 401 Unauthorized: <message>`. The status decides: a non-2xx response whose
   body can't be read completely is still a login error (with whatever body was read), not a transport error.
8. Response capped at 1 MiB. Token = `auth.client_token`; missing/empty → error.
9. `expiry` = JWT `exp` (payload base64url, padding tolerated, number possibly fractional), read **without**
   verifying. Malformed / missing / not a JSON number (a numeric string too) / ≤0 / non-finite / after
   9999-12-31T23:59:59Z (`253402300799`) → no expiry (null).
10. The token's debug and string forms never contain its value (Go: `String`/`GoString`/`Format`; JS:
   `toString`, `toJSON`, `util.inspect`; PHP: `__debugInfo`; .NET: `ToString`), only `expiry`; the value is
   read with the normal accessor.

## Kubernetes login

Optional option `kubernetesTokenFile` (Go: `WithKubernetesTokenFile`, conventional path
`DefaultKubernetesTokenFile` = `/var/run/secrets/aws-auth-jwt/token`; JS `kubernetesTokenFile`, PHP
`kubernetesTokenFile`, .NET `KubernetesTokenFile`, each with a `DEFAULT_KUBERNETES_TOKEN_FILE` /
`DefaultKubernetesTokenFile` constant). If set, it replaces steps 3–5:

- The login URL ends in `/v1/auth/kubernetes/login` instead of `/v1/auth/aws/login`.
- The token file is read on **every** login (the kubelet rotates it) and trimmed. Unreadable or empty → the
  *credentials error*, before any I/O. AWS credentials are not resolved and nothing is signed.
- Body (JSON): `jwt: <token>`, plus the requested claims, `audience` and `role` as in step 5. `jwt` is a
  reserved claim name, like `audience` and `role`.
- Everything else (method, headers, redirects, errors, response, expiry, TokenSource) is unchanged.

## TokenSource (cached, for long-running services)

Port `source.go` exactly:
- Returns the cached token while `now < refreshAt`.
- `refreshAt = expiresAt - margin`, margin = `refreshBefore` option if > 0 else `min(60s, lifetime/5)`,
  always capped at `lifetime/2`. A token without exp is used for 5 minutes (`expiresAt = now+5m`, margin 0).
- A token that is already expired when received → error "server issued an already expired token".
- Concurrent callers share a single in-flight login (single-flight) where the language has concurrency
  (JS: share one promise; .NET: SemaphoreSlim / shared Task; PHP: n/a, single threaded).
  While the cached token is still valid (inside the refresh window, not expired), only the caller that
  started the refresh waits for it; every other caller gets the cached token immediately, so a hung login
  never blocks them. Callers without a valid token wait for the in-flight login.
- Refresh fails while the cached token is still valid → return the cached token, don't retry before 5s.
- Refresh fails without a valid token → throw; for 1s return the same error without contacting the server.
- A failure caused by the caller's cancellation (AbortSignal / CancellationToken) is not cached.
- Clock skew: the server sets `iat` to its own time. When a token is received, `skew = iat - now` (seconds,
  `iat` parsed like `exp` in step 9; no usable `iat` → 0). If `skew > 0` (the local clock is behind the
  server's), the TokenSource treats the token as expiring at `exp - skew` local time, for both `expiresAt`
  and the lifetime the margin is computed from. A negative skew (local clock ahead) is ignored: the token is
  then refreshed early, which is safe. `Token.expiry` stays the token's `exp`.
- Clock is injectable for tests.
- PHP with a PSR-16 cache (shared by short-lived processes): besides the token, the processes share the
  failure windows above (`<key>.state`: `nextAttempt` and the error's type, message and status, rethrown
  without trace) and a refresh marker (`refreshUntil`, 30s TTL, set while a still valid token is being
  refreshed and removed afterwards); other processes serve the cached token while the marker is set.
  PSR-16 has no atomic add, so this is best effort: processes racing may still log in together.

## HTTP integration

Each SDK plugs the TokenSource into the language's common HTTP client so every request gets
`Authorization: Bearer <token>` (see the language-specific brief).

Redirects: the token is only sent to the scheme and host of the original request. A redirect to another
origin must not carry it (whether the HTTP client strips it or the integration doesn't add it). A
same-origin redirect should keep it, but where the HTTP client strips it on every redirect (.NET's
`HttpClientHandler`, the PHP middleware pushed inside Guzzle's redirect handling) dropping it is acceptable. Each SDK has a test for both cases, and its docs say the token goes to every
host the client is used for.

## Tests

- Unit tests against a local fake HTTP server (or mocked HTTP client) covering the behaviours above,
  mirroring `../sdk/*_test.go`.
- **Signature fixture** (generated with the Go SDK's `signedLoginData`): credentials
  `AKIDEXAMPLE` / `wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY` / session token `session-token-example`,
  signing time `2026-11-30T12:00:00Z`:
  - no server ID: Authorization =
    `AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token, Signature=3a5b9da8903b824aa09753aefcc9ff57c5078b49102ded8da20c67a10d630365`
  - server ID `auth.example.com`: Authorization =
    `AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-vault-aws-iam-server-id, Signature=faf96fdb677bbfcce8e840b6ef68c58944f6a5d4dd769583c2d3d5249ff0a38d`
  - `iam_request_url` = `aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8=`, `iam_request_body` =
    `QWN0aW9uPUdldENhbGxlcklkZW50aXR5JlZlcnNpb249MjAxMS0wNi0xNQ==`, `X-Amz-Date` = `20261130T120000Z`.
  Each SDK's test must reproduce these exact Authorization values.

## Docs

Each SDK has a short `README.md` (install, one-token example, long-running example with the HTTP integration,
options, errors, "only obtains tokens; verify with the JWKS"). Error messages are prefixed `aws-auth-jwt: `.
