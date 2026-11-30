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
7. Non-2xx → *login error* with `statusCode` and `message` (response body trimmed, truncated to 512 chars + `…`),
   and `temporary`/`isTemporary` = status is 429 or ≥ 500. Message format like Go:
   `aws-auth-jwt: login failed: 401 Unauthorized: <message>`.
8. Response capped at 1 MiB. Token = `auth.client_token`; missing/empty → error.
9. `expiry` = JWT `exp` (payload base64url, padding tolerated, number possibly fractional), read **without**
   verifying. Malformed / missing / ≤0 / non-finite → no expiry (null).

## TokenSource (cached, for long-running services)

Port `source.go` exactly:
- Returns the cached token while `now < refreshAt`.
- `refreshAt = expiresAt - margin`, margin = `refreshBefore` option if > 0 else `min(60s, lifetime/5)`,
  always capped at `lifetime/2`. A token without exp is used for 5 minutes (`expiresAt = now+5m`, margin 0).
- A token that is already expired when received → error "server issued an already expired token".
- Concurrent callers share a single in-flight login (single-flight) where the language has concurrency
  (JS: share one promise; .NET: SemaphoreSlim / shared Task; PHP: n/a, single threaded).
- Refresh fails while the cached token is still valid → return the cached token, don't retry before 5s.
- Refresh fails without a valid token → throw; for 1s return the same error without contacting the server.
- A failure caused by the caller's cancellation (AbortSignal / CancellationToken) is not cached.
- Clock is injectable for tests.

## HTTP integration

Each SDK plugs the TokenSource into the language's common HTTP client so every request gets
`Authorization: Bearer <token>` (see the language-specific brief).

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
