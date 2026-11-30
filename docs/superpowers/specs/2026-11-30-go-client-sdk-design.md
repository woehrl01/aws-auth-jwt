# Go client SDK: design

Status: approved · 2026-11-30 · 2026-11-30

## Intent

Go services running on AWS should be able to get an aws-auth-jwt token with a single import and a
few lines of code. Today a caller has two options. They can copy the signing logic from
`client/main.go`, or they can use the Vault SDK, which brings in Vault's dependency tree and reads
`VAULT_TOKEN` from the environment. Neither is how a library should feel.

The SDK has two levels:

- **Low level:** one call, one token. Example: "log in now and give me the JWT."
- **High level:** a token source for long-running services. It caches the token, refreshes it
  before `exp`, and can be plugged into an `http.Client` so that every outgoing request carries a
  valid bearer token.

## Goals

- Import it with `go get github.com/woehrl01/aws-auth-jwt/sdk` and keep the dependency footprint
  small: the AWS SDK v2 (`aws`, `config`, the v4 signer) and `golang.org/x/oauth2`. No Vault, OPA
  or Kubernetes.
- Credentials are detected automatically through the standard AWS chain (`config.LoadDefaultConfig`:
  env vars, profile, SSO, IRSA, Pod Identity, ECS, EC2). The caller can also pass an `aws.Config`
  or any `aws.CredentialsProvider`, for example an assume-role provider.
- Every server option is supported: audience, extra requested claims, and the IAM server ID header.
- The high level is safe for concurrent use. Concurrent callers trigger only one login at a time.
  A refresh happens before expiry, so a caller never receives a token that is about to expire.
- The CLI (`client/`) becomes a thin wrapper around the SDK, so the protocol lives in one place.
- The SDK works against the current server and the last release (v0.10.3).
- Importers on older toolchains can use it: the SDK requires **Go 1.24**, well below the server's
  Go 1.27 (see Constraints).

## Non-goals

- **Verifying tokens.** This is the consumer side: JWKS fetching and signature checks. go-jose and
  go-oidc already do this well. The README links to them.
- **SDKs for other languages.**
- **Retry or backoff policies** in the low-level call. Callers own their retry policy. The token
  source simply tries again on the next call (see Behaviour).
- **Background goroutines by default.** Refreshing happens lazily, when a token is requested.

## Anti-goals (a failure even if it works)

- Importing the SDK pulls in the server's dependencies, or forces version constraints on the
  importing application.
- A refresh failure takes down a service that still holds a valid token.
- Credentials or signed requests end up in errors or logs.

## Constraints

- **Module path.** The main module is declared as `woehrl01/aws_auth_jwt`, which `go get` can't
  resolve. The main module is renamed to `github.com/woehrl01/aws-auth-jwt`. This is cheap
  housekeeping: nothing imports it today. The SDK must be importable regardless, because it is its
  own module.
- **Release tags.** A nested module is released with tags `sdk/vX.Y.Z`. The release workflow only
  triggers on `v*`, so SDK tags don't build images. Release Drafter only drafts app releases, and
  SDK tags are created by hand (documented in the README's development section).
- **Main module dependency.** The main module consumes the SDK through
  `replace github.com/woehrl01/aws-auth-jwt/sdk => ./sdk`. That's fine, because the main module is
  never imported by others. CI must build and test both modules.
- **Minimum versions.** `sdk/go.mod` declares `go 1.24`, the minimum of the AWS SDK v2. Its
  dependencies are pinned to the **oldest** versions that work, not the latest, because Go's minimum
  version selection makes them a floor for every importer. Today that is `golang.org/x/oauth2`
  v0.34.0, the last release that supports Go 1.24 (v0.36.0 needs 1.25). The SDK code must not use
  language or standard-library features newer than 1.24. A CI job builds and tests `sdk/` on Go
  1.24 and on the latest Go. The minimum is raised deliberately, only when a dependency forces it or
  for a security fix, and is noted in the SDK release. The repo has no dependency bot today; one
  added later must leave `sdk/go.mod` alone apart from security updates.
- **The signed request.** It must be signed for the global endpoint `https://sts.amazonaws.com/`
  in `us-east-1`, whatever region the caller's config uses. That is what the server forwards to
  and what `generateLoginData` already does.
- **Audience.** The server derives `aud` from `audience`, falling back to `role`, and returns 400
  when the two differ. The SDK sends the same value in **both** fields. This keeps policies
  written against `input.requested.role` working on old servers, and matches `input.audience` on
  new ones.

## Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Separate module `sdk/` in this repo, with its own `go.mod` | Small dependency graph for importers, and the protocol and its tests stay next to the server. The cost is separate `sdk/v*` tags and testing two modules in CI. |
| B | A package inside the main module | Same tags and the simplest release, but importers inherit Vault, OPA and client-go in their module graph and version selection. Rejected because of the first anti-goal. |
| C | A separate repository | Cleanest import, but the protocol and its tests would live in two places with separate releases. Rejected because of the maintenance cost. |

The user picked A.

## API (package `sdk`, imported as `github.com/woehrl01/aws-auth-jwt/sdk`)

The package is named `sdk` to match its path, as Go convention expects. Callers may alias it, for
example `awsjwt "github.com/woehrl01/aws-auth-jwt/sdk"`.

```go
// Low level: one login, one token.
func Login(ctx context.Context, addr string, opts ...Option) (*Token, error)

type Token struct {
    Value  string    // the raw JWT
    Expiry time.Time // the token's exp claim (zero if missing)
}
func (t *Token) Valid() bool // not empty, and not expired

// High level: cached, refreshed, safe for concurrent use.
func NewTokenSource(addr string, opts ...Option) *TokenSource
func (s *TokenSource) Token(ctx context.Context) (*Token, error)
func (s *TokenSource) OAuth2() oauth2.TokenSource         // adapter for oauth2.NewClient and friends
func (s *TokenSource) Transport(base http.RoundTripper) http.RoundTripper // sets Authorization: Bearer

// Options (shared by both levels).
func WithAudience(aud string) Option              // default "generic", i.e. the server's default
func WithClaims(claims map[string]string) Option  // requested claims, passed to the policy as input.requested.*
func WithIAMServerID(id string) Option            // signed X-Vault-AWS-IAM-Server-ID header
func WithAWSConfig(cfg aws.Config) Option         // default: config.LoadDefaultConfig(ctx)
func WithCredentials(p aws.CredentialsProvider) Option // overrides the config's credentials
func WithHTTPClient(c *http.Client) Option        // default: a client with a 30s timeout
func WithRefreshBefore(d time.Duration) Option    // TokenSource only, default: see Behaviour

// Errors.
type LoginError struct { StatusCode int; Message string } // non-2xx response from the server
func (e *LoginError) Error() string
func (e *LoginError) Temporary() bool                     // true for 429 and 5xx
```

Usage:

```go
src := awsjwt.NewTokenSource("https://auth.example.com", awsjwt.WithAudience("payments-api"))
client := &http.Client{Transport: src.Transport(nil)}
resp, err := client.Get("https://payments.example.com/v1/orders")
```

## Behaviour

- **The login request** is `PUT {addr}/v1/auth/aws/login`, with `Content-Type: application/json`
  and the body `{iam_http_request_method, iam_request_url, iam_request_body, iam_request_headers,
  audience, role, ...claims}`. Plain `net/http`; no Vault client. Claims named like reserved
  fields (`iam_*`, `audience`, `role`) are rejected with an error before anything is sent.
  The response is the Vault-style `{"auth":{"client_token":"..."}}`. An empty token is an error.
- **Expiry** is read from the JWT payload's `exp` **without verifying the signature**. It is only
  used to decide when to refresh, and the documentation says so. A token without `exp` is cached
  for 5 minutes at most.
- **Refresh timing.** The default `refreshBefore` is the smaller of 1 minute and 20% of the token's
  lifetime. A token is refreshed once less than `refreshBefore` of its life remains.
- **Concurrency.** A mutex guards the cache, and concurrent callers share a single in-flight login.
  The login uses the context of the caller that started it. If that caller is cancelled, the
  waiting callers retry with their own contexts.
- **Refresh failure.** If a refresh fails while the cached token is still valid, the cached token is
  returned and the next call tries again, at most once every 5s. Once the token has expired, the
  error is returned. `Transport` returns the error from `RoundTrip`.
- **Failure without a valid token.** After a failed login, calls during the next ~1s return the same
  error without contacting the server, so a busy service with no valid token doesn't hammer it. After
  that window, the next call tries again. A login cancelled by its caller's context isn't recorded
  as a failure.
- **Credentials** are resolved on every login, through the provider, which caches them itself, as
  `aws.Config` does by default. This lets rotating credentials (IRSA, ECS) work without restarts.
- **No logging.** Errors carry context but never the signed request, credentials or the token.

## Changes outside the new module

- `go.mod`: rename the main module to `github.com/woehrl01/aws-auth-jwt`, update imports, and add
  the `require` plus `replace` for the SDK.
- `client/main.go`: a thin CLI built on `sdk.Login`. The flags and env stay the same (`--addr`,
  `--role` (mapped to the audience), `--claims`, `--iam-server-id`). Its tests move to the SDK.
  **This is a breaking change for the CLI**, called out in the release notes and the README. The
  CLI currently uses the Vault client, which silently honours `VAULT_*` env vars (`VAULT_CACERT`,
  `VAULT_SKIP_VERIFY`, `VAULT_CLIENT_TIMEOUT`, `VAULT_MAX_RETRIES`, and so on) and retries 5xx
  responses twice. After the switch, the CLI ignores those variables. Callers who need a private
  CA set `SSL_CERT_FILE` (honoured by Go on Linux). The CLI keeps the retries itself (user
  decision): up to 2 retries on network errors and `Temporary()` responses (429, 5xx), with a short
  backoff. The retry loop lives in the CLI, not in the SDK (see Non-goals).
- **No Vault in new code** (user decision). Vault is being removed from the repository in a
  separate change. The SDK, the CLI and the new e2e case must not import any `hashicorp/vault`
  package. The SDK decodes the `{"auth":{"client_token":"..."}}` response with its own struct.
- `.github/workflows/test.yaml`: also run `go vet` and `go test` in `sdk/`, in a matrix of Go 1.24
  and the latest Go.
- e2e: one new case gets a token through `sdk.NewTokenSource` against the kind cluster and
  verifies it against the JWKS, so the SDK is tested against a real server.
- README: a "Go SDK" section becomes the first entry under Client usage, with both levels and the
  `Transport` example. The Vault SDK example stays as an alternative. The development section
  explains how SDK releases are tagged (`sdk/vX.Y.Z`).

## Left to the builder

- Internal file layout of `sdk/`, unexported helper names, and test structure. Unit tests use an
  `httptest` server and a fixed clock, and cover the signature, the request body, error mapping,
  caching, early refresh, single-flight and fallback on refresh failure.
- How the ~1s failure window and the 5s retry interval are implemented (tested with a fixed clock).
- Whether `Login` builds a new default config on every call or caches it within the package.
  Correctness doesn't depend on it.

## Calls made during implementation

- **Dependency floors:** `github.com/aws/aws-sdk-go-v2` v1.36.0, `.../config` v1.29.0 (early 2025)
  and `golang.org/x/oauth2` v0.34.0. The main module keeps its newer versions; minimum version
  selection picks those for the server and CLI builds.
- **`ErrCredentials`** (added to the API): errors from resolving AWS credentials wrap this sentinel.
  The CLI doesn't retry them, because the AWS credential chain already retries itself (found when
  the client image without credentials spent 15s retrying IMDS). Callers can use it to tell a
  missing AWS identity from a failing server.
- **`DefaultAudience`** is exported (`"generic"`), so the CLI flag default refers to it.
- **`WithRefreshBefore`** is capped at half the token's lifetime, so a margin longer than the
  lifetime doesn't cause a login on every call.
- **A token without `exp`** is used for the full 5 minutes, then replaced.
- **An already expired token** from the server is a failure for the `TokenSource`
  (`errExpiredToken`), throttled like any other failed login. `Login` returns it as is.
- **`Token.Valid`** treats a token without `exp` as valid.
- **CLI:** `--claims a=b=c` now means claim `a` with value `b=c` (it used to be an error). The CLI
  no longer calls `logging.RedirectAll`, because it has no Vault or klog logs to redirect.
- **Dockerfiles** copy `sdk/go.mod` and `sdk/go.sum` before `go mod download`, because the
  `replace` needs them.
- **After rebasing onto #41:** the CLI keeps #41's TLS flags and the TLS-related `VAULT_*`
  variables (`--ca-cert`, `--ca-path`, `--client-cert`, `--client-key`, `--tls-server-name`) and
  its HTTP client, passed to the SDK via `WithHTTPClient`. The SDK's default client also refuses
  https→http redirects. The CLI retries connection errors and timeouts, but not refused redirects
  or TLS verification failures.
