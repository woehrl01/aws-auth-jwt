# Go client SDK Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An importable module `github.com/woehrl01/aws-auth-jwt/sdk` with `Login` (one token) and `TokenSource` (cached, refreshed), used by the CLI.

**Architecture:** Nested module `sdk/` with its own `go.mod` (Go 1.24). It uses plain `net/http` plus the AWS SDK v2 signer. The main module is renamed to `github.com/woehrl01/aws-auth-jwt` and consumes the SDK through a `replace`.

**Tech Stack:** Go 1.24 floor (main module 1.27), aws-sdk-go-v2 (`aws`, `config`, signer v4), `golang.org/x/oauth2` v0.34.0.

**Spec:** `docs/superpowers/specs/2026-11-30-go-client-sdk-design.md`

## Global Constraints

- `sdk/go.mod`: `go 1.24`. Dependencies are pinned to the oldest working versions. `golang.org/x/oauth2` is v0.34.0.
- No `hashicorp/vault` import in `sdk/`, `client/` or the new e2e test.
- The request is signed for `https://sts.amazonaws.com/` in `us-east-1`, with the body `Action=GetCallerIdentity&Version=2011-06-15`.
- The login is `PUT {addr}/v1/auth/aws/login` with JSON. The audience is sent as both `audience` and `role`, and defaults to `generic`.
- Credentials, signed requests and tokens never appear in error strings.

## Review Focus

1. `addr` with a trailing slash or a path prefix (`https://x/auth/`): the login URL must join cleanly. Covered by test `TestLoginURLJoin`.
2. The server answers 401 with an empty body: you get a `LoginError` with status 401 and a non-empty `Error()`. Covered by test `TestLoginErrorEmptyBody`.
3. Huge or non-JSON 200 bodies: you get an error, not a panic, and the body is capped at 1 MiB. Covered by test `TestLoginBadResponse`.
4. A token whose `exp` lies in the past, or with a malformed payload: `Login` still returns it (the server is the authority), and `TokenSource` treats it as expired, logging in again on the next call after the failure window. Covered by test `TestTokenSourceExpiredToken`.
5. A caller cancels while it waits on someone else's in-flight login: it returns `ctx.Err()` promptly. Covered by test `TestTokenSourceWaiterCancel`.

---

### Task 1: Rename the main module

**Files:** `go.mod`, `server/main.go`, `server/vaultUpstream.go`, `client/main.go`, and any other import of `woehrl01/aws_auth_jwt`.

- [ ] Set `module github.com/woehrl01/aws-auth-jwt` and rewrite the imports.
- [ ] Run: `go build ./... && go vet ./... && go vet -tags e2e ./e2e/`. Expected: clean.
- [ ] Commit: `refactor!: rename module to github.com/woehrl01/aws-auth-jwt`.

### Task 2: SDK, low level (`Login`)

**Files:**
- Create: `sdk/go.mod`, `sdk/doc.go`, `sdk/options.go`, `sdk/sign.go`, `sdk/login.go`, `sdk/token.go`, `sdk/errors.go`
- Tests: `sdk/sign_test.go` (port `client/main_test.go`), `sdk/login_test.go`

**Interfaces (Produces):** exactly the API block in the spec. The unexported pieces are:
- `type settings struct{ audience string; claims map[string]string; iamServerID string; awsCfg *aws.Config; creds aws.CredentialsProvider; httpClient *http.Client; refreshBefore time.Duration; now func() time.Time }`
- `func newSettings(opts []Option) *settings`
- `func signedLoginData(ctx, creds aws.Credentials, t time.Time, iamServerID string) (map[string]any, error)`
- `func (s *settings) login(ctx, addr string) (*Token, error)`
- `func parseExpiry(jwt string) time.Time`

Tests (each test uses `httptest` and `credentials.NewStaticCredentialsProvider`):
- `TestSignedLoginData*`: the existing assertions from `client/main_test.go`.
- `TestLoginRequest`: method `PUT`, path `/v1/auth/aws/login`, content type `application/json`, `audience == role == "aud1"`, a claim `team=x` passed through, and `iam_*` present. The returned `Value` equals the server token and `Expiry` equals the `exp` of the server-issued JWT.
- `TestLoginDefaultAudience`: no option, so `audience == role == "generic"`.
- `TestLoginReservedClaim`: `WithClaims({"role": "x"})` and `{"iam_request_url": ..}` both return an error with no request sent.
- `TestLoginErrorMapping`: a 400 with body `bad` gives `*LoginError{400, "bad"}` with `Temporary()==false`. A 503 gives `Temporary()==true`, and so does a 429.
- `TestLoginErrorEmptyBody`, `TestLoginBadResponse` (non-JSON, empty `client_token`), `TestLoginURLJoin` (`addr` values `srv.URL+"/"` and `srv.URL+"/prefix"`; the paths are `/v1/auth/aws/login` and `/prefix/v1/auth/aws/login`).
- `TestLoginNoSecretsInError`: the error strings for a 500 response never contain the secret key or the session token.

Steps:
- [ ] `go mod init github.com/woehrl01/aws-auth-jwt/sdk` and `go mod edit -go=1.24`. Write the failing tests, run `go test ./...` in `sdk/` (it fails), implement, run again (it passes), then run `go vet`.
- [ ] Commit: `feat(sdk): add Login`.

### Task 3: SDK, high level (`TokenSource`)

**Files:** Create `sdk/source.go` and `sdk/source_test.go`.

**Interfaces:**
- Consumes: `settings.login`, `Token`.
- Produces: `NewTokenSource`, `(*TokenSource).Token`, `OAuth2()`, `Transport(base)`.

Behaviour, with the values from the spec:
- `refreshBefore` defaults to `min(1m, 20% of the lifetime)`. The lifetime counts from the time the token was obtained.
- A token without `exp` is cached for at most 5 minutes.
- If a refresh fails while the token is still valid, the cached token is returned. The next attempt happens at most once every 5s.
- If there is no valid token, a failure is cached for 1s and returned as-is. A `context.Canceled` or `DeadlineExceeded` from the caller's own ctx isn't cached.
- Single flight: one in-flight login. A waiter selects on its own ctx and on the done channel. If the leader's login failed only because the leader's ctx was cancelled, a waiter retries with its own ctx.
- `Transport` clones the request and sets `Authorization: Bearer`. A `nil` base means `http.DefaultTransport`.
- `OAuth2()` returns an `oauth2.TokenSource` that uses `context.Background()`. It sets `AccessToken`, `TokenType "Bearer"` and `Expiry`.

Tests use the fake clock `settings.now` and a counting `httptest` server:
- `TestTokenSourceCaches`: two calls cause 1 login.
- `TestTokenSourceRefreshesEarly`: the token lives 10m, so `refreshBefore` is 1m. At +8m59s there is 1 login; at +9m01s there are 2.
- `TestTokenSourceShortLifetime`: the token lives 60s, so a refresh happens at +48s and later (20% of 60s is 12s).
- `TestTokenSourceNoExp`: a refresh happens after 5m.
- `TestTokenSourceFallbackOnRefreshFailure`: the server fails, so you get the old token. Calls within 5s don't hit the server; at +5s it is contacted again.
- `TestTokenSourceFailureWindow`: with no token, after a failure, a call at +500ms returns the same error without a request, and a call at +1.1s sends a request.
- `TestTokenSourceSingleFlight`: 20 goroutines and a server that blocks until released cause 1 login, and all get the same token.
- `TestTokenSourceWaiterCancel`, `TestTokenSourceExpiredToken`.
- `TestTransport`: the server sees `Authorization: Bearer <tok>`, and the original request header isn't mutated. If the token can't be obtained, `RoundTrip` returns an error.
- `TestOAuth2`: `oauth2.NewClient(ctx, src.OAuth2())` sends the bearer token.
- [ ] Run `go test -race ./...` in `sdk/`. Commit: `feat(sdk): add TokenSource with refresh, Transport and OAuth2 adapter`.

### Task 4: CLI on the SDK

**Files:** Modify `client/main.go` and `go.mod` (`require` plus `replace ./sdk`). Delete `client/main_test.go` (moved to the SDK). Create `client/main_test.go` with a retry test.

- `func loginWithRetry(ctx, addr string, retries int, sleep func(time.Duration), opts ...sdk.Option) (*sdk.Token, error)`. It retries when `errors.As(err, *LoginError)` and `Temporary()` hold, or when the error is a `net.Error`. The backoff is 1s, then 2s. It doesn't retry 4xx responses other than 429, or reserved-claim errors.
- The flags and env are unchanged. `--claims k=v` is split with `strings.Cut`, and an empty key is an error. The CLI drops the Vault import.
- Tests: `TestLoginWithRetry` (503, 503, 200 gives a token and 3 requests; 503×3 gives an error and 3 requests; a 400 gives 1 request). They use an `httptest` server and static creds via `sdk.WithCredentials`.
- [ ] Run `go test ./client/... ./server/...`. Commit: `feat(client)!: use the SDK; VAULT_* env vars are no longer read`.

### Task 5: CI, e2e, README

- `.github/workflows/test.yaml`: add a job `sdk` with a matrix of `go: ['1.24', 'stable']` and `working-directory: sdk`, running `go vet ./...` and `go test -race ./...`.
- `Makefile`: `test` also runs `cd sdk && go test ./...`.
- `Dockerfile`: if it builds the client, copy `sdk/` before `go mod download`.
- `e2e/sdk_test.go`: `TestSDK`. It uses `app` and `developerCreds` converted to a v2 static provider. `NewTokenSource(app.url, WithAudience("awesome-role"), WithCredentials(..))` returns a `Token`, and `app.jwks(t).mustVerify` gives `aud == "awesome-role"`. `Transport` against a local `httptest` server shows the bearer header.
- README: add a "Go SDK" section as the first entry under Client usage, a CLI breaking-change note, and an SDK release tag note in the development section.
- [ ] Run `go vet -tags e2e ./e2e/`, `go test ./...` (root), and `cd sdk && GOTOOLCHAIN=go1.24.0 go test ./...` (if downloadable). Commit: `ci,docs: test the SDK on Go 1.24, e2e case, README`.
