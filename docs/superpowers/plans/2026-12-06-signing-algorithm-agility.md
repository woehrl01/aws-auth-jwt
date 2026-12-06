# Signing Algorithm Agility + RSA-3072 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the signing algorithm a property of each key instead of a hard-coded `RS256`, add `ES256` as an opt-in second algorithm, and generate new RSA keys with 3072 bits. Everything ships in one PR that stays backward compatible with keys from versions before 1.0.0 and from 1.0.x.

**Architecture:** The algorithm is derived from the key type when a key is parsed (RSA → `RS256`, ECDSA P-256 → `ES256`). Nothing is stored for it, so existing key secrets, imported cert-manager secrets and static key files need no migration. A new `SIGNING_ALGORITHM` setting only picks what kind of key is *generated*. The signer, the JWKS and the discovery document read the algorithm from the key or keys in use. This is what will later let an ML-DSA key arrive through a normal key rotation.

**Tech Stack:** Go 1.27, `github.com/golang-jwt/jwt/v5` (signing and PEM parsing), `github.com/go-jose/go-jose/v4` (JWKS serialization), Helm chart.

**Spec:** No separate spec. Requirements were agreed in conversation on 2026-12-06 and are listed under Global Constraints.

## Global Constraints

- One branch, one PR, both changes combined. Branch: `feat/signing-algorithm-agility`.
- Backward compatible with no config change: with default settings, every existing key (pre-1.0 imported key, 1.0 managed secret, static key file) keeps its **kid**, stays published and keeps signing as `RS256`. The kid stays `base64url(sha256(public PEM bytes))`.
- Default `SIGNING_ALGORITHM` is `RS256`. Allowed values are exactly `RS256` and `ES256` (case-sensitive). Anything else makes the server exit at startup with: `SIGNING_ALGORITHM must be RS256 or ES256, got "<v>"`.
- Newly generated RSA keys use 3072 bits. Existing 2048-bit keys are **not** rejected. They only cause a warning when loaded from static files or imported, and rotated keys age out on their own.
- Supported key types: RSA (any size Go accepts) and ECDSA P-256. Any other key type (P-384, Ed25519, …) is an error that names the type.
- Default-config output is unchanged: the JWKS key has `kty: RSA`, `alg: RS256`, `use: sig`, the same `n`/`e`/`x5c`, and discovery lists `["RS256"]`. The e2e tests in `e2e/` must pass **unmodified**.
- Commits follow Conventional Commits. End commit messages with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Do **not** commit this plan file.

## Review Focus

1. **Pre-1.0 cert-manager import** (`tls.key` as PKCS#1 or PKCS#8, `tls.crt` as a certificate chain): same kid as before, `RS256`, `x5c` unchanged. Pinned in Task 1 (`TestKeyMaterialAcceptsLegacyFormats`) and Task 3 (`TestWellKnownHandlerJWKSIsValid` still passes).
2. **1.0.x managed key secret** (RSA-2048, PKCS#1, no new annotation) read by the new version: parses as `RS256` and keeps signing until rotated. Pinned in Task 2 (`TestParseKeySecretLegacyRSA2048`).
3. **Mixed key ring during an algorithm switch** (active RSA key plus pending ES256 key): the JWKS publishes both, each with its own `kty`/`alg`, and tokens are signed with the *active* key's algorithm. Pinned in Task 3 (`TestWellKnownHandlerMixedKeyTypes`, `TestLoginHandlerSignsWithKeyAlgorithm`).
4. **Unsupported key in a static file** (P-384, Ed25519): a clear startup error, never a panic or a token with the wrong `alg`. Pinned in Task 1 (`TestKeyMaterialRejectsUnsupportedKeys`).
5. **Rolling update or rollback while 1.0.x pods still run after switching to ES256**: old pods log "Ignoring invalid signing key secret" for the EC key and keep signing with the RSA key until it is deleted. Code can't fix this. It is documented in Task 4 as "finish the upgrade before switching, and don't roll back the version after switching".

---

### Task 0: Branch

- [ ] **Step 1:** `git checkout main && git pull && git checkout -b feat/signing-algorithm-agility`

### Task 1: Algorithm-aware key material

**Files:**
- Modify: `server/keymaterial.go`
- Create: `server/keymaterial_test.go`
- Modify (compile fixes only): `server/wellKnownHandler_test.go` (`certificateChain` now returns parsed certificates), `server/loginHandler_test.go:282` (`broken.private.key` is now a `crypto.Signer`)

**Interfaces:**
- Produces:
  - `const (algRS256 = "RS256"; algES256 = "ES256")`
  - `const minRecommendedRSABits = 3072`
  - `keyMaterialPublic{pem []byte; key crypto.PublicKey; algorithm string; keyID string; certificates []*x509.Certificate}`
  - `keyMaterialPrivate{pem []byte; key crypto.Signer; algorithm string; keyID string}`
  - `signingAlgorithmFor(pub crypto.PublicKey) (string, error)`
  - `certificateChain(pemData []byte, publicKey crypto.PublicKey) ([]*x509.Certificate, error)`
  - `warnIfWeakKey(m *keyMaterial, source string)`: logs at warn level `signing key <kid> from <source> is RSA-<bits>; NIST deprecates RSA keys below 3072 bits after 2030, replace or rotate it` when the RSA key has fewer than `minRecommendedRSABits` bits; otherwise does nothing.
  - `getKeyMaterialFromKeys(private, public []byte) (*keyMaterial, error)`: signature unchanged

- [ ] **Step 1: Write the failing tests** in `server/keymaterial_test.go`:
  - `TestKeyMaterialAcceptsLegacyFormats`: a table over one RSA-2048 key encoded as {PKCS#1 private + PKIX public}, {PKCS#8 private + PKIX public}, {PKCS#1 private + PKCS#1 `RSA PUBLIC KEY`}, {PKCS#1 private + self-signed certificate chain}. For each case assert `algorithm == "RS256"` on both halves, `keyID == base64.RawURLEncoding(sha256(publicPEM))`, and, for the certificate case only, `len(certificates) == 1`.
  - `TestKeyMaterialES256`: a P-256 key (PKCS#8 private, PKIX public) and a SEC1 `EC PRIVATE KEY` variant → `algorithm == "ES256"`.
  - `TestKeyMaterialRejectsUnsupportedKeys`: P-384 and Ed25519 key pairs → error containing `unsupported`. A mismatched RSA pair → error containing `does not match`.
  - `TestWarnIfWeakKey`: use `captureLogs` from `loginHandler_test.go`. RSA-2048 logs `RSA-2048`; RSA-3072 and P-256 log nothing.
- [ ] **Step 2:** Run `go test ./server -run 'TestKeyMaterial|TestWarnIfWeakKey'`. Expected: FAIL (compile errors: `algorithm`, `warnIfWeakKey` undefined).
- [ ] **Step 3: Implement.** Parse the private key with `jwt.ParseRSAPrivateKeyFromPEM` and fall back to `jwt.ParseECPrivateKeyFromPEM`. Parse the public key with `jwt.ParseRSAPublicKeyFromPEM` and fall back to `jwt.ParseECPublicKeyFromPEM`. Trying RSA first keeps the formats accepted today exactly as they are. Ed25519 private keys fail both parsers with a "not a valid RSA/ECDSA key" error. That's fine as long as the wrapped message contains `unsupported`. Compare keys with `interface{ Equal(crypto.PublicKey) bool }`. `signingAlgorithmFor` returns `RS256` for `*rsa.PublicKey`, `ES256` for `*ecdsa.PublicKey` on `elliptic.P256()`, and otherwise `fmt.Errorf("unsupported signing key type %T", …)` (for EC: `unsupported curve %s`). `certificateChain` keeps its validation and returns the parsed `*x509.Certificate`s instead of DER bytes. Fix the two test files so they compile. In `wellKnownHandler_test.go`, compare `cert.Raw` with the expected DER.
- [ ] **Step 4:** Run `go test ./server`. Expected: all PASS.
- [ ] **Step 5: Commit** `refactor(server): derive the signing algorithm from the key type`

### Task 2: Key generation (RSA-3072 / P-256) and `SIGNING_ALGORITHM`

**Files:**
- Modify: `server/keymaterial.go` (`rsaKeySize` → `3072`; replace `getPrivateKeysGenerated`)
- Modify: `server/settings.go`, `server/settings_test.go`
- Modify: `server/keyRotation.go:619,688,696,706` (generation call sites), `:727-736` (warn on import)
- Modify: `server/main.go` (warn when static key files are loaded)
- Test: `server/keymaterial_test.go`, `server/keyRotation_test.go`

**Interfaces:**
- Consumes: Task 1 `getKeyMaterialFromKeys`, `warnIfWeakKey`, `algRS256`, `algES256`
- Produces:
  - `generateKeyPair(algorithm string) (private, public []byte, err error)`: `""` and `RS256` give RSA-3072 (PKCS#1 `RSA PRIVATE KEY` + PKIX `PUBLIC KEY`, the same PEM layout as today). `ES256` gives P-256 (PKCS#8 `PRIVATE KEY` + PKIX `PUBLIC KEY`). Any other value is an error.
  - `parseSigningAlgorithm(v string) (string, error)`: `""` → `RS256`
  - `Settings.signingAlgorithm string`, `keyRotationSettings.algorithm string` (both set from `SIGNING_ALGORITHM`. An empty `algorithm` in a hand-built test config means RS256.)

- [ ] **Step 1: Write the failing tests:**
  - `TestGenerateKeyPair` (keymaterial_test.go): `RS256` → parses, `algorithm == "RS256"`, `N.BitLen() == 3072`. `""` behaves the same. `ES256` → `algorithm == "ES256"`. `"PS256"` → error.
  - `TestParseSigningAlgorithm` (settings_test.go): `"" → RS256`, `"RS256"`, `"ES256"` pass through, `"rs256"` / `"ML-DSA-44"` → error `SIGNING_ALGORITHM must be RS256 or ES256, got "rs256"`.
  - Extend `TestInitSettingsDefaults`: `settings.signingAlgorithm == "RS256"`.
  - `TestParseKeySecretLegacyRSA2048` (keyRotation_test.go): `newKeySecret(...)` with an RSA-2048 PKCS#1 pair → `parseKeySecret` returns a key whose `algorithm == "RS256"`.
  - `TestReconcileGeneratesConfiguredAlgorithm` (keyRotation_test.go, with the existing fake-clientset helpers): a provider with `cfg.algorithm = "ES256"` and an existing RSA key due for rotation creates a secret whose key parses as `ES256`.
- [ ] **Step 2:** Run `go test ./server -run 'TestGenerateKeyPair|TestParseSigningAlgorithm|TestInitSettingsDefaults|TestParseKeySecretLegacyRSA2048|TestReconcileGeneratesConfiguredAlgorithm'`. Expected: FAIL.
- [ ] **Step 3: Implement.** `getPrivateKeys()` calls `generateKeyPair(settings.signingAlgorithm)`. All four `getPrivateKeysGenerated()` calls in `keyRotation.go` become `generateKeyPair(p.cfg.algorithm)`. `initSettings` sets both fields and calls `log.Fatal` on the parse error. Call `warnIfWeakKey` after both successful imports in `initialKeyPair` (source: secret name or file path) and after static key files are loaded in `main.go` (only when `settings.hasCustomKeys()`). Don't call it in `parseKeySecret`: that runs on every re-list and would spam the log.
- [ ] **Step 4:** Run `go test ./server`. Expected: all PASS. Compare wall time with `main` (`go test -count=1 ./server`). If RSA-3072 generation makes it more than 2× slower, report it before adding any test-only key-size switch.
- [ ] **Step 5: Commit** `feat(server): generate RSA-3072 keys and add SIGNING_ALGORITHM (RS256|ES256)`

### Task 3: Signer, JWKS and discovery use the key's algorithm

**Files:**
- Modify: `server/loginHandler.go:311`, `server/wellKnownHandler.go`, `server/discoveryHandler.go`, `server/main.go:134`
- Test: `server/loginHandler_test.go`, `server/wellKnownHandler_test.go`, `server/discoveryHandler_test.go`

**Interfaces:**
- Consumes: Task 1 `keyMaterialPublic.algorithm`/`certificates`, `keyMaterialPrivate.algorithm`, Task 2 `generateKeyPair`
- Produces:
  - `newDiscoveryHandler(issuer string, algorithms []string) *discoveryHandler`
  - `advertisedAlgorithms(configured string) []string`: `[configured]`, plus `RS256` appended when `configured != RS256`, because imported and static RSA keys can still be in use

- [ ] **Step 1: Write the failing tests:**
  - `TestLoginHandlerSignsWithKeyAlgorithm`: build the keys from `generateKeyPair("ES256")` and log in through the existing mocks. The issued token's header has `alg == "ES256"` and the `kid` of that key, and it verifies with `jwt.WithValidMethods([]string{"ES256"})`. `parseIssuedToken` must take the algorithm from `keys.public.algorithm` instead of the hard-coded `"RS256"`.
  - `TestWellKnownHandlerMixedKeyTypes`: a fake `keyProvider` with one RSA and one ES256 key → `serveJWKS` gives 2 keys. Each `key.Valid()` passes, the RSA key has `Algorithm == "RS256"` and the EC key has `"ES256"`, both have `Use == "sig"`, and the EC key's `Key` is `*ecdsa.PublicKey`.
  - `TestDiscoveryHandler`: update the call sites to `newDiscoveryHandler(issuer, advertisedAlgorithms("RS256"))`, keep asserting `["RS256"]`, and add a case `advertisedAlgorithms("ES256") == ["ES256","RS256"]`.
- [ ] **Step 2:** Run `go test ./server -run 'TestLoginHandler|TestWellKnownHandler|TestDiscoveryHandler'`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - **Login:** use `method := jwt.GetSigningMethod(keyMaterial.algorithm)`. If it is `nil`, log the error and return 500 `token could not be signed`, the same path as the existing signing failure.
  - **JWKS:** encode `jose.JSONWebKeySet{Keys: …}` with one `jose.JSONWebKey{Key: key.key, KeyID: key.keyID, Algorithm: key.algorithm, Use: "sig", Certificates: key.certificates}` per key. This replaces the hand-built `n`/`e` and gets correct fixed-length EC coordinates. If go-jose adds `x5t`/`x5t#S256` for certificate keys, keep them (additive) and note it in the PR. A marshalling error is logged and returns 500.
  - **main.go:** pass `advertisedAlgorithms(settings.signingAlgorithm)`.
- [ ] **Step 4:** Run `go test ./... && (cd sdk && go test ./...)`. Expected: all PASS. The existing `TestWellKnownHandlerJWKSIsValid`, `TestWellKnownHandlerOmitsX5cForPublicKey` and `TestLoginHandlerIssuedToken` pass without changes to their RS256 assertions.
- [ ] **Step 5: Commit** `feat(server): sign and publish keys with their own algorithm`

### Task 4: Chart and docs

**Files:**
- Modify: `chart/values.yaml` (`jwt.signingAlgorithm: RS256` with a comment), `chart/templates/_helpers.tpl` (render `SIGNING_ALGORITHM` next to `TOKEN_EXPIRATION_DURATION`, always, quoted)
- Modify: `docs/configuration.md` (env row + validation line), `docs/deployment.md` (values row), `docs/key-rotation.md` (first line + new section "Changing the signing algorithm"), `docs/consuming-tokens.md`, `docs/upgrading.md` (new top section "Upgrading to 1.1.0"), `sdks/js/README.md:153`, `README.md:35,44` ("RS256-signed" → "signed (RS256 by default)")

Required content, in plain wording:
- **consuming-tokens.md:** pick the key by `kid`, then accept the token only if its `alg` equals that JWK's `alg` and is in your allowlist. Recommend the allowlist `RS256, ES256` so a future algorithm switch on the server needs no consumer change. Replace "only accept `RS256`" at line 56. Update the discovery example.
- **key-rotation.md, "Changing the signing algorithm":** setting `SIGNING_ALGORITHM` only affects newly generated keys, so the switch happens at the next rotation, and the new key is pre-published `prePublish` before it signs. Steps: (1) make sure every consumer accepts the new algorithm, (2) finish upgrading every replica to this version, (3) change the setting. Don't roll back to 1.0.x after an ES256 key exists: 1.0.x ignores it and can't sign once the last RSA key is retired. With static key files the algorithm follows the key file and the setting is ignored.
- **upgrading.md, "Upgrading to 1.1.0":** nothing to do. Existing keys, including ones imported before 1.0.0, keep their kid and keep signing as RS256. New keys are RSA-3072, which is still `RS256` for consumers. Static or imported RSA keys under 3072 bits log a warning. Replace them before 2030.
- **chart values comment:** `RS256` or `ES256`; applies to newly generated keys; see docs/key-rotation.md.

- [ ] **Step 1:** Make the edits.
- [ ] **Step 2:** Run `helm template chart | grep -A1 SIGNING_ALGORITHM`. Expected: `value: "RS256"`. With `--set jwt.signingAlgorithm=ES256`, expected: `value: "ES256"`.
- [ ] **Step 3: Commit** `docs: document SIGNING_ALGORITHM, RSA-3072 keys and algorithm-agnostic verification`

### Task 5: Verify and open the PR

- [ ] **Step 1:** Run `go vet ./... && make test`. Expected: PASS.
- [ ] **Step 2:** Run `make e2e` (kind, up to 40m). Expected: PASS with `e2e/` unmodified. That shows the default output hasn't changed. If kind isn't available locally, say so in the PR and rely on the `e2e.yaml` workflow.
- [ ] **Step 3:** `git push -u origin feat/signing-algorithm-agility` and `gh pr create` with the title `feat: per-key signing algorithm, opt-in ES256 and RSA-3072 keys`. The body covers: what changed, why (post-quantum preparation: algorithm agility now, ML-DSA later once JOSE and libraries support it; NIST IR 8547 for RSA-3072), backward compatibility (Review Focus items 1, 2 and 5), and test evidence. End it with `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.
