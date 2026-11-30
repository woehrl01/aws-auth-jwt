# Contributing

## Local development

The server and the CLI need Go (version in [`go.mod`](go.mod)); `make server` needs Docker with Compose.

```bash
make server         # build & run the server via docker-compose, on http://localhost:8081
make client         # request a token for the audience my-api: go run ./client --addr http://localhost:8081 --role my-api
make jwks           # fetch the JWKS (needs jq)
make test           # run the Go tests (main module and sdk/)
make format         # go fmt
```

`make server` starts the server **without a policy**, so every login is denied (`401`). To try logins, write a policy (see [Policies](docs/policies.md); a minimal one is in the [quick start](README.md#quick-start)) into `policy/policy.rego` and mount it with a `docker-compose.override.yaml` next to `docker-compose.yaml`, which Compose picks up automatically (don't commit it):

```yaml
services:
  server:
    volumes:
      - ./policy:/policy:ro
    environment:
      OPA_POLICY_FOLDER: /policy/
      LOG_LEVEL: debug
```

The server generates a new signing key at every start, so tokens from a previous run don't verify. `make client` uses your local AWS credentials.

### Go SDK

The Go SDK in [`sdk/`](sdk/) is its own module (`github.com/woehrl01/aws-auth-jwt/sdk`); the main module uses it through a `replace` directive. Keep it on Go 1.24 and on the oldest dependency versions that work, because importers inherit them as minimums (CI tests it on Go 1.24 and the latest Go). SDK releases are tagged separately and by hand, as `sdk/vX.Y.Z`. These tags don't trigger the image release.

### Other SDKs

The other SDKs live in [`sdks/`](sdks/) and follow [`sdks/SPEC.md`](sdks/SPEC.md). Each has its own toolchain (`bun` in `sdks/js`, `composer` at the repository root for `sdks/php`, `dotnet` in `sdks/dotnet`) and CI job. Releases:

- **npm and NuGet:** push a tag `sdks/js/vX.Y.Z` or `sdks/dotnet/vX.Y.Z`. [`release-sdks.yaml`](.github/workflows/release-sdks.yaml) takes the version from the tag and publishes with trusted publishing. Set up trusted publishing for this repository and workflow on npmjs.com and nuget.org first; NuGet also needs the `NUGET_USER` repository variable.
- **Packagist** only reads a `composer.json` at the repository root, so the PHP package is versioned by the regular `vX.Y.Z` release tags. [`.gitattributes`](.gitattributes) keeps everything but the PHP sources out of its archive; add new top-level files and directories there.

### Server releases

[Release Drafter](.github/release-drafter.yml) keeps a draft release up to date on every push to `main`, with the next version derived from the Conventional Commit titles. To release:

1. Set `appVersion` in [`chart/Chart.yaml`](chart/Chart.yaml) to the draft's tag (and `version` to the same without the `v`), and merge that. The release fails if `appVersion` doesn't match the tag.
2. Publish the draft in the GitHub UI. This creates the `vX.Y.Z` tag.

Publishing runs [`release.yaml`](.github/workflows/release.yaml): it builds and pushes the server and client images (`ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt:vX.Y.Z` and `…/aws-auth-jwt-client:vX.Y.Z`), pushes the chart `X.Y.Z` to `oci://ghcr.io/woehrl01/aws-auth-jwt/charts`, and attaches the Linux client binaries to the published release. Pushing a tag alone no longer releases anything.

## Testing

```bash
make test           # unit tests of the server, CLI and Go SDK
make e2e            # end-to-end tests in a kind cluster
```

### SDK tests

Each SDK is tested with its own toolchain, as in [`test.yaml`](.github/workflows/test.yaml):

| SDK | Directory | Commands |
| --- | --- | --- |
| Go | `sdk/` | `go vet ./...`, `go test -race ./...` (CI: Go 1.24 and the latest Go) |
| JavaScript / TypeScript | `sdks/js/` | `bun install --frozen-lockfile`, `bun run typecheck`, `bun test`, `bun run build` (CI also imports the build on Node.js 20) |
| PHP | repository root | `composer validate --strict`, `composer update`, `composer test` (PHPUnit), `composer analyse` (PHPStan). CI runs PHP 8.1 with `--prefer-lowest` and PHP 8.5 with the latest dependencies. |
| .NET | `sdks/dotnet/` | `dotnet test -c Release`, `dotnet test -c Release -p:LibraryTargetFramework=netstandard2.0`, `dotnet pack -c Release` |

Every SDK must reproduce the signature test vector in [`sdks/SPEC.md`](sdks/SPEC.md#tests).

### End-to-end tests

The end-to-end suite in [`e2e/`](e2e/) installs the chart into a [kind](https://kind.sigs.k8s.io/) cluster, with [floci](https://github.com/floci-io/floci) emulating AWS STS and IAM. The service is not reconfigured for it: the cluster DNS points `sts.amazonaws.com` at a TLS proxy in front of floci. The suite covers:

- logins with IAM roles and users, OPA policies and claims (including `input.audience` and reserved claims the policy cannot override), and rejected, tampered or forged requests, with every token verified against the JWKS parsed by go-jose
- the IAM server ID header binding (`jwt.iamServerId`)
- the cross-cluster Kubernetes login: a second kind cluster with its own service account issuer, trusted by the policy and discovered via its API server (CA via `caFile`), pod-bound tokens, the server's own cluster as an untrusted issuer that is never contacted, rejected API server audiences and long-lived tokens, and AWS logins denied by the precheck without an STS call
- the key lifecycle with two replicas: bootstrap, pre-publishing, activation, the retention window, leader failover and cleanup
- the migration from the last release image (pulled by digest), both with a cert-manager issued key (`helm upgrade` with unchanged values) and with key files mounted via `additionalVolumes`

It needs `docker`, `kind`, `kubectl`, `helm` and the git tags (`git fetch --tags`), from which the legacy chart is taken. A full run takes about 10 minutes.

| Variable            | Effect |
| ------------------- | ------ |
| `E2E_KEEP_CLUSTER`  | `true` keeps the kind cluster after the run. |
| `E2E_REUSE_CLUSTER` | `true` reuses an existing cluster. The test namespaces are deleted first, and the cluster is kept. |
| `E2E_SKIP_BUILD`    | `true` skips rebuilding the server image, which must then exist locally. |
| `E2E_CLUSTER_NAME`  | Name of the kind cluster (default `aws-auth-jwt-e2e`). The Kubernetes login test creates a second cluster `<name>-remote`. |
| `E2E_LEGACY_REF`    | Release the migration test upgrades from (default `v0.10.3`). |

On Ctrl-C, or shortly before the `go test` timeout, the suite prints diagnostics and deletes the cluster it created. In CI, the kind logs are uploaded as an artifact when the job fails.

## Documentation

The user documentation lives in [`docs/`](docs/), linked from the [README](README.md#documentation). Keep the README short and put details on the matching page; when you change behaviour, update the page that describes it.
