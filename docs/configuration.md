# Configuration

The server is configured with environment variables only. The [Helm chart](deployment.md) sets them from its values.

## Server

| Variable                        | Default        | Description |
| ------------------------------- | -------------- | ----------- |
| `ISSUER`                        | `aws-auth-jwt` | Value of the `iss` claim. Set it to the https URL the server is reachable at to enable [OIDC discovery](consuming-tokens.md#oidc-discovery). |
| `PRIVATE_KEY_FILE`              | *(generated)*  | Path to the PEM private key used to sign tokens. See [Key files](#key-files). |
| `PUBLIC_KEY_FILE`               | *(generated)*  | Path to the matching PEM public key or certificate, published via the JWKS. See [Key files](#key-files). |
| `SIGNING_ALGORITHM`             | `RS256`        | Algorithm of newly generated signing keys: `RS256` (RSA-3072) or `ES256` (ECDSA P-256). Existing and imported keys keep the algorithm of their key type. See [Changing the signing algorithm](key-rotation.md#changing-the-signing-algorithm). |
| `TOKEN_EXPIRATION_DURATION`     | `1h`           | Token lifetime as a Go duration (e.g. `15m`, `1h`, `12h`). |
| `TOKEN_EXPIRATION_HOURS`        | -              | Legacy: token lifetime in hours. Ignored when `TOKEN_EXPIRATION_DURATION` is set. |
| `OPA_POLICY_FOLDER`             | -              | Folder with the [policy](policies.md) files. Only its top level is loaded. If unset, the built-in policy denies every login. |
| `OPA_POLICY_FILE`               | -              | Legacy alias for `OPA_POLICY_FOLDER`, which wins if both are set. |
| `ALLOW_PERMISSIVE_POLICY`       | `false`        | `true` lets the server start with a policy that allows any identity, e.g. `allow := true`. For testing only, see [the allow-all check](policies.md#the-allow-all-check). |
| `IAM_SERVER_ID`                 | -              | If set, the signed login request must contain this value in the `X-Vault-AWS-IAM-Server-ID` header. See [Replay protection](aws.md#replay-protection-with-an-iam-server-id). |
| `SHUTDOWN_DELAY`                | `5s`           | On `SIGTERM` (or `SIGINT`), `/readyz` fails immediately and the server keeps serving for this long before it shuts down. See [Graceful shutdown](deployment.md#graceful-shutdown). |
| `METRICS_PORT`                  | `9090`         | Port of the separate listener serving `/metrics`. Must be a port number other than 8081, otherwise the server exits. See [Network](#network). |
| `KUBERNETES_AUTH_ENABLED`       | `false`        | `true` enables the [Kubernetes login](kubernetes.md) at `/v1/auth/kubernetes/login`. The trusted clusters are defined by the policy. |
| `KUBERNETES_AUTH_AUDIENCE`      | `aws-auth-jwt` | The only audience accepted in presented service account tokens. |
| `KUBERNETES_AUTH_MAX_TOKEN_TTL` | `1h`           | Longest accepted lifetime (`exp - iat`) of a presented service account token. |
| `KUBERNETES_AUTH_CA_FILE`       | -              | PEM file with CAs trusted for OIDC discovery of service account issuers, in addition to the system roots. |
| `LOG_LEVEL`                     | `info`         | `debug`, `info`, `warn`, `error`, `fatal` or `panic`. Any other value means `info`. `debug` also enables `print()` output from Rego policies and verbose Kubernetes client logs. |

`ALLOW_PERMISSIVE_POLICY` and `KUBERNETES_AUTH_ENABLED` are only switched on by the exact value `true`.

## Key rotation

These variables configure [key rotation](key-rotation.md). Apart from the duration parsing (see below), they only apply when `KEY_ROTATION_ENABLED` is true, which is the Helm chart's default.

| Variable                          | Default                       | Description |
| --------------------------------- | ----------------------------- | ----------- |
| `KEY_ROTATION_ENABLED`            | `false`                       | Store the signing keys as Kubernetes secrets and rotate them automatically. Accepts `true`, `1`, `t` and the like; anything that isn't a boolean means `false`. `PRIVATE_KEY_FILE` / `PUBLIC_KEY_FILE` are then only an [import source](upgrading.md#migrating-from-a-mounted-secret-eg-cert-manager). |
| `KEY_ROTATION_INTERVAL`           | `720h`                        | How long a key is used for signing before it is replaced. |
| `KEY_ROTATION_PREPUBLISH`         | `24h`                         | How long a new key is published in the JWKS before it signs tokens. Keep your consumers' JWKS cache time below ½ of it. |
| `KEY_ROTATION_RETENTION_GRACE`    | `1h`                          | How long a retired key stays published after the last token signed with it expired. |
| `KEY_ROTATION_SECRET_PREFIX`      | `aws-auth-jwt`                | Name prefix and label value of the key secrets. The chart sets it to the release's full name. |
| `KEY_ROTATION_LEASE_NAME`         | `<prefix>-key-rotation`       | Name of the leader election Lease. |
| `KEY_ROTATION_IMPORT_SECRET`      | -                             | Existing secret whose key pair is imported once as the first key (see [migration](upgrading.md#migrating-from-a-mounted-secret-eg-cert-manager)). |
| `KEY_ROTATION_IMPORT_PRIVATE_KEY` | `tls.key`                     | Data key of the private key in the import secret. |
| `KEY_ROTATION_IMPORT_PUBLIC_KEY`  | `tls.crt`                     | Data key of the public key or certificate in the import secret. |
| `POD_NAMESPACE`                   | *(service account namespace)* | Namespace of the key secrets and the Lease. Set by the chart via the downward API. |
| `POD_NAME`                        | *(hostname)*                  | Identity of this instance in the leader election. Set by the chart via the downward API. |

## Startup validation

The server exits at startup instead of running with a configuration it can't honour:

- **Durations.** All duration variables use Go duration syntax (`90s`, `15m`, `1h30m`). A value that can't be parsed stops the server. This applies to `SHUTDOWN_DELAY`, `KUBERNETES_AUTH_MAX_TOKEN_TTL` and the `KEY_ROTATION_*` durations even if the feature they belong to is disabled.
- **Token lifetime.** `TOKEN_EXPIRATION_DURATION` (or `TOKEN_EXPIRATION_HOURS`) must be positive.
- **`SIGNING_ALGORITHM`** must be `RS256` or `ES256` (exact spelling).
- **`SHUTDOWN_DELAY`** must be `>= 0`.
- **`METRICS_PORT`** must be a port number other than 8081.
- **Kubernetes login** (only if enabled): `KUBERNETES_AUTH_MAX_TOKEN_TTL` must be `> 0`. `KUBERNETES_AUTH_AUDIENCE` must not be empty, must not contain `://` and must not be a default API server audience (`https://kubernetes.default.svc`, `https://kubernetes.default.svc.cluster.local`, `kubernetes`, `api`). `KUBERNETES_AUTH_CA_FILE`, if set, must be readable and contain at least one certificate.
- **Key rotation** (only if enabled): `KEY_ROTATION_INTERVAL` must be positive, `KEY_ROTATION_PREPUBLISH` at least `1h` and smaller than `KEY_ROTATION_INTERVAL`, `KEY_ROTATION_RETENTION_GRACE` `>= 0`. The namespace (`POD_NAMESPACE`, or the service account's namespace file) and the instance identity (`POD_NAME`, or the hostname) must be known, and the server must run inside Kubernetes.
- **Policy.** The policy must compile as Rego v1, and it must not allow any identity unless `ALLOW_PERMISSIVE_POLICY=true` (see [the allow-all check](policies.md#the-allow-all-check)).
- **Key files**, see below.

## Key files

Without key rotation, the server signs with one static key pair:

- If **both** `PRIVATE_KEY_FILE` and `PUBLIC_KEY_FILE` are set, the pair is read from these files. If a file can't be read, isn't a PEM RSA or ECDSA P-256 key, or the keys don't belong together, the server exits. A generated key is never used as a fallback.
- If **either** of them is unset, a fresh key pair of `SIGNING_ALGORITHM` (RSA-3072 or P-256) is generated at every start, and a variable that is set is ignored with a warning. This is meant for trying things out: every restart invalidates all issued tokens, and every replica has its own key (see [Static keys](key-rotation.md#static-keys)).

`PUBLIC_KEY_FILE` may hold a bare `PUBLIC KEY` or an X.509 certificate chain whose first certificate holds the key (e.g. a cert-manager `tls.crt`); a chain is published as `x5c` in the JWKS. The key id (`kid`) is derived from the public key file's content. The algorithm follows the key: RSA keys sign with `RS256`, P-256 keys with `ES256`; `SIGNING_ALGORITHM` doesn't apply to key files. RSA keys below 3072 bits keep working but log a warning at startup: NIST deprecates them after 2030.

## Network

The server listens on **port 8081** with **plain HTTP**. The port can't be changed and there is no TLS option, so terminate TLS in front of it (ingress controller, load balancer or service mesh); see [TLS](deployment.md#tls-and-ingress). All endpoints share the port, except `/metrics`.

`/metrics` has its own listener on `METRICS_PORT` (default `9090`, must differ from 8081), so exposing the login and discovery endpoints doesn't expose the metrics, which name the trusted cluster issuers and the issued audiences.

The HTTP server uses a read header timeout of 5s, a read timeout of 15s, a write timeout of 30s and an idle timeout of 60s. Login request bodies are limited to 1 MiB.
