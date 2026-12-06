# Deployment

The server is a single static binary in a `scratch` image, `ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt:<tag>` (`amd64` and `arm64`), tagged with the release version (e.g. `v1.0.0`). It runs as uid/gid `65532`. It is stateless, apart from the [signing keys](key-rotation.md).

## Helm chart

Each release publishes the chart as an OCI artifact, `oci://ghcr.io/woehrl01/aws-auth-jwt/charts/aws-auth-jwt` (Helm 3.8 or newer). Its version is the release version without the `v` (chart `1.0.0` runs image `v1.0.0`); the source is in [`chart/`](../chart/). Install it into a **dedicated namespace** (the key rotation Role covers every secret in its namespace, see [Permissions](key-rotation.md#permissions-and-namespace)), with your policy:

```bash
cat > values.yaml <<'EOF'
jwt:
  issuer: https://auth.example.com
opa:
  policyInline: |
    package awsauthjwt.authz

    default allow := false

    allow if {
        input.auth_method == "aws"
        input.sts.account_id == "123456789012"
        input.audience == "my-api"
    }
EOF

helm install aws-auth-jwt oci://ghcr.io/woehrl01/aws-auth-jwt/charts/aws-auth-jwt \
  --version 1.0.0 --namespace aws-auth-jwt --create-namespace -f values.yaml
```

That's all you need for signing keys: the chart enables [key rotation](key-rotation.md), so keys are created, rotated and cleaned up automatically. No cert-manager and no mounted secret.

The image tag defaults to the chart's `appVersion`, the matching release; override it with `image.tag`. To install from a checkout instead, use `./chart` at a release tag: on `main`, `appVersion` may already name the next release, whose image does not exist yet.

### Policy

The chart's default policy (`opa.policyInline` in [`values.yaml`](../chart/values.yaml)) denies every login, so you always have to provide your own (see [Policies](policies.md)). It is stored in a ConfigMap and mounted at `/policy/policy.rego`; `opa.additionalFiles` (file name → content) adds further files to the same folder. The pods restart when the policy changes, because a checksum of the ConfigMap is part of the pod template.

A policy that allows any identity makes the server exit at startup unless `opa.allowPermissivePolicy: true` (see [the allow-all check](policies.md#the-allow-all-check)).

### Values

The most important values; [`values.yaml`](../chart/values.yaml) documents all of them.

| Value | Default | Environment variable / effect |
| --- | --- | --- |
| `jwt.issuer` | `aws-auth-jwt` | `ISSUER`. Use the https URL the server is reachable at to enable [OIDC discovery](consuming-tokens.md#oidc-discovery). |
| `jwt.iamServerId` | `""` | `IAM_SERVER_ID`, see [Replay protection](aws.md#replay-protection-with-an-iam-server-id). |
| `jwt.signingAlgorithm` | `RS256` | `SIGNING_ALGORITHM`: `RS256` or `ES256` for newly generated keys, see [Changing the signing algorithm](key-rotation.md#changing-the-signing-algorithm). |
| `jwt.tokenExpirationDuration` | `1h` | `TOKEN_EXPIRATION_DURATION`, see [Token lifetime](#token-lifetime). |
| `jwt.tokenExpirationHours` | unset | `TOKEN_EXPIRATION_HOURS` (deprecated). |
| `jwt.privateKeyFile`, `jwt.publicKeyFile` | `""` | `PRIVATE_KEY_FILE` / `PUBLIC_KEY_FILE`. Deprecated: only used with `keyRotation.enabled=false`, or to derive the import of a [migrated key](upgrading.md#migrating-from-a-mounted-secret-eg-cert-manager). |
| `opa.policyInline`, `opa.additionalFiles` | deny all | The policy, mounted at `/policy/` (`OPA_POLICY_FOLDER`). |
| `opa.allowPermissivePolicy` | `false` | `ALLOW_PERMISSIVE_POLICY`. |
| `keyRotation.enabled` | `true` | `KEY_ROTATION_ENABLED`, plus `interval`, `prePublish`, `retentionGrace`, `importSecret`, `importPrivateKey`, `importPublicKey`. See [Key rotation](key-rotation.md). |
| `kubernetesAuth.enabled` | `false` | `KUBERNETES_AUTH_ENABLED`, plus `audience`, `maxTokenTTL`, `caFile`. See [Kubernetes workloads](kubernetes.md). |
| `logLevel` | `info` | `LOG_LEVEL`. |
| `shutdownDelay`, `terminationGracePeriodSeconds` | `5s`, `30` | See [Graceful shutdown](#graceful-shutdown). |
| `rbac.create` | `true` | Role and RoleBinding for the key secrets and the Lease. |
| `pdb.enabled` | `false` | PodDisruptionBudget, `maxUnavailable: 1` by default. |
| `autoscaling.enabled` | `false` | HorizontalPodAutoscaler. A CPU (memory) target needs `resources.requests.cpu` (`memory`). |
| `env` | `{}` | Additional environment variables, see below. |
| `additionalVolumes`, `additionalVolumeMounts` | `[]` | E.g. for `kubernetesAuth.caFile` or key files. Files must be readable by uid/gid `65532`. |
| `certificateSecretName` | `""` | Deprecated: with key rotation, imported once as the first key; without, mounted at `/certs`. |

### Environment passthrough

`env` is a map of environment variable names to values, added to the container after the variables the chart sets:

```yaml
env:
  KUBERNETES_AUTH_CA_FILE: /etc/aws-auth-jwt/ca.crt
```

Use it for [server settings](configuration.md) the chart has no value for. For settings it does have a value for, use that value: an `env` entry with the same name results in a duplicate variable in the pod spec.

### Token lifetime

The server prefers `TOKEN_EXPIRATION_DURATION` over the legacy `TOKEN_EXPIRATION_HOURS`. The chart is the other way round: if `jwt.tokenExpirationHours` is set, it renders only `TOKEN_EXPIRATION_HOURS` and ignores `jwt.tokenExpirationDuration` (default `1h`). Leave `jwt.tokenExpirationHours` unset and use `jwt.tokenExpirationDuration`.

## TLS and ingress

The server only speaks plain HTTP on port 8081 (see [Network](configuration.md#network)), and the chart creates a `ClusterIP` Service on port 8081 but **no Ingress**. Expose it with your own Ingress, Gateway API route or load balancer that terminates TLS. Serve the login endpoints over TLS only: a signed login request and a projected service account token can be replayed by whoever reads them.

A forged AWS request that passes the `precheck` still reaches STS, so consider rate limiting `/v1/auth/*` at the ingress.

Consumers that verify tokens need `/.well-known/jwks.json` (and `/.well-known/openid-configuration` for OIDC discovery). Cloud federation (AWS IAM, GCP, Azure) fetches them from the internet, so in that case those two paths must be publicly reachable at the `ISSUER` URL. `/metrics` is served on its own port (`metrics.port`, default `9090`) and only reachable through the separate ClusterIP Service `<fullname>-metrics`, so exposing the main Service doesn't expose it.

## Observability

### Metrics

`GET /metrics` serves Prometheus metrics on port `9090` (`METRICS_PORT`; chart: `metrics.port`), not on the service port. The chart creates the ClusterIP Service `<fullname>-metrics` with the port `metrics` (disable with `metrics.service.enabled=false`). Point your scrape configuration at that Service or at the pods' `metrics` port, or, with the Prometheus Operator, set `metrics.serviceMonitor.enabled=true` to create a ServiceMonitor for it. Put the labels your Prometheus selects ServiceMonitors by into `metrics.serviceMonitor.labels` (e.g. `release: kube-prometheus-stack`); `interval`, `scrapeTimeout`, `relabelings` and `metricRelabelings` are passed through.

| Metric                                            | Type      | Description |
| ------------------------------------------------- | --------- | ----------- |
| `aws_auth_jwt_login_requests_total`               | counter   | All login attempts. |
| `aws_auth_jwt_successful_login_total`             | counter   | Tokens issued, labelled `role` with the token's audience. After 50 distinct values, further ones are counted as `_other`. |
| `aws_auth_jwt_failed_login_total`                 | counter   | Rejected logins. |
| `aws_auth_jwt_jwks_total`                         | counter   | JWKS requests. |
| `aws_auth_jwt_policy_evaluation_duration_seconds` | histogram | OPA policy evaluation latency. |
| `aws_auth_jwt_sts_backend_duration_seconds`       | histogram | Latency of the upstream STS call. |
| `aws_auth_jwt_signing_keys`                       | gauge     | Signing keys currently published in the JWKS. |
| `aws_auth_jwt_signing_keys_created_total`         | counter   | Signing keys created by this instance. |
| `aws_auth_jwt_signing_keys_deleted_total`         | counter   | Retired signing keys deleted by this instance. |
| `aws_auth_jwt_key_rotation_leader`                | gauge     | `1` if this instance manages the signing keys. |
| `aws_auth_jwt_precheck_denied_total`              | counter   | Logins denied by the policy's `precheck`, before any STS or discovery call, labelled `method` (`aws` / `kubernetes`). |
| `aws_auth_jwt_kubernetes_jwks_refresh_total`      | counter   | JWKS refreshes of Kubernetes service account issuers, labelled `issuer` (at most 50 distinct values, then `_other`) and `result` (`success` / `error`). |
| `aws_auth_jwt_signing_keys_cache_age_seconds`     | gauge     | Seconds since the key cache was last confirmed against the API server. Alert well before `prePublish / 4`. |

### Health checks

- `GET /healthz` is the liveness probe. It succeeds while the process serves requests.
- `GET /readyz` is the readiness probe: the pod can serve a correct JWKS. It fails while no key is available, while the key cache is [stale](key-rotation.md#how-replicas-stay-consistent) for more than `prePublish / 2`, and during the shutdown delay.

The chart wires both into the pod's probes.

### Logs

Logs go to stdout in logfmt. Failed logins are logged at `warn` with the client IP and the reason; successful ones at `info` with `sub`, `aud` and the login method. The signed STS request and the service account token are redacted, also at `debug`.

## Graceful shutdown

On `SIGTERM`, the server:

1. fails `/readyz` right away and keeps serving for `SHUTDOWN_DELAY` (chart: `shutdownDelay`, default `5s`), so load balancers stop sending traffic first,
2. stops accepting connections and waits up to 10s for in-flight requests,
3. stops key management and, as leader, releases the key rotation Lease (waiting up to 10s), so another replica takes over right away.

`terminationGracePeriodSeconds` (default `30`) must be greater than `shutdownDelay` + 10s, otherwise the chart refuses to render.

## Security context

The chart runs the pod as non-root (uid/gid `65532`, `fsGroup: 65532`) with a read-only root filesystem, no capabilities, no privilege escalation and the `RuntimeDefault` seccomp profile. The service account token is only mounted when key rotation is enabled, as the server only uses the Kubernetes API for that.
