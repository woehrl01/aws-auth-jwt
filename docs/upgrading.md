# Upgrading

## Upgrading to 1.1.0

Check your consumers for `azp`, and your policies for `client_id` and `jti` claims:

- **`azp` is no longer issued.** It held the audience, which isn't what `azp` means (in OIDC, the party the token was issued to). Consumers that read or check `azp` must use `aud` instead.
- **New claims `jti` and `client_id`** (equal to `sub`), and the header `"typ": "at+jwt"`, following [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068). Policies can no longer set `jti` or `client_id`: such a claim is skipped and a warning is logged. Consumers that require `"typ": "JWT"` must accept `at+jwt`; the SDKs and the libraries in [Consuming tokens](consuming-tokens.md#verifying) don't check `typ`.
- **New: [Scopes](policies.md#scopes)** shows how a policy issues a standard `scope` claim.

Apart from that, no changes are needed:

- **Existing keys keep working.** This includes keys imported from versions before 1.0.0 (cert-manager secrets, key files) and the managed keys of 1.0.x. They keep their key id and keep signing with `RS256`, and the JWKS and discovery document are unchanged.
- **New RSA keys have 3072 bits** instead of 2048. Consumers see no difference: the algorithm is still `RS256`. Managed keys switch to 3072 bits at the next rotation.
- **Static or imported RSA keys below 3072 bits log a warning** at startup. They keep working. Replace them before 2030, when NIST deprecates them.
- **New: `SIGNING_ALGORITHM`** (chart: `jwt.signingAlgorithm`) can switch newly generated keys to `ES256`. Read [Changing the signing algorithm](key-rotation.md#changing-the-signing-algorithm) before you use it: finish this upgrade first, and update your consumers if they only accept `RS256`.

## Upgrading to 1.0.0

This release contains breaking changes:

- **The default policy denies every login.** Previously `opa.policyInline` allowed every authenticated AWS identity to get a token for any audience. If you didn't set `opa.policyInline`, all logins now fail with `401` until you add a policy. The server's built-in policy (no `OPA_POLICY_FOLDER`) denies too.
- **Policies compile as Rego v1** (OPA 1.x). Rules need `if` (and multi-value rules `contains`); a policy written in the old syntax fails to compile and the server exits at startup. See [Rego v1](policies.md#rego-v1).
- **Allow-all policies stop the server.** A policy that allows any identity, such as the old chart default `default allow := true`, makes the server exit at startup unless `opa.allowPermissivePolicy` (`ALLOW_PERMISSIVE_POLICY`) is set. This includes policies that only check the audience (e.g. `allow if input.audience == "my-api"`), the role name (e.g. `allow if endswith(input.sts.arn, ":role/deploy")`) or the namespace and service account, without restricting the AWS account or the cluster. See [the allow-all check](policies.md#the-allow-all-check).
- **`/metrics` moved to its own port**, `9090` (`METRICS_PORT`; chart: `metrics.port`, Service `<fullname>-metrics`). Scrape configurations pointing at port 8081 have to be updated; `/healthz` and `/readyz` stay on 8081.
- **Chart `env:` entries replace the chart's own variables** of the same name instead of being added a second time. `METRICS_PORT` can't be set there; use `metrics.port`, which the container port and the metrics Service follow.
- **Audience and role must agree.** A login that sets both `audience` and `role` to different values is rejected with `400`. Policies should check `input.audience` (the token's `aud`) instead of `input.requested.role`.
- **The pod runs as non-root** (uid/gid `65532`) with a read-only root filesystem, no capabilities and the `RuntimeDefault` seccomp profile. Files mounted via `additionalVolumes` must be readable by that user or group (`fsGroup: 65532` covers secrets and configmaps). The service account token is no longer mounted when `keyRotation.enabled=false`.
- **`serviceAccount.create=false` requires `serviceAccount.name`** when key rotation and `rbac.create` are enabled. The chart no longer binds the Role to the `default` ServiceAccount.
- **PodDisruptionBudget:** defaults to `maxUnavailable: 1` (was `minAvailable: 1`) and sets `unhealthyPodEvictionPolicy: AlwaysAllow`. A budget that blocks every voluntary eviction at the lowest replica count (`replicaCount`, or `autoscaling.minReplicas`) now fails the render: `pdb.minAvailable` at or above that count (percentages rounded up, as Kubernetes does), or `pdb.maxUnavailable` of `0` / `0%`.
- **`jwt.tokenExpirationHours`** now takes effect when set; before, the default `jwt.tokenExpirationDuration: 1h` always overrode it. See [Token lifetime](deployment.md#token-lifetime).
- **`terminationGracePeriodSeconds`** must be greater than `shutdownDelay` + 10s (defaults: `30` and `5s`).
- The config checksum moved to the pod template, so the pods restart once on upgrade, and from then on whenever the policy changes.
- **Signing keys are rotated automatically** (`keyRotation.enabled: true`). A key from `certificateSecretName` is imported once, see below.

## Migrating from a mounted secret (e.g. cert-manager)

Earlier versions mounted a secret configured via `certificateSecretName`, typically one issued by cert-manager. Upgrading needs no changes to your values, apart from the [1.0.0 breaking changes](#upgrading-to-100):

- On first start, the existing key pair is imported **byte for byte** as the first managed key. The key id stays the same, so tokens issued before the upgrade stay valid, and old and new pods sign with the same key during the rolling update.
- The chart imports from `certificateSecretName` if `jwt.privateKeyFile` and `jwt.publicKeyFile` point into its `/certs` mount, using their file names as data keys. Key files from `additionalVolumes` stay mounted and are imported from there. To configure it explicitly, use `keyRotation.importSecret`, `keyRotation.importPrivateKey` and `keyRotation.importPublicKey`. Outside of the chart, set `KEY_ROTATION_IMPORT_SECRET`, or keep `PRIVATE_KEY_FILE` / `PUBLIC_KEY_FILE`.
- The import happens **once**. It is recorded on the leader election Lease (annotation `aws-auth-jwt.woehrl01.github.io/legacy-key-imported`), and it is also skipped while the namespace has any managed key secret (of any release). In both cases a fresh key is generated instead and a warning is logged, so a stale secret is never imported again, even if all managed key secrets are lost later. The kid of the imported key is logged at `info`. Afterwards the imported key is rotated like any other, and the original secret is never modified or deleted.
- If a configured import source is missing, unreadable or invalid, no key is generated. The error is logged and the import retried, so you never silently end up with a different key. To start with a fresh key instead, remove the import configuration.

Before and after the upgrade:

- **Restart the old pods after the last cert-manager renewal, before upgrading.** Old versions read the key files only at startup, so after a renewal the running pods still sign with the previous key while the secret already holds the new one. The upgrade imports what is in the secret, and the kid would change: tokens signed by the old pods during the rollout would not verify.
- **Remove `certificateSecretName`** (and `keyRotation.importSecret`) from your values once a `<fullname>-signing-key-*` secret exists. Then you can delete the cert-manager `Certificate` and its secret.
- Use a **dedicated namespace**: the Role covers all secrets in the namespace, and the import guard looks at every managed key secret in it.

To keep the old behaviour (mounted secret, no rotation), set `keyRotation.enabled=false`.
