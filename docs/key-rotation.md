# Signing keys and key rotation

Tokens are signed with the algorithm of the signing key: `RS256` for RSA keys (the default, 3072 bits for generated keys) or `ES256` for ECDSA P-256 keys. The server has two ways of getting its signing keys:

| Mode | Enabled by | Keys | For |
| --- | --- | --- | --- |
| **Key rotation** | `KEY_ROTATION_ENABLED=true` (Helm chart default) | Stored as Kubernetes secrets, created, rotated and deleted automatically, shared by all replicas. | Production on Kubernetes. |
| **Static keys** | `KEY_ROTATION_ENABLED` unset or `false` (server default) | Read from `PRIVATE_KEY_FILE` / `PUBLIC_KEY_FILE`, or generated at startup. | Local use, or outside Kubernetes with keys you manage yourself. |

## Static keys

With both `PRIVATE_KEY_FILE` and `PUBLIC_KEY_FILE` set, the server signs with that key pair for its whole lifetime and publishes only its public key. Changing the key means replacing the files and restarting; the files are read once at startup. Rotating without breaking tokens is up to you: tokens signed with the old key fail verification as soon as no replica publishes it any more.

If either variable is unset, a key pair is **generated at every start** (see [Key files](configuration.md#key-files)). That is fine for trying things out, but:

- a restart invalidates every token issued before it, and
- every replica generates its own key and publishes only that one, so with more than one replica, consumers fetching the JWKS through a load balancer reject tokens signed by another replica.

In the Helm chart, static keys are used with `keyRotation.enabled=false`; mount the key files via `certificateSecretName` (at `/certs`) or `additionalVolumes`, and set `jwt.privateKeyFile` / `jwt.publicKeyFile`.

## Key rotation

The signing keys are managed by the service itself. Each key is stored as a Kubernetes Secret named `<prefix>-signing-key-<activation time as Unix seconds>` and labelled `aws-auth-jwt.woehrl01.github.io/key-set=<prefix>`, where the prefix is `KEY_ROTATION_SECRET_PREFIX`, which the chart sets to the release's full name. Nothing is mounted into the pod: every replica watches the key secrets through an informer, so key changes take effect without a restart. Key rotation requires the server to run inside Kubernetes.

One replica, elected via the Lease `<fullname>-key-rotation`, manages the lifecycle:

1. **Bootstrap.** If no key exists, a key is created and used right away.
2. **Rotation.** `keyRotation.prePublish` (default `24h`) before a key has been signing for `keyRotation.interval` (default `720h`), a new key is created. It shows up in `/.well-known/jwks.json` immediately but only starts signing tokens once its activation time is reached, so consumers that cache the JWKS already know it. All replicas switch at the same moment.
3. **Cleanup.** A retired key's Secret is deleted once no token signed with it can still be valid: the longest token lifetime used with that key plus `keyRotation.retentionGrace` (default `1h`) after its successor became active. Every pod records its token lifetime on the current key (annotation `max-token-ttl`, which only ever grows), so shortening `jwt.tokenExpirationDuration` never deletes a key that older, longer-lived tokens still need.

Any replica can sign, so losing the leader only delays the next rotation step. On shutdown the leader releases the Lease, so another replica takes over right away instead of waiting for it to expire. A new leader first confirms its key cache against the API server, so it doesn't create a duplicate of a key the previous leader created just before it stepped down.

The settings are described in [Configuration](configuration.md#key-rotation); the chart sets them from `keyRotation.*`.

### How replicas stay consistent

No pod ever signs with a key that another pod's JWKS doesn't contain:

- **Pre-publishing.** A new key is in every pod's JWKS for `prePublish` (at least `1h`) before any pod signs with it. Activation is based on the key's `active-at` time, so a pod that heard about the key late still switches at the same moment as the others. A pod that is late in the other direction keeps signing with the previous key, which stays published everywhere until its tokens have expired.
- **Stale cache protection.** A broken watch looks exactly like a quiet one, so every pod lists the key secrets from the API server once a minute and compares them with its informer cache. If a pod hasn't been able to confirm its cache for longer than `prePublish / 4` (6h by default), it stops signing (logins get `503`). After `prePublish / 2` (12h by default) it also fails `/readyz`, which takes it out of the Service until it recovers. Until then it keeps serving the JWKS, so consumers can still verify tokens. The leader also stops creating or deleting keys while its cache is stale. The threshold is deliberately generous: during a control plane outage no keys can change anyway, so a short outage doesn't affect logins.

Because a ready pod may serve a JWKS that lags by up to `prePublish / 2`, consumers should cache the JWKS for less than `½ × prePublish` (12h by default). See [Consuming tokens](consuming-tokens.md#caching-the-jwks).

`aws_auth_jwt_signing_keys_cache_age_seconds` shows how long ago a pod last confirmed its cache; alert well before `prePublish / 4`. Other key metrics are listed under [Observability](deployment.md#observability).

### Permissions and namespace

The chart creates the required permissions (`rbac.create`): `secrets` get/list/watch/create/update/delete, `leases` create, and get/update on the Lease `<fullname>-key-rotation` only. Kubernetes RBAC can't restrict access by label, so the secret permissions cover **every** secret in the namespace. **Install the chart into a dedicated namespace** that holds nothing else. With `serviceAccount.create=false`, `serviceAccount.name` must be set; the chart refuses to bind the Role to the namespace's `default` ServiceAccount.

Key secrets are not removed by `helm uninstall`; delete them via the label above if needed.

### Changing the signing algorithm

`SIGNING_ALGORITHM` (chart: `jwt.signingAlgorithm`, `RS256` or `ES256`) only decides the type of **newly generated** keys. The algorithm of every key follows from its type, so existing keys keep signing as before. After a change, the next rotation creates a key of the new type. Like every new key it is pre-published for `prePublish` before it signs, and the old key stays published until its tokens have expired. The JWKS holds keys of both types in between.

1. **Make sure every consumer accepts the new algorithm** before the new key becomes active (see [Verifying](consuming-tokens.md#verifying)). A consumer that only accepts `RS256` rejects every token from then on. Consumers that take the accepted algorithms from the discovery document (e.g. go-oidc without `SupportedSigningAlgs`) usually read it once at startup: configure the algorithms explicitly, or restart them after the change and before the new key becomes active.
2. **Upgrade every replica** to a version that supports the algorithm (1.1.0 or later for `ES256`) and finish the rollout first.
3. **Change the setting.**

Don't roll back to 1.0.x once an `ES256` key exists. 1.0.x can't read EC keys: it ignores them with a warning, doesn't publish them in its JWKS and keeps signing with RSA keys. ES256 tokens issued before the rollback then fail for every consumer that fetched the JWKS from a 1.0.x pod, and 1.0.x never deletes the EC key secrets. The same happens intermittently while 1.0.x and newer pods run side by side, which is why the rollout must be finished first. Switching the setting back to `RS256` is safe: the ES256 key keeps signing until the next rotation, and the discovery document lists `ES256` as long as such a key is published.

With static keys, the algorithm follows the key files and `SIGNING_ALGORITHM` only applies to keys generated at startup.

### Importing an existing key

A key pair from an existing secret (e.g. one issued by cert-manager for earlier chart versions) or from `PRIVATE_KEY_FILE` / `PUBLIC_KEY_FILE` can be imported once as the first managed key, keeping its key id. See [Migrating from a mounted secret](upgrading.md#migrating-from-a-mounted-secret-eg-cert-manager).
