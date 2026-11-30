# Security model

What the server trusts, what it protects against, and what you have to configure.

## Trust boundaries

| Party | Trusted for | Not trusted for |
| --- | --- | --- |
| **AWS STS** | Verifying a signed AWS request and naming the caller. | - |
| **Issuers of trusted clusters** | The keys that sign their service account tokens. Only issuers your `precheck` lists are contacted. | Anything else; a cluster is only trusted as far as the policy says. |
| **Clients** | Nothing. Everything a client claims (audience, requested claims, the access key id's account, a token's issuer) is checked or treated as untrusted. | - |
| **The policy** | Deciding who gets a token for which audience and with which claims. | - |
| **Consumers** | Verifying signature, `iss`, `aud` and `exp` themselves (see [Consuming tokens](consuming-tokens.md#verifying)). | - |
| **The Kubernetes API of the server's own cluster** | Storing the signing keys (with key rotation). Anyone who can read secrets in its namespace can sign tokens. | - |

## What the server does for you

- **Deny by default.** Without a policy, no tokens are issued.
- **No accidental allow-all.** A policy that allows synthetic identities nobody has configured stops the server at startup, unless `ALLOW_PERMISSIVE_POLICY=true`. The check has limits, see [the allow-all check](policies.md#the-allow-all-check).
- **Audience binding.** The token's `aud` is always the audience the policy saw as `input.audience`; `audience` and `role` can't disagree.
- **Precheck before outbound calls.** [`precheck`](policies.md#precheck) runs before STS is called or a service account issuer is contacted, so requests for unknown audiences or from untrusted clusters cause no outbound traffic. Kubernetes logins are denied without a `precheck` rule.
- **STS only.** Signed requests are only ever sent to `https://sts.amazonaws.com`, and only `GetCallerIdentity` is accepted (see [AWS identities](aws.md#supported-sts-endpoint)).
- **Limited replay window.** Presigned `GET` logins with `X-Amz-Expires` are rejected, so a captured request is valid for about 15 minutes at most.
- **Kubernetes tokens are audience-bound.** Only service account tokens whose sole audience is the configured one, with a lifetime of at most `maxTokenTTL`, are accepted; API server audiences are refused at startup (see [Kubernetes workloads](kubernetes.md#the-token-is-not-the-pods-api-credential)).
- **Safe key discovery.** Discovery of service account issuers uses https only, never connects to loopback, link-local (e.g. the cloud metadata endpoint), multicast or unspecified addresses, and is size and rate limited (see [Issuer discovery](kubernetes.md#issuer-discovery)).
- **Request limits.** Login bodies are limited to 1 MiB, the HTTP server enforces read, write and idle timeouts, and the STS round trip and issuer key fetches are bounded to 10 seconds.
- **No credentials in logs.** The signed STS request and the service account token are redacted from logs, also at `debug`, and never passed to the policy.
- **Hardened container.** The image runs as non-root (`65532`) from `scratch`, and the chart defaults to a read-only root filesystem, no capabilities and the `RuntimeDefault` seccomp profile.

## What you need to configure

- **Restrict `allow`** to your AWS accounts (`input.sts.account_id`) or trusted issuers (`input.kubernetes.issuer`), check `input.auth_method` once the Kubernetes login is enabled, and check audiences via `input.audience`. Don't rely on `precheck` for authorization: it only sees unverified data.
- **Bind AWS logins to this server** with `IAM_SERVER_ID` (chart: `jwt.iamServerId`). Without it, a signed request made for another service that accepts the same login format can be replayed here, and vice versa (see [Replay protection](aws.md#replay-protection-with-an-iam-server-id)).
- **Use a unique Kubernetes audience per installation** (`KUBERNETES_AUTH_AUDIENCE`, chart: `kubernetesAuth.audience`), e.g. `aws-auth-jwt-prod`. Every installation defaults to `aws-auth-jwt`, so if two of them trust the same cluster, a service account token sent to one can be replayed to the other (see [Use a unique audience](kubernetes.md#use-a-unique-audience-per-installation)).
- **Terminate TLS** in front of the server, which only speaks plain HTTP, and rate limit the login endpoints if forged requests reaching STS matter to you (see [TLS and ingress](deployment.md#tls-and-ingress)). `/metrics` is served on its own port (`METRICS_PORT`, default `9090`); don't expose that one.
- **Use a dedicated namespace** with key rotation: the service account can read and write every secret in its namespace, because Kubernetes RBAC can't narrow that down by label (see [Permissions](key-rotation.md#permissions-and-namespace)).
- **Treat pass-through claims as untrusted** in consumers (see [Pass-through claims](consuming-tokens.md#pass-through-claims)).
- **Keep token lifetimes short.** Tokens can't be revoked; they are valid until `exp`.
