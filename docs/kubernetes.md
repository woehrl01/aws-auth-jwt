# Kubernetes workloads (cross-cluster)

Pods of any Kubernetes cluster, not only EKS and not only the one the server runs in, can get a token with their **service account**. The pod sends a projected service account token. Which clusters are trusted is decided by the **policy**, just like AWS accounts: the `precheck` rule lists the trusted service account issuers, and only for those does the server fetch the public keys (JWKS) via OIDC discovery. It verifies the token **offline** against them, then runs `allow` and signs the same kind of JWT. Consumers keep trusting one issuer and one JWKS for AWS and Kubernetes workloads alike, and the trusted clusters live in a single place: the policy.

```mermaid
sequenceDiagram
    autonumber
    participant P as Pod in cluster "prod-eu"
    participant A as AWS Auth JWT (any cluster)
    participant I as Issuer of prod-eu<br/>(OIDC discovery)
    participant R as Your service

    P->>P: kubelet mounts a projected token<br/>with aud=aws-auth-jwt, rotated automatically
    P->>A: POST /v1/auth/kubernetes/login {"jwt": "...", "role": "payments-api"}
    A->>A: policy precheck: is the token's iss trusted?
    A->>I: discovery + JWKS (only if trusted, cached)
    A->>A: verify signature, aud, exp, lifetime
    A->>A: policy allow (verified namespace, service account, ...)
    A-->>P: RS256-signed JWT
    P->>R: Authorization: Bearer <JWT>
```

## Setup

1. Enable the login: `kubernetesAuth.enabled: true` in the Helm values (`KUBERNETES_AUTH_ENABLED=true`).
2. Trust the clusters in the policy: a `precheck` rule listing their issuers and `allow` rules for their service accounts. Without a `precheck` rule, every Kubernetes login is denied. See [Kubernetes policies](policies.md#kubernetes-policies).
3. Give the workloads a projected service account token for the server's audience (below), and log in with it.

Once the Kubernetes login is enabled, one policy decides about both login methods: check `input.auth_method` in every `allow` rule.

### The token is not the pod's API credential

The pod does **not** send the token it uses to talk to the Kubernetes API. It requests a separate projected token whose **only** audience is `aws-auth-jwt` (`kubernetesAuth.audience`, `KUBERNETES_AUTH_AUDIENCE`). API servers reject tokens that aren't issued for their own audience, so this token has no permissions on any cluster. The server only accepts tokens whose `aud` is **exactly** the configured audience, so a token that would also work against an API server is rejected, as are tokens with a lifetime (`exp - iat`) above `kubernetesAuth.maxTokenTTL` (default `1h`).

```yaml
# in the workload's pod spec
spec:
  serviceAccountName: payments-api
  containers:
    - name: app
      volumeMounts:
        - name: aws-auth-jwt-token
          mountPath: /var/run/secrets/aws-auth-jwt
          readOnly: true
  volumes:
    - name: aws-auth-jwt-token
      projected:
        sources:
          - serviceAccountToken:
              audience: aws-auth-jwt  # must match kubernetesAuth.audience
              expirationSeconds: 600  # minimum 600, must not exceed maxTokenTTL
              path: token
```

### Use a unique audience per installation

Every installation defaults to the audience `aws-auth-jwt`. If two installations (e.g. staging and prod) trust the same cluster, a service account token sent to one can be replayed to the other. Give each installation its own audience, e.g. `aws-auth-jwt-prod`, with `kubernetesAuth.audience` (`KUBERNETES_AUTH_AUDIENCE`), and use it in the workloads' projected tokens. This is the Kubernetes counterpart of the [IAM server ID](aws.md#replay-protection-with-an-iam-server-id).

URL-shaped audiences (containing `://`) and default API server audiences are rejected at startup, because clusters often accept their issuer URL as an API server audience; such a token could be used against the cluster's API.

### Logging in

With the token mounted, log in with the [Go SDK](../sdk/README.md#kubernetes-pods) (`awsjwt.WithKubernetesTokenFile(awsjwt.DefaultKubernetesTokenFile)`), the [CLI](clients.md#cli) (`--kubernetes-token-file /var/run/secrets/aws-auth-jwt/token`), or any HTTP client (see [the API reference](api.md#kubernetes-login)). The JavaScript/TypeScript, PHP and .NET SDKs don't support the Kubernetes login yet. Read the token file on every login: the kubelet rotates it.

## Finding a cluster's issuer

A cluster is identified by its **service account issuer**, the `iss` of its tokens:

- EKS: `aws eks describe-cluster --name <cluster> --query cluster.identity.oidc.issuer` (the discovery endpoint is public, also for clusters with a private API endpoint)
- GKE: `https://container.googleapis.com/v1/projects/<project>/locations/<location>/clusters/<cluster>`
- AKS: the cluster's OIDC issuer URL (`--enable-oidc-issuer`)
- any cluster: `kubectl get --raw /.well-known/openid-configuration`

Issuers must be https URLs without query or fragment, at most 512 characters long.

**Every trusted cluster needs a unique issuer.** kubeadm, kind and many self-managed clusters default to `https://kubernetes.default.svc.cluster.local`. Tokens of two such clusters can't be told apart, so don't trust that issuer if more than one cluster has it. Give self-managed clusters a unique `--service-account-issuer` (the API server keeps accepting tokens of the previous issuer if you list both) and set `--service-account-jwks-uri` to a URL reachable by the server. Managed clusters (EKS, GKE, AKS) already have unique issuers.

A self-managed API server serving its own discovery documents needs anonymous access to them: `kubectl create clusterrolebinding oidc-reviewer --clusterrole=system:service-account-issuer-discovery --group=system:unauthenticated`. Its CA (e.g. `certificate-authority-data` of a kubeconfig, or the `kube-root-ca.crt` ConfigMap for the cluster the server runs in) goes into `kubernetesAuth.caFile` (`KUBERNETES_AUTH_CA_FILE`), mounted via `additionalVolumes`.

## Issuer discovery

- Keys are discovered via `<issuer>/.well-known/openid-configuration` and its `jwks_uri`, over HTTPS only. The discovery document must name the same issuer. Redirects are followed only to https URLs, at most 3. `KUBERNETES_AUTH_CA_FILE` adds CAs to the system roots.
- Fetched keys are cached for an hour. A token with an unknown key id refreshes them, at most every 10 seconds per issuer. If a refresh fails, the previous keys keep being used. If an issuer's keys were never fetched, its logins get `503`.
- The server never connects to loopback, link-local (e.g. `169.254.169.254`), multicast or unspecified addresses, also not after DNS resolution or a redirect, and doesn't use a proxy. Responses are capped at 1 MiB. At most 100 issuers are cached, and new issuers are discovered at most once per second (burst 10; beyond that, logins get `503`), so even a permissive `precheck` can't make the server fetch arbitrary URLs at a high rate. Keep `precheck` an explicit list.
- `aws_auth_jwt_kubernetes_jwks_refresh_total` counts refreshes per issuer and result.

## Verification

A token is accepted if:

- its signature is valid for a key of its issuer (RSA, ECDSA or RSA-PSS),
- `iss` is the issuer whose keys verified it, `exp` and `nbf` are valid (with 1 minute of clock skew),
- `aud` is exactly `[<configured audience>]`,
- it has `exp` and `iat`, and `exp - iat` is at most `maxTokenTTL`,
- it is a service account token: it has a namespace and service account name, and `sub` is `system:serviceaccount:<namespace>:<name>`.

## The issued token

`sub` is `<issuer>#system:serviceaccount:<namespace>:<service account>`, which is unique across clusters. The `kubernetes` claim holds the verified service account; claims from the policy (such as `cluster` below) are added as for AWS logins.

```json
{
  "sub": "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE#system:serviceaccount:payments:payments-api",
  "iss": "aws-auth-jwt",
  "aud": "payments-api",
  "client_id": "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE#system:serviceaccount:payments:payments-api",
  "kubernetes": {
    "issuer": "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE",
    "namespace": "payments",
    "service_account": "payments-api",
    "service_account_uid": "4f3f0c3e-...",
    "pod_name": "payments-api-7d9c5b",
    "pod_uid": "8a1e..."
  },
  "cluster": "prod-eu",
  "kid": "...",
  "iat": 1735689600, "nbf": 1735689600, "exp": 1735690200
}
```

`pod_name` and `pod_uid` are only present for pod-bound tokens; `node_name` is available to the policy but not added to the token. The token expires with the service account token it was exchanged for, or after `TOKEN_EXPIRATION_DURATION`, whichever comes first.

## Limitations

- **No revocation.** Verification is offline, so deleting a pod or service account doesn't invalidate its tokens before they expire. Keep `expirationSeconds` (and `maxTokenTTL`) short.
- **Bearer token.** Anyone who obtains a pod's projected token can exchange it until it expires, but can't use it for anything else. Serve the login endpoint over TLS only.
- **The issuer must be reachable.** The server fetches the keys from the issuer's discovery endpoint; static key sets aren't supported. For a cluster without a reachable endpoint, publish its discovery document and JWKS on any HTTPS host and set the cluster's `--service-account-issuer` to that URL.
