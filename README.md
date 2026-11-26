# AWS Auth JWT

AWS Auth JWT is a service that allows you to authenticate via an IAM role and returns a signed JSON Web Token (JWT) that you can use for authorization. It provides a JWKS endpoint to verify the token.

<!-- START doctoc generated TOC please keep comment here to allow auto update -->
<!-- DON'T EDIT THIS SECTION, INSTEAD RE-RUN doctoc TO UPDATE -->
<!-- param::isFolding::false:: -->
<!-- param::isNotitle::true:: -->
<!-- param::isCustomMode::true:: -->

<p align="center">
<a href="#features">Features</a>
<span>|</span>
<a href="#environment-variables">Environment Variables</a>
<span>|</span>
<a href="#usage-with-opa">Usage with OPA</a>
<span>|</span>
<a href="#usage-with-cert-manager">Usage with cert-manager</a>
<span>|</span>
<a href="#client-usage">Client usage</a>
<span>|</span>
<a href="#disclaimer">Disclaimer</a>
</p>

<!-- END doctoc generated TOC please keep comment here to allow auto update -->

## Features

- Authenticate via IAM role
- Generate signed JSON Web Token (JWT)
- Provide JWKS endpoint for token verification
- Open Policy Agent (OPA) integration for authorization and additional claims
- Works great with cert-manager for automatic certificate management
- Prometheus metrics for monitoring login attempts

## Environment Variables

- `ISSUER`: This is the name of the token issuer. The token issuer is the entity that creates and signs the token, and is typically used to identify the source of the token.
- `PUBLIC_KEY_FILE`: This is the path to the public key file used to verify the token signature. The public key file contains the public key that was used to sign the token, and is required to verify the token's authenticity.
- `PRIVATE_KEY_FILE`: This is the path to the private key file used to sign the token. The private key file contains the private key that is used to sign the token, and should be kept secret.
- `TOKEN_EXPIRATION_HOURS`: This is the number of hours that the token will be valid for, after which it will expire and a new token will need to be generated. Default, is set to "1", which means that the token will be valid for one hour.
- `OPA_POLICY_FILE`: This is the path to the Open Policy Agent (OPA) policy file. The policy file contains the authorization rules and additional claims that will be added to the token. If this is not set, then the token will only contain the IAM role and the default claims.
- `LOG_LEVEL`: This is the log level. The log level can be set to `debug`, `info`, `warn`, or `error`. Default, is set to `info`.
- `SIGNER`: `file` (default, RSA key from `PRIVATE_KEY_FILE`/`PUBLIC_KEY_FILE` or generated at start) or `kms` (AWS KMS key, see [Signing with AWS KMS](#signing-with-aws-kms)).
- `KMS_KEY_ID`, `KMS_REGION`: KMS key (id, ARN or alias) and region for `SIGNER=kms`. The region defaults to `AWS_REGION`.
- `K8S_*`: settings of the Kubernetes service account login, see [Kubernetes service account login](#kubernetes-service-account-login).

## Endpoints

- `/v1/auth/aws/login`: This is the endpoint that is used to authenticate via IAM role and generate a signed token.
- `/.well-known/jwks.json`: This is the endpoint that is used to verify the token. This endpoint returns the public key that was used to sign the token.
- `/v1/auth/k8s/login`: Trades a Kubernetes service account token for a JWT (only when `K8S_OIDC_ISSUER` is set).

## Signing with AWS KMS

With `SIGNER=kms` the tokens are signed by an asymmetric AWS KMS key, so the private key never sits in a Kubernetes secret or in the process memory. The key must be `RSA_2048` (or larger) with key usage `SIGN_VERIFY`; tokens stay RS256 (`RSASSA_PKCS1_V1_5_SHA_256`, message type `RAW`). The public key is read once at start with `kms:GetPublicKey` and published at `/.well-known/jwks.json`; the `kid` is the base64url SHA-256 of the DER encoded public key. An alias is resolved to the key ARN at start, so a changed alias needs a restart.

The service needs the following IAM permissions, preferably through IRSA (`serviceAccount.annotations` with `eks.amazonaws.com/role-arn` in the chart). Restrict `kms:Sign` in the key policy to this role: whoever can sign decides the claims.

```json
{
    "Effect": "Allow",
    "Action": ["kms:Sign", "kms:GetPublicKey"],
    "Resource": "arn:aws:kms:eu-central-1:123456789012:key/<key-id>"
}
```

## Kubernetes service account login

`POST /v1/auth/k8s/login` with `Authorization: Bearer <service account token>` returns a short lived JWT whose tenant comes from the namespace of the service account. It is meant for per-tenant JWTs, e.g. for OpenSearch JWT authentication with document level security on the tenant claim: a pod in namespace `p12345` gets `plenty_id: "12345"` and cannot choose another tenant. Body and query parameters are ignored, the caller cannot influence any claim.

The service account token is verified against the cluster OIDC keys (`<issuer>/keys` as served by EKS, with a fallback to `jwks_uri` of `<issuer>/.well-known/openid-configuration`; cached for one hour and refetched once on an unknown `kid`): RS256 signature, `iss`, `aud`, `exp` and `nbf`. The namespace and service account are read from the `kubernetes.io` claim. The namespace must match `K8S_NAMESPACE_REGEX` completely, otherwise the request is rejected with 403 (401 for an invalid token).

| Variable | Default | Description |
| --- | --- | --- |
| `K8S_OIDC_ISSUER` | (unset) | OIDC issuer of the cluster, e.g. `https://oidc.eks.eu-central-1.amazonaws.com/id/<id>`. Enables the endpoint. |
| `K8S_TOKEN_AUDIENCE` | `plenty-token-svc` | Required audience of the service account token. |
| `K8S_JWT_AUDIENCE` | `generic` | `aud` of the issued JWT. |
| `K8S_NAMESPACE_REGEX` | `^p([0-9]{1,12})$` | Namespaces allowed to log in; capture group 1 is the tenant id. |
| `K8S_TENANT_CLAIM` | `plenty_id` | Name of the tenant claim (string value). |
| `K8S_ROLES` | (unset) | Value of the `roles` claim, e.g. `tenant_reader`. Omitted when unset. |
| `K8S_TOKEN_TTL` | `TOKEN_EXPIRATION_DURATION` | Lifetime of the issued JWT, e.g. `10m`. |

Issued claims: `sub` (`system:serviceaccount:<namespace>:<name>`), `iss` (`ISSUER`), `aud`, the tenant claim, `roles` (when set), `iat`, `nbf`, `exp`; the header carries `alg: RS256` and `kid`. Response: `{"token": "<jwt>", "expires": <unix seconds>}`. A token is reused for the same service account while more than half of its lifetime is left, which keeps the number of KMS calls low.

The pod mounts a projected service account token with the audience:

```yaml
volumes:
  - name: token
    projected:
      sources:
        - serviceAccountToken:
            audience: plenty-token-svc
            expirationSeconds: 3600
            path: token
```

```sh
curl -s -X POST -H "Authorization: Bearer $(cat /var/run/secrets/tokens/token)" http://aws-auth-jwt/v1/auth/k8s/login
```

For OpenSearch, configure the JWT authentication backend with the JWKS of this service (or its public key), `subject_key: sub`, `roles_key: roles`, and a role with document level security on the tenant claim. Run a dedicated instance (own `ISSUER`, own KMS key) for this purpose: OpenSearch does not check `iss` or `aud`, so a key shared with other consumers would make their tokens valid on OpenSearch too. Anyone who can create a namespace matching `K8S_NAMESPACE_REGEX` can get a token for that tenant, so namespace creation must be restricted.

Metrics: `aws_auth_jwt_k8s_login_requests_total`, `aws_auth_jwt_k8s_successful_login_total`, `aws_auth_jwt_k8s_failed_login_total{reason}`.

## Usage with OPA

The following example shows how to use OPA to authorize the token and add additional claims to the token. The package name must be `awsauthjwt.authz`. You can use the `input` variable to access the IAM role and account ID. This policy is evaluated after the upstream call to AWS STS has succeeded, this allows to narrow down the IAM roles which are allowed to generate a JWT. It also gives you the ability to add additional claims to the token.

### Input

The input variable is a JSON object that contains the following fields:

```json
{
    "requested": {
        "role": "awesome-role",
        "someclaim": "ABC"
    },
    "sts":{
        "arn":        "arn:aws:iam::123456789012:role/admin",
        "account_id": "123456789012",
        "user_id":     "AROAW6U6EEXAMPLE:admin"
    }
}
```

### Output

The output variables of the policy file are:

- `allow`: This is a boolean value that determines if the generation of a token is allowed or not. If this is set to `true`, then the token will be generated. If this is set to `false`, then the request will be denied.
- `claims`: This is a JSON object that contains the additional claims that will be added to the token. The key is the claim name, and the value is the claim value. This is useful to map additional claims from the request to the token.

### Example

An example policy file is shown below:

```rego
package awsauthjwt.authz

import future.keywords.if

default allow := false
default claims := {}

allow if {
    # Only allow IAM roles from the AWS account 123456789012
    {"123456789012"}[input.sts.account_id]
}

claims[name] if {
    input.sts.arn == "arn:aws:iam::123456789012:role/admin"
    name := "admin"
}

claims[name] if {
    input.sts.arn == "arn:aws:iam::123456789012:role/admin"
    name := "superadmin"
}

claims[name] = val {
    # Add a custom claim with a static value
    input.requested.role == "awesome-role"
    name := "customerid"
    val := 1234
}

claims[name] = val {
    # Add a custom claim from request
    name := "someclaim"
    val := input.requested.someclaim
}
```


## Usage with cert-manager

The following example shows how to use cert-manager to automatically generate a certificate for signing the token.

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
    name: jwt-issuer
spec:
    selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
    name: jwt-certificate
spec:
    commonName: AWS AUTH JWT
    issuerRef:
        group: cert-manager.io
        kind: Issuer
        name: jwt-issuer
    privateKey:
        algorithm: RSA
        encoding: PKCS1
        size: 4096
    duration: 8760h
    renewBefore: 168h
    secretName: issuer-certificate
    usages:
        - signing
```

## Client usage

The following example shows how to use Golang to request a token. If you are already using Vault, then you can use the Vault client SDK to request the token.

For other languages, [see the algorithm](https://github.com/woehrl01/aws-auth-jwt/blob/24943cd7d6fd978366111ff12895d977ba95b089/client/main.go#L13-L31) use to generate the PUT request to the `/v1/auth/aws/login` endpoint.

```go
package main

import (
    "context"
    "fmt"

    vault "github.com/hashicorp/vault/api"
    auth "github.com/hashicorp/vault/api/auth/aws"
)

func main() {
    config := vault.DefaultConfig()
    config.Address = "http://your-aws-auth-jwt-server"
    client, _ := vault.NewClient(config)
    awsAuth, _ := auth.NewAWSAuth()
    authInfo, err := awsAuth.Login(context.TODO(), client)
    if err != nil {
        fmt.Println(err)
        return
    }
    fmt.Printf("Token: %s", authInfo.Auth.ClientToken)
}
```

## Prior Art

- [hashicorp/vault](https://github.com/hashicorp/vault) - This project reuses the Vault AWS Auth method for STS token validation.
- [kubernetes-sigs/aws-iam-authenticator](https://github.com/kubernetes-sigs/aws-iam-authenticator) - Uses the same mechanism for authenticating with AWS IAM roles.

## Disclaimer

This service wraps the Vault AWS Auth method for token validation. This project is not affiliated with HashiCorp, Inc. or Amazon Web Serices (AWS) in any way. 
