# Clients

| Client | Install | AWS login | Kubernetes login | Docs |
| --- | --- | --- | --- | --- |
| Go SDK (Go 1.24+) | `go get github.com/woehrl01/aws-auth-jwt/sdk` | yes | yes | [sdk/README.md](../sdk/README.md) |
| CLI | [release binaries](https://github.com/woehrl01/aws-auth-jwt/releases) (Linux), container image | yes | yes | [below](#cli) |
| JavaScript / TypeScript (Node.js ≥ 20, Bun, Deno) | `npm install @woehrl01/aws-auth-jwt` | yes | not yet | [sdks/js/README.md](../sdks/js/README.md) |
| PHP ≥ 8.1 | `composer require woehrl01/aws-auth-jwt` | yes | not yet | [sdks/php/README.md](../sdks/php/README.md) |
| .NET 8+ / .NET Standard 2.0 | `dotnet add package AwsAuthJwt.Client` | yes | not yet | [sdks/dotnet/README.md](../sdks/dotnet/README.md) |
| Other languages | - | [protocol](api.md#other-languages) | [protocol](api.md#kubernetes-login) | [sdks/SPEC.md](../sdks/SPEC.md) |

All SDKs offer a one-shot login and a cached, self-refreshing token source that plugs into the usual HTTP client:

| Language | Package | HTTP integration |
| --- | --- | --- |
| Go | [`github.com/woehrl01/aws-auth-jwt/sdk`](../sdk/README.md) | `TokenSource.Transport`, `TokenSource.OAuth2` (`golang.org/x/oauth2`) |
| JavaScript / TypeScript | [`@woehrl01/aws-auth-jwt`](https://www.npmjs.com/package/@woehrl01/aws-auth-jwt) | `tokens.fetch`, `wrapFetch(fetch)` |
| PHP | [`woehrl01/aws-auth-jwt`](https://packagist.org/packages/woehrl01/aws-auth-jwt) | Guzzle middleware, PSR-18 decorator, optional PSR-16 cache |
| .NET | [`AwsAuthJwt.Client`](https://www.nuget.org/packages/AwsAuthJwt.Client) | `BearerTokenHandler`, `IHttpClientFactory` (`AwsAuthJwt.Client.Extensions.Http`) |

They share the behaviour described in [`sdks/SPEC.md`](../sdks/SPEC.md): the request is always signed for the global STS endpoint in `us-east-1`, the audience is sent as both `audience` and `role`, a token is refreshed shortly before it expires (1 minute, or 20% of the lifetime for short-lived tokens), and redirects from https to http are refused. They only obtain tokens; to verify them, see [Consuming tokens](consuming-tokens.md).

```ts
// npm install @woehrl01/aws-auth-jwt
import { TokenSource } from "@woehrl01/aws-auth-jwt";

const tokens = new TokenSource("https://auth.example.com", { audience: "my-api" });
const resp = await tokens.fetch("https://my-api.example.com/things"); // Authorization: Bearer <token>
```

```php
// composer require woehrl01/aws-auth-jwt
$tokens = new Woehrl01\AwsAuthJwt\TokenSource('https://auth.example.com', new Woehrl01\AwsAuthJwt\LoginOptions(audience: 'my-api'));
$stack = GuzzleHttp\HandlerStack::create();
$tokens->pushTo($stack); // outside redirect handling, so the token is not sent to other origins
$api = new GuzzleHttp\Client(['base_uri' => 'https://my-api.example.com', 'handler' => $stack]);
```

```csharp
// dotnet add package AwsAuthJwt.Client.Extensions.Http
services.AddSingleton(new TokenSource("https://auth.example.com", new TokenSourceOptions { Audience = "my-api" }));
services.AddHttpClient("my-api").AddAwsAuthJwt(sp => sp.GetRequiredService<TokenSource>());
```

The Go SDK is shown in [sdk/README.md](../sdk/README.md). In a Kubernetes pod, use the Go SDK, the CLI or a plain HTTP request (see [the API reference](api.md#kubernetes-login)).

## CLI

The CLI logs in and prints the token to stdout. Logs go to stderr.

Prebuilt Linux binaries (`amd64` / `arm64`) are attached to every [release](https://github.com/woehrl01/aws-auth-jwt/releases), and a container image is available at `ghcr.io/woehrl01/aws-auth-jwt/aws-auth-jwt-client`. On other platforms, build it from a clone with Go (see [`go.mod`](../go.mod) for the version): `go run ./client …` or `go build -o aws_auth_jwt_client ./client`.

```bash
curl -sLo aws_auth_jwt_client https://github.com/woehrl01/aws-auth-jwt/releases/latest/download/linux-client-amd64
chmod +x aws_auth_jwt_client
./aws_auth_jwt_client --addr https://auth.example.com --role my-api --claims someclaim=ABC
```

The token goes to stdout, so it's easy to use in scripts:

```bash
TOKEN=$(./aws_auth_jwt_client --addr https://auth.example.com --role my-api)
curl -H "Authorization: Bearer $TOKEN" https://my-api.example.com/
```

AWS credentials are picked up like by the AWS CLI (environment, shared config and SSO, IRSA, EKS Pod Identity, ECS and EC2 roles).

### Flags

| Flag | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `--addr` | - | `http://localhost:8081` | Server address. |
| `--role` | - | `generic` | Requested audience, sent as `audience` and `role`. |
| `--claims` | - | - | Requested claims as `name=value`, comma separated or repeated. |
| `--iam-server-id` | `AWS_AUTH_JWT_IAM_SERVER_ID` | - | Value of the signed `X-Vault-AWS-IAM-Server-ID` header; must match the server's `IAM_SERVER_ID`. |
| `--kubernetes-token-file` | `AWS_AUTH_JWT_KUBERNETES_TOKEN_FILE` | - | Log in with the projected service account token in this file (e.g. `/var/run/secrets/aws-auth-jwt/token`) instead of the AWS identity. |
| `--ca-cert` | `AWS_AUTH_JWT_CA_CERT`, `VAULT_CACERT` | - | PEM CA certificate to verify the server with. |
| `--ca-path` | `AWS_AUTH_JWT_CA_PATH`, `VAULT_CAPATH` | - | Directory of PEM CA certificates to verify the server with. |
| `--client-cert` | `AWS_AUTH_JWT_CLIENT_CERT`, `VAULT_CLIENT_CERT` | - | PEM client certificate for mutual TLS. |
| `--client-key` | `AWS_AUTH_JWT_CLIENT_KEY`, `VAULT_CLIENT_KEY` | - | PEM private key of the client certificate. |
| `--tls-server-name` | `AWS_AUTH_JWT_TLS_SERVER_NAME`, `VAULT_TLS_SERVER_NAME` | - | Host name to verify the server certificate against, e.g. when connecting through an IP address or a tunnel. |

Network errors and temporary server errors (429, 5xx) are retried twice, after 1s and 2s. Credential errors and other rejections aren't retried.

### TLS

- `--ca-cert` and `--ca-path` **replace** the system roots: only the given CAs are trusted. Both can be combined.
- `--client-cert` and `--client-key` must be set together.
- TLS 1.2 is the minimum. The client follows up to 10 redirects but never one from HTTPS to HTTP, which would resend the signed login request in plain text.

The `VAULT_*` names are honoured because earlier versions of the CLI were built on the Vault client. Other Vault client variables, such as `VAULT_ADDR`, `VAULT_SKIP_VERIFY` or `VAULT_CLIENT_TIMEOUT`, are ignored.
