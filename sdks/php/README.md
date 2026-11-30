# aws-auth-jwt PHP client

PHP client for [aws-auth-jwt](https://github.com/woehrl01/aws-auth-jwt). It exchanges the
caller's AWS IAM identity for a JWT issued by an aws-auth-jwt server: it signs an
`sts:GetCallerIdentity` request with the caller's AWS credentials (never sending it to AWS
itself) and lets the server verify it. Pods in Kubernetes can log in with their service account
instead, see [Kubernetes](#kubernetes).

This library only **obtains** tokens; see [Verifying tokens](#verifying-tokens) for the receiving side.

## Install

```sh
composer require woehrl01/aws-auth-jwt
```

Requires PHP 8.1 or later, `guzzlehttp/guzzle` 7.4.5 or later and `aws/aws-sdk-php` 3.288.1 or later. AWS credentials come from the
[AWS SDK for PHP](https://docs.aws.amazon.com/sdk-for-php/v3/developer-guide/guide_credentials.html)
default provider chain (environment, shared config/credentials files, web identity / IRSA,
ECS and EC2 instance metadata) unless you pass your own. Its own STS calls (assume role
profiles, web identity / IRSA) use the configured region (`AWS_REGION`, `AWS_DEFAULT_REGION` or
the profile's `region` in `~/.aws/config`) and fall back to `us-east-1` if there is none.

## Get one token

```php
use Woehrl01\AwsAuthJwt\Client;
use Woehrl01\AwsAuthJwt\LoginOptions;

$token = Client::login('https://auth.example.com', new LoginOptions(audience: 'billing'));

echo $token->value;                       // the JWT
echo $token->expiry?->format(DATE_ATOM);  // its exp claim, or null
```

`Client::login()` does not cache and does not retry.

## Kubernetes

Pods of a cluster the server trusts can log in with a projected service account token instead
of AWS credentials (see [Kubernetes workloads](https://github.com/woehrl01/aws-auth-jwt/blob/main/docs/kubernetes.md)
for the server side and the pod's volume). Point `kubernetesTokenFile` at the token:

```php
$options = new LoginOptions(
    audience: 'billing',
    kubernetesTokenFile: LoginOptions::DEFAULT_KUBERNETES_TOKEN_FILE, // /var/run/secrets/aws-auth-jwt/token
);
$token = Client::login('https://auth.example.com', $options);
$tokens = new TokenSource('https://auth.example.com', $options);
```

The file is read on every login, because the kubelet rotates it. No AWS credentials are
resolved and nothing is signed. If the file can't be read or is empty, a `CredentialsException`
is thrown before the server is contacted. Everything else (`TokenSource`, the shared cache,
errors) works as with the AWS login.

## Long-running code and HTTP clients

`TokenSource` caches the token and gets a new one shortly before it expires. Plug it into
Guzzle with its middleware, or wrap any PSR-18 client with `AuthenticatedClient`; both set
`Authorization: Bearer <token>` on every request.

```php
use GuzzleHttp\Client as Guzzle;
use GuzzleHttp\HandlerStack;
use Woehrl01\AwsAuthJwt\AuthenticatedClient;
use Woehrl01\AwsAuthJwt\LoginOptions;
use Woehrl01\AwsAuthJwt\TokenSource;

$tokens = new TokenSource('https://auth.example.com', new LoginOptions(audience: 'billing'));

// Guzzle
$stack = HandlerStack::create();
$tokens->pushTo($stack); // = $stack->before('allow_redirects', $tokens->middleware(), 'aws_auth_jwt')
$api = new Guzzle(['base_uri' => 'https://billing.example.com', 'handler' => $stack]);
$api->get('/invoices');

// any PSR-18 client
$psr18 = new AuthenticatedClient(new Guzzle(), $tokens);

// or by hand
$request = $tokens->authorize($request);   // adds the header
$jwt = $tokens->token()->value;
```

Add the middleware with `pushTo()` (or `before('allow_redirects', ...)`), not with
`$stack->push()`: it must run outside Guzzle's redirect handling, so that Guzzle can remove the
token when following a redirect to another origin (it keeps it for same-origin redirects). If
pushed inside, the middleware does not add the token to redirected requests, so it is not sent
after any redirect.

`AuthenticatedClient` leaves redirects to the wrapped client. Guzzle's PSR-18 `sendRequest()`
does not follow them, so the token is only sent to the requested URL. If you wrap a client that
follows redirects itself, it must remove the `Authorization` header when redirecting to another
origin.

Either way, the token is sent to every host you use the client for: only use it for services
that should receive it.

Caching behaviour (same as the Go SDK):

- The token is reused until `expiry - margin`; the margin is `refreshBefore` if set, else the
  smaller of 60s and 20% of the token's lifetime, and at most half the lifetime. A token
  without `exp` is used for 5 minutes.
- If the local clock is behind the server's (judged by the token's `iat`), the token is treated
  as expiring that much earlier, so it is still refreshed in time. `Token::$expiry` stays the
  token's `exp`. A local clock ahead of the server's only makes the refresh happen early.
- If a refresh fails while the cached token is still valid, the cached token is returned and
  the login is retried at most every 5 seconds.
- Without a valid token the error is thrown, and for one second the same error is rethrown
  without contacting the server.

### Sharing the token between PHP-FPM requests

A `TokenSource` lives as long as the PHP process, which under PHP-FPM is usually a single
request. Pass any [PSR-16](https://www.php-fig.org/psr/psr-16/) cache (APCu, Redis, Symfony
Cache, Laravel's cache store, ...) to share the token between requests and workers:

```php
$tokens = new TokenSource(
    'https://auth.example.com',
    new LoginOptions(audience: 'billing'),
    cache: $psr16Cache,
    cacheKey: 'aws-auth-jwt.billing', // optional
);
```

The entry is stored until the token expires. The default key is derived from the address, audience, claims, IAM server ID and
Kubernetes token file (so AWS and Kubernetes logins never share a token): if processes
with **different AWS identities** share one cache, give each its own `cacheKey`. Cache
failures are ignored (the token is still cached in memory). The processes also share the retry
windows after a failed login, so a down server is not hit by every worker. While one process
refreshes a still valid token, the others keep using it for up to 30 seconds. There is no atomic
locking (PSR-16 has none), so a few processes may still log in at the same time.

## Options

All options are named constructor arguments of `LoginOptions`:

| Option           | Default                       | Description |
|------------------|-------------------------------|-------------|
| `audience`       | `"generic"`                   | Requested audience (`aud`). Sent as both `audience` and `role`. |
| `claims`         | `[]`                          | Requested claims, `array<string, string>`. The server's policy sees them as `input.requested.<name>`. `audience`, `role`, `jwt` and names starting with `iam_` are reserved. |
| `iamServerId`    | `""`                          | Adds the signed `X-Vault-AWS-IAM-Server-ID` header; must match the server's `IAM_SERVER_ID`. |
| `credentials`    | AWS default provider chain    | A provider callable (e.g. `Aws\Credentials\CredentialProvider::assumeRole(...)`) returning a promise of / or `CredentialsInterface`, or static `Aws\Credentials\Credentials`. Asked on every login; wrap uncached providers in `CredentialProvider::memoize()`. |
| `httpClient`     | Guzzle, 30s timeout           | Any PSR-18 client used to call the server. The SDK follows redirects itself: at most 10 requests, 307/308 resend the login request, 301/302/303 continue with a GET, and a redirect from `https` to `http` is refused. A custom client that follows redirects itself must never follow one from `https` to `http`: for 307/308 it would resend the signed, replayable login request in plain text. |
| `requestFactory`, `streamFactory` | Guzzle's `HttpFactory` | PSR-17 factories for the login request. |
| `refreshBefore`  | `0` (automatic)               | Seconds before expiry a `TokenSource` refreshes; capped at half the lifetime. |
| `clock`          | system clock                  | `Psr\Clock\ClockInterface`, for tests. |
| `kubernetesTokenFile` | `""` (AWS login)         | Log in with the Kubernetes service account token in this file instead, see [Kubernetes](#kubernetes). `LoginOptions::DEFAULT_KUBERNETES_TOKEN_FILE` is the conventional path `/var/run/secrets/aws-auth-jwt/token`. `credentials` and `iamServerId` are then unused. |

The request is always signed for the global STS endpoint in `us-east-1`, whatever region your
credentials are configured for.

## Errors

Every exception implements `Woehrl01\AwsAuthJwt\Exception\AwsAuthJwtException`, and messages
start with `aws-auth-jwt: `.

| Exception | When |
|-----------|------|
| `InvalidArgumentException` | Invalid server address (must be `http(s)://host[/prefix]`) or claim name; thrown before any I/O. |
| `CredentialsException` | No usable AWS credentials (the cause is `getPrevious()`), or the Kubernetes token file is unreadable or empty. The server was not contacted. |
| `LoginException` | The server rejected the login (any non-2xx status, also when its body could not be read completely): `statusCode`, `responseMessage` (body read so far, truncated to 512 chars) and `isTemporary()` (429 or 5xx). |
| `RuntimeException` | Transport errors (cause in `getPrevious()`), unusable or too large (> 1 MiB) responses, an already expired token. |

```php
use Woehrl01\AwsAuthJwt\Exception\LoginException;

try {
    $token = Client::login($addr);
} catch (LoginException $e) {
    if ($e->isTemporary()) {
        // retry later
    }
    throw $e;
}
```

## Verifying tokens

The expiry this client reads from a token is not verified and only used to decide when to get a
new one. Services that receive the tokens verify them against the server's JWKS, for example with
[`firebase/php-jwt`](https://github.com/firebase/php-jwt):

```php
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;

$jwks = json_decode(file_get_contents('https://auth.example.com/.well-known/jwks.json'), true);
$claims = JWT::decode($jwt, JWK::parseKeySet($jwks)); // signature, exp, nbf
if ($claims->iss !== 'https://auth.example.com' || $claims->aud !== 'my-api') {
    throw new UnexpectedValueException('token not issued for this service');
}
```

Cache the key set (php-jwt's `CachedKeySet` does). What to check and how long to cache is described
in [Consuming tokens](https://github.com/woehrl01/aws-auth-jwt/blob/main/docs/consuming-tokens.md).

## Development

From the repository root:

```sh
composer install
composer test      # PHPUnit
composer analyse   # PHPStan (level max)
```
