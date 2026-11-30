<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt;

use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use Psr\Http\Message\RequestInterface;
use Psr\SimpleCache\CacheInterface;
use Woehrl01\AwsAuthJwt\Exception\AwsAuthJwtException;
use Woehrl01\AwsAuthJwt\Exception\RuntimeException;
use Woehrl01\AwsAuthJwt\Internal\Login;

/**
 * Returns a cached token and gets a new one shortly before it expires.
 *
 * If getting a new token fails while the cached one is still valid, the cached token is
 * returned and the login is retried at most every 5 seconds. Without a valid token, the
 * error is thrown, and for one second rethrown without contacting the server again.
 *
 * The token is cached in memory. Because PHP processes (e.g. PHP-FPM requests) are
 * short-lived, a PSR-16 cache can be given to share the token between them. The cache
 * is best effort: its failures are ignored. Use a different cache key per AWS identity
 * if processes with different identities share the cache.
 */
final class TokenSource
{
    /** How long a token without exp is used, in seconds. */
    private const NO_EXPIRY_LIFETIME = 300.0;
    /** Caps the default refresh margin, in seconds. */
    private const MAX_REFRESH_BEFORE = 60.0;
    /** Minimum time between refresh attempts while the cached token is still valid. */
    private const RETRY_WHILE_VALID = 5.0;
    /** How long a failed login is rethrown as-is when there is no valid token. */
    private const RETRY_WITHOUT_TOKEN = 1.0;

    private readonly Login $login;
    private readonly string $cacheKey;

    private ?Token $token = null;
    /** When to get a new token (unix seconds). */
    private float $refreshAt = 0.0;
    /** When the cached token can no longer be used (unix seconds). */
    private float $expiresAt = 0.0;
    /** No login before this time (unix seconds). */
    private float $nextAttempt = 0.0;
    private ?AwsAuthJwtException $lastError = null;

    /**
     * No login happens until the first token is requested.
     *
     * @param string              $addr     the server, for example "https://auth.example.com"
     * @param LoginOptions|null   $options  the same options as for {@see Client::login()}
     * @param CacheInterface|null $cache    optional PSR-16 cache to share the token across processes
     * @param string|null         $cacheKey key in $cache; defaults to one derived from address, audience,
     *                                      claims and IAM server ID
     */
    public function __construct(
        private readonly string $addr,
        ?LoginOptions $options = null,
        private readonly ?CacheInterface $cache = null,
        ?string $cacheKey = null,
    ) {
        $this->login = new Login($options);
        $this->cacheKey = $cacheKey ?? self::defaultCacheKey($addr, $this->login->options);
    }

    /**
     * Returns a valid token, logging in if there is none or it expires soon.
     *
     * @throws AwsAuthJwtException see {@see Client::login()}
     */
    public function token(): Token
    {
        $now = $this->now();
        if ($this->token === null || $now >= $this->refreshAt) {
            $this->loadShared($now);
        }

        $valid = $this->token !== null && $now < $this->expiresAt;
        if ($this->token !== null && $valid && $now < $this->refreshAt) {
            return $this->token;
        }
        if ($now < $this->nextAttempt) {
            if ($this->token !== null && $valid) {
                return $this->token;
            }
            if ($this->lastError !== null) {
                throw $this->lastError;
            }
        }

        try {
            $token = $this->login->login($this->addr);
            $error = null;
        } catch (AwsAuthJwtException $e) {
            $token = null;
            $error = $e;
        }

        $now = $this->now();
        if ($token !== null) {
            $hasExpiry = $token->expiry !== null;
            $expiresAt = $token->expiry !== null
                ? self::timestamp($token->expiry)
                : $now + self::NO_EXPIRY_LIFETIME;
            if ($now < $expiresAt) {
                $this->token = $token;
                $this->expiresAt = $expiresAt;
                $this->refreshAt = $expiresAt - $this->refreshMargin($expiresAt - $now, $hasExpiry);
                $this->nextAttempt = 0.0;
                $this->lastError = null;
                $this->storeShared($now);
                return $token;
            }
            $error = new RuntimeException('aws-auth-jwt: server issued an already expired token');
        }

        $this->lastError = $error;
        if ($this->token !== null && $now < $this->expiresAt) {
            $this->nextAttempt = $now + self::RETRY_WHILE_VALID;
            return $this->token;
        }
        $this->nextAttempt = $now + self::RETRY_WITHOUT_TOKEN;
        throw $error;
    }

    /**
     * Adds {@see middleware()} to a Guzzle handler stack, outside its redirect handling:
     *
     *     $stack = HandlerStack::create();
     *     $tokens->pushTo($stack);
     *     $client = new \GuzzleHttp\Client(['handler' => $stack]);
     *
     * The middleware is added before "allow_redirects" (or pushed if the stack has none), so
     * the token is set once on the original request. Guzzle then keeps it for same-origin
     * redirects and removes it for cross-origin ones.
     */
    public function pushTo(HandlerStack $stack, string $name = 'aws_auth_jwt'): void
    {
        try {
            $stack->before('allow_redirects', $this->middleware(), $name);
        } catch (\InvalidArgumentException) {
            $stack->push($this->middleware(), $name);
        }
    }

    /**
     * A Guzzle middleware that sets "Authorization: Bearer <token>" on every request. Add it
     * with {@see pushTo()}, or outside the redirect middleware yourself:
     *
     *     $stack = HandlerStack::create();
     *     $stack->before('allow_redirects', $tokens->middleware(), 'aws_auth_jwt');
     *     $client = new \GuzzleHttp\Client(['handler' => $stack]);
     *
     * Avoid $stack->push(): it places the middleware inside the redirect middleware, where
     * it would set the token again on cross-origin redirects after Guzzle removed it. As a
     * safeguard, the middleware never adds the token to a request Guzzle sends to follow a
     * redirect, so when pushed, the token is not sent after any redirect, not even a
     * same-origin one.
     *
     * If no token can be obtained, the request is rejected with the login exception.
     *
     * @return callable(callable): callable
     */
    public function middleware(): callable
    {
        return function (callable $handler): callable {
            return function (RequestInterface $request, array $options) use ($handler): PromiseInterface {
                // set by Guzzle's RedirectMiddleware on the requests that follow a redirect;
                // only it knows whether the redirect is cross-origin
                if (($options['__redirect_count'] ?? 0) === 0) {
                    try {
                        $request = $this->authorize($request);
                    } catch (AwsAuthJwtException $e) {
                        return Create::rejectionFor($e);
                    }
                }
                $promise = $handler($request, $options);
                return $promise instanceof PromiseInterface ? $promise : Create::promiseFor($promise);
            };
        };
    }

    /**
     * Returns a copy of $request with "Authorization: Bearer <token>".
     *
     * @template T of RequestInterface
     * @param T $request
     * @return T
     * @throws AwsAuthJwtException
     */
    public function authorize(RequestInterface $request): RequestInterface
    {
        return $request->withHeader('Authorization', 'Bearer ' . $this->token()->value);
    }

    /**
     * How long before its expiry a token with the given remaining lifetime is replaced.
     * A token without exp is used for its whole (assumed) lifetime.
     */
    private function refreshMargin(float $lifetime, bool $hasExpiry): float
    {
        if (!$hasExpiry) {
            return 0.0;
        }
        $margin = $this->login->options->refreshBefore;
        if ($margin <= 0) {
            $margin = min(self::MAX_REFRESH_BEFORE, $lifetime / 5);
        }
        return min($margin, $lifetime / 2);
    }

    /** Adopts a token another process stored in the shared cache, if it lasts longer. */
    private function loadShared(float $now): void
    {
        if ($this->cache === null) {
            return;
        }
        try {
            $entry = $this->cache->get($this->cacheKey);
        } catch (\Throwable) {
            return;
        }
        if (
            !is_array($entry)
            || !is_string($entry['token'] ?? null) || $entry['token'] === ''
            || !is_float($entry['expiresAt'] ?? null)
            || !is_float($entry['refreshAt'] ?? null)
        ) {
            return;
        }
        if ($now >= $entry['expiresAt'] || $entry['expiresAt'] <= $this->expiresAt) {
            return;
        }
        $this->token = Token::fromJwt($entry['token']);
        $this->expiresAt = $entry['expiresAt'];
        $this->refreshAt = $entry['refreshAt'];
    }

    private function storeShared(float $now): void
    {
        if ($this->cache === null || $this->token === null) {
            return;
        }
        try {
            $this->cache->set($this->cacheKey, [
                'token' => $this->token->value,
                'expiresAt' => $this->expiresAt,
                'refreshAt' => $this->refreshAt,
            ], max(1, (int) ceil($this->expiresAt - $now)));
        } catch (\Throwable) {
            // best effort: the token is still cached in memory
        }
    }

    private static function defaultCacheKey(string $addr, LoginOptions $options): string
    {
        $claims = $options->claims;
        ksort($claims);
        $id = json_encode(
            [$addr, $options->audience, $claims, $options->iamServerId],
            JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE,
        );
        return 'aws-auth-jwt.' . hash('sha256', (string) $id);
    }

    private function now(): float
    {
        return self::timestamp($this->login->clock->now());
    }

    private static function timestamp(\DateTimeImmutable $t): float
    {
        return (float) $t->format('U.u');
    }
}
