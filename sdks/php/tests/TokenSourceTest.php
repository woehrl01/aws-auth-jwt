<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Tests;

use Aws\Credentials\Credentials;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Woehrl01\AwsAuthJwt\AuthenticatedClient;
use Woehrl01\AwsAuthJwt\Exception\CredentialsException;
use Woehrl01\AwsAuthJwt\Exception\LoginException;
use Woehrl01\AwsAuthJwt\Exception\RuntimeException;
use Woehrl01\AwsAuthJwt\LoginOptions;
use Woehrl01\AwsAuthJwt\Tests\Support\ArrayCache;
use Woehrl01\AwsAuthJwt\Tests\Support\FakeClock;
use Woehrl01\AwsAuthJwt\Tests\Support\FakeHttpClient;
use Woehrl01\AwsAuthJwt\TokenSource;

final class TokenSourceTest extends TestCase
{
    private const ADDR = 'https://auth.example.com';

    private FakeClock $clock;

    protected function setUp(): void
    {
        $this->clock = new FakeClock();
    }

    private function source(FakeHttpClient $http, float $refreshBefore = 0.0, ?ArrayCache $cache = null): TokenSource
    {
        return new TokenSource(self::ADDR, new LoginOptions(
            credentials: new Credentials('AKIDTEST', 'secret', 'session'),
            httpClient: $http,
            refreshBefore: $refreshBefore,
            clock: $this->clock,
        ), $cache);
    }

    private static function wantLogins(FakeHttpClient $http, int $want, string $message = ''): void
    {
        self::assertSame($want, $http->logins(), $message);
    }

    public function testCaches(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 3600));
        $ts = $this->source($http);

        $first = $ts->token();
        $this->clock->advance(30 * 60);
        self::assertSame($first, $ts->token());
        self::wantLogins($http, 1);
    }

    public function testRefreshesEarly(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $ts = $this->source($http);

        $first = $ts->token();
        $this->clock->advance(8 * 60 + 59);
        $ts->token();
        self::wantLogins($http, 1);

        $this->clock->advance(2); // 9m01s: less than 1m left
        self::assertNotSame($first->value, $ts->token()->value);
        self::wantLogins($http, 2);
    }

    public function testShortLifetime(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 60));
        $ts = $this->source($http);

        $ts->token();
        $this->clock->advance(47);
        $ts->token();
        self::wantLogins($http, 1);

        $this->clock->advance(2); // 49s: less than 20% (12s) left
        $ts->token();
        self::wantLogins($http, 2);
    }

    public function testRefreshBeforeOption(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 3600));
        $ts = $this->source($http, refreshBefore: 600);

        $ts->token();
        $this->clock->advance(49 * 60);
        $ts->token();
        self::wantLogins($http, 1);
        $this->clock->advance(2 * 60);
        $ts->token();
        self::wantLogins($http, 2);

        // a margin longer than the lifetime is capped at half of it
        $ts = $this->source($http, refreshBefore: 7200);
        $ts->token();
        $ts->token();
        self::wantLogins($http, 3);
        $this->clock->advance(30 * 60 + 1);
        $ts->token();
        self::wantLogins($http, 4);
    }

    public function testNoExp(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 0));
        $ts = $this->source($http);

        self::assertNull($ts->token()->expiry);
        $this->clock->advance(4 * 60 + 59);
        $ts->token();
        self::wantLogins($http, 1);

        $this->clock->advance(2);
        $ts->token();
        self::wantLogins($http, 2);
    }

    public function testFallbackOnRefreshFailure(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $ts = $this->source($http);

        $first = $ts->token();
        $http->setHandler(FakeHttpClient::fail(503, 'down'));
        $this->clock->advance(9 * 60 + 30); // in the refresh window

        self::assertSame($first, $ts->token(), 'expected the cached token while it is valid');
        self::wantLogins($http, 2);

        $this->clock->advance(4); // within 5s of the failed attempt
        $ts->token();
        self::wantLogins($http, 2);

        $this->clock->advance(1); // 5s after it
        $ts->token();
        self::wantLogins($http, 3);

        $this->clock->advance(30); // the cached token has expired
        try {
            $ts->token();
            self::fail('expected the login error once the token has expired');
        } catch (LoginException $e) {
            self::assertSame(503, $e->statusCode);
        }
    }

    public function testFailureWindow(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::fail(503, 'down'));
        $ts = $this->source($http);

        $first = null;
        try {
            $ts->token();
        } catch (LoginException $e) {
            $first = $e;
        }
        self::assertNotNull($first);

        $this->clock->advance(0.5);
        try {
            $ts->token();
            self::fail('expected an exception');
        } catch (LoginException $e) {
            self::assertSame($first, $e, 'want the same error within the window');
        }
        self::wantLogins($http, 1);

        $http->setHandler(FakeHttpClient::issue($this->clock, 3600));
        $this->clock->advance(0.6);
        $ts->token();
        self::wantLogins($http, 2);
    }

    public function testExpiredToken(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, -60));
        $ts = $this->source($http);

        foreach ([1, 2] as $_) {
            try {
                $ts->token();
                self::fail('expected an exception');
            } catch (RuntimeException $e) {
                self::assertSame('aws-auth-jwt: server issued an already expired token', $e->getMessage());
            }
        }
        self::wantLogins($http, 1);

        $this->clock->advance(1.1);
        try {
            $ts->token();
        } catch (RuntimeException) {
        }
        self::wantLogins($http, 2);
    }

    public function testClockSkewLocalBehind(): void
    {
        // the local clock is 10 minutes behind the server's: the token's exp is 70 minutes
        // away by the local clock, but it expires in 60
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issueSkewed($this->clock, 3600, 600));
        $start = (float) $this->clock->now()->format('U');
        $ts = $this->source($http, cache: $cache);

        $first = $ts->token();
        self::assertSame((int) $start + 600 + 3600, $first->expiry?->getTimestamp(), 'Token expiry stays exp');

        // the adjusted times are shared, so other processes refresh in time too
        $key = array_key_first($cache->values);
        self::assertIsString($key);
        $entry = $cache->values[$key];
        self::assertIsArray($entry);
        self::assertSame($start + 3600, $entry['expiresAt']);
        self::assertSame($start + 3540, $entry['refreshAt']);
        self::assertSame(3600, $cache->ttls[$key]);

        $this->clock->advance(3539);
        self::assertSame($first, $ts->token());
        self::assertSame($first->value, $this->source($http, cache: $cache)->token()->value);
        self::wantLogins($http, 1);

        // refreshed a minute before the server-side exp (59m), not at 69m
        $this->clock->advance(2);
        self::assertNotSame($first->value, $ts->token()->value);
        self::wantLogins($http, 2);
    }

    public function testClockSkewShortensLifetimeForMargin(): void
    {
        // 100s real lifetime: margin 20s, so refresh at 80s (with exp at 700s local and its
        // lifetime, it would be 640s)
        $http = new FakeHttpClient(FakeHttpClient::issueSkewed($this->clock, 100, 600));
        $ts = $this->source($http);

        $first = $ts->token();
        $this->clock->advance(79);
        self::assertSame($first, $ts->token());
        self::wantLogins($http, 1);
        $this->clock->advance(2);
        self::assertNotSame($first->value, $ts->token()->value);
        self::wantLogins($http, 2);
    }

    public function testClockSkewLocalAheadIgnored(): void
    {
        // the local clock is 10 minutes ahead: exp is 50 minutes away by the local clock,
        // and the token is refreshed by it (early, which is safe), not 10 minutes later
        $http = new FakeHttpClient(FakeHttpClient::issueSkewed($this->clock, 3600, -600));
        $ts = $this->source($http);

        $first = $ts->token();
        $this->clock->advance(3000 - 60 - 1);
        self::assertSame($first, $ts->token());
        self::wantLogins($http, 1);
        $this->clock->advance(2);
        self::assertNotSame($first->value, $ts->token()->value);
        self::wantLogins($http, 2);
    }

    public function testEqualClocksUnchanged(): void
    {
        // same as testRefreshesEarly, with iat = now
        $http = new FakeHttpClient(FakeHttpClient::issueSkewed($this->clock, 600, 0));
        $ts = $this->source($http);

        $first = $ts->token();
        $this->clock->advance(8 * 60 + 59);
        self::assertSame($first, $ts->token());
        self::wantLogins($http, 1);
        $this->clock->advance(2);
        self::assertNotSame($first->value, $ts->token()->value);
        self::wantLogins($http, 2);
    }

    public function testSharedCache(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));

        $first = $this->source($http, cache: $cache)->token();
        self::assertCount(1, $cache->values);
        $key = array_key_first($cache->values);
        self::assertIsString($key);
        self::assertStringStartsWith('aws-auth-jwt.', $key);
        self::assertSame(600, $cache->ttls[$key], 'TTL lasts until the token expires');

        // another process (a new TokenSource) reuses the token
        $this->clock->advance(60);
        $second = $this->source($http, cache: $cache)->token();
        self::assertSame($first->value, $second->value);
        self::assertEquals($first->expiry, $second->expiry);
        self::wantLogins($http, 1);

        // ... until its refresh time, shared by all processes
        $this->clock->advance(8 * 60 + 1); // 9m01s
        $ts = $this->source($http, cache: $cache);
        $third = $ts->token();
        self::assertNotSame($first->value, $third->value);
        self::wantLogins($http, 2);
        self::assertSame(600, $cache->ttls[$key]);

        // a process holding the old token picks up the newer one without logging in
        self::assertSame($third->value, $this->source($http, cache: $cache)->token()->value);
        self::wantLogins($http, 2);
    }

    public function testSharedCacheStaleOnError(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $first = $this->source($http, cache: $cache)->token();

        $http->setHandler(FakeHttpClient::fail(503, 'down'));
        $this->clock->advance(9 * 60 + 30);
        // a new process in the refresh window falls back to the cached, still valid token
        self::assertSame($first->value, $this->source($http, cache: $cache)->token()->value);
        self::wantLogins($http, 2);
    }

    public function testSharedBackoffWithoutToken(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::fail(503, 'down'));

        try {
            $this->source($http, cache: $cache)->token();
            self::fail('expected the login error');
        } catch (LoginException $e) {
            self::assertSame(503, $e->statusCode);
        }
        self::wantLogins($http, 1);

        // another process honours the failure window instead of hitting the server again
        try {
            $this->source($http, cache: $cache)->token();
            self::fail('expected the shared login error');
        } catch (LoginException $e) {
            self::assertSame(503, $e->statusCode);
            self::assertSame('down', $e->responseMessage);
            self::assertTrue($e->isTemporary());
        }
        self::wantLogins($http, 1, 'the failure window is shared');

        $this->clock->advance(1);
        $http->setHandler(FakeHttpClient::issue($this->clock, 600));
        $this->source($http, cache: $cache)->token();
        self::wantLogins($http, 2);
    }

    public function testSharedBackoffKeepsErrorType(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $failing = fn (): TokenSource => new TokenSource(self::ADDR, new LoginOptions(
            credentials: static fn () => throw new \RuntimeException('no creds'),
            httpClient: $http,
            clock: $this->clock,
        ), $cache);

        foreach ([1, 2] as $process) {
            try {
                $failing()->token();
                self::fail('expected the credentials error');
            } catch (CredentialsException $e) {
                self::assertSame('aws-auth-jwt: no usable AWS credentials: no creds', $e->getMessage(), "process $process");
            }
        }
        self::wantLogins($http, 0);
    }

    public function testSharedBackoffWhileValid(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $first = $this->source($http, cache: $cache)->token();

        $http->setHandler(FakeHttpClient::fail(503, 'down'));
        $this->clock->advance(9 * 60 + 30);
        self::assertSame($first->value, $this->source($http, cache: $cache)->token()->value);
        self::wantLogins($http, 2);

        // other processes serve the cached token without retrying for 5s
        self::assertSame($first->value, $this->source($http, cache: $cache)->token()->value);
        self::wantLogins($http, 2, 'the retry window is shared');

        $this->clock->advance(5);
        self::assertSame($first->value, $this->source($http, cache: $cache)->token()->value);
        self::wantLogins($http, 3);
    }

    public function testSharedRefreshMarker(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $first = $this->source($http, cache: $cache)->token();
        $other = $this->source($http, cache: $cache);
        self::assertSame($first->value, $other->token()->value);

        $issue = FakeHttpClient::issue($this->clock, 600);
        /** @var list<string> $seen */
        $seen = [];
        $http->setHandler(function (RequestInterface $r, int $n) use ($issue, $other, &$seen) {
            // while this process refreshes, another one serves the still valid token
            $seen[] = $other->token()->value;
            return $issue($r, $n);
        });
        $this->clock->advance(9 * 60 + 30);
        $second = $this->source($http, cache: $cache)->token();

        self::assertSame([$first->value], $seen);
        self::assertNotSame($first->value, $second->value);
        self::wantLogins($http, 2, 'only one process refreshed');
        self::assertCount(1, $cache->values, 'the refresh marker is removed after the refresh');
        self::assertSame($second->value, $other->token()->value);
        self::wantLogins($http, 2);
    }

    public function testSharedRefreshMarkerExpires(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $first = $this->source($http, cache: $cache)->token();

        $issue = FakeHttpClient::issue($this->clock, 600);
        $http->setHandler(function () use ($cache) {
            $markers = array_filter($cache->ttls, static fn ($k) => str_ends_with($k, '.state'), ARRAY_FILTER_USE_KEY);
            self::assertSame([30], array_values($markers), 'the refresh marker is short-lived');
            throw new \LogicException('the process died while refreshing');
        });
        $this->clock->advance(9 * 60);
        try {
            $this->source($http, cache: $cache)->token();
        } catch (\LogicException) {
        }
        self::wantLogins($http, 2);

        $http->setHandler($issue);
        self::assertSame($first->value, $this->source($http, cache: $cache)->token()->value);
        self::wantLogins($http, 2, 'another process trusts the marker');

        $this->clock->advance(31); // the marker expired: the refresh is retried
        self::assertNotSame($first->value, $this->source($http, cache: $cache)->token()->value);
        self::wantLogins($http, 3);
    }

    public function testSharedCacheIgnoresBadEntriesAndFailures(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $this->source($http, cache: $cache)->token();
        $key = (string) array_key_first($cache->values);

        $cache->values[$key] = ['token' => 'x', 'expiresAt' => 'soon'];
        $this->source($http, cache: $cache)->token();
        self::wantLogins($http, 2);

        $cache->broken = true;
        $ts = $this->source($http, cache: $cache);
        $ts->token();
        $ts->token();
        self::wantLogins($http, 3, 'a broken cache falls back to the in-memory cache');
    }

    public function testCustomCacheKey(): void
    {
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 600));
        $ts = new TokenSource(self::ADDR, new LoginOptions(
            credentials: new Credentials('AKIDTEST', 'secret'),
            httpClient: $http,
            clock: $this->clock,
        ), $cache, 'my-key');
        $ts->token();
        self::assertSame(['my-key'], array_keys($cache->values));
    }

    public function testGuzzleMiddleware(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 3600));
        $ts = $this->source($http);

        /** @var list<RequestInterface> $sent */
        $sent = [];
        $mock = new MockHandler([new Response(200), new Response(204)]);
        $stack = HandlerStack::create($mock);
        $stack->push($ts->middleware());
        $stack->push(Middleware::mapRequest(static function (RequestInterface $r) use (&$sent): RequestInterface {
            $sent[] = $r;
            return $r;
        }));
        $client = new GuzzleClient(['handler' => $stack]);

        $client->get('https://api.example.com/a', ['headers' => ['X-Original' => '1']]);
        $client->get('https://api.example.com/b');

        $want = 'Bearer ' . $ts->token()->value;
        self::assertCount(2, $sent);
        foreach ($sent as $request) {
            self::assertSame($want, $request->getHeaderLine('Authorization'));
        }
        self::assertSame('1', $sent[0]->getHeaderLine('X-Original'));
        self::wantLogins($http, 1);
    }

    public function testGuzzleMiddlewareLoginFailure(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::fail(401, ''));
        $mock = new MockHandler([new Response(200)]);
        $stack = HandlerStack::create($mock);
        $stack->push($this->source($http)->middleware());
        $client = new GuzzleClient(['handler' => $stack]);

        $error = null;
        try {
            $client->get('https://api.example.com/');
        } catch (\Throwable $e) {
            $error = $e;
        }
        self::assertInstanceOf(LoginException::class, $error);
        self::assertSame(401, $error->statusCode);
        self::assertCount(1, $mock, 'the request must not be sent');

        $promise = $client->getAsync('https://api.example.com/');
        $this->expectException(LoginException::class);
        $promise->wait();
    }

    public function testAuthenticatedClient(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::issue($this->clock, 3600));
        $ts = $this->source($http);
        $api = new FakeHttpClient(static fn () => new Response(204));
        $client = new AuthenticatedClient($api, $ts);

        $request = new Request('GET', 'https://api.example.com/', ['X-Original' => '1']);
        self::assertSame(204, $client->sendRequest($request)->getStatusCode());

        self::assertSame('Bearer ' . $ts->token()->value, $api->requests[0]->getHeaderLine('Authorization'));
        self::assertSame('1', $api->requests[0]->getHeaderLine('X-Original'));
        self::assertFalse($request->hasHeader('Authorization'), "the caller's request was modified");
    }

    public function testAuthenticatedClientLoginFailure(): void
    {
        $api = new FakeHttpClient(static fn () => new Response(204));
        $client = new AuthenticatedClient($api, $this->source(new FakeHttpClient(FakeHttpClient::fail(401, ''))));
        try {
            $client->sendRequest(new Request('GET', 'https://api.example.com/'));
            self::fail('expected the login error');
        } catch (LoginException $e) {
            self::assertSame(401, $e->statusCode);
        }
        self::assertSame(0, $api->logins());
    }

    /**
     * Sends $uri through a HandlerStack::create() stack whose first response redirects to
     * $location, and returns the requests that reached the transport.
     *
     * @param \Closure(HandlerStack, TokenSource): void $install
     * @return list<RequestInterface>
     */
    private function redirect(\Closure $install, int $status, string $uri, string $location): array
    {
        $ts = $this->source(new FakeHttpClient(FakeHttpClient::issue($this->clock, 3600)));
        /** @var list<RequestInterface> $sent */
        $sent = [];
        $record = static function (Response $response) use (&$sent): \Closure {
            return static function (RequestInterface $r) use (&$sent, $response): Response {
                $sent[] = $r;
                return $response;
            };
        };
        $mock = new MockHandler([
            $record(new Response($status, ['Location' => $location])),
            $record(new Response(200)),
        ]);
        $stack = HandlerStack::create($mock);
        $install($stack, $ts);
        (new GuzzleClient(['handler' => $stack]))->get($uri);

        self::assertCount(2, $sent);
        self::assertSame('Bearer ' . $ts->token()->value, $sent[0]->getHeaderLine('Authorization'));
        return $sent;
    }

    /** @return iterable<string, array{int}> */
    public static function redirectStatusProvider(): iterable
    {
        yield '302' => [302];
        yield '307' => [307];
    }

    #[DataProvider('redirectStatusProvider')]
    public function testPushToCrossOriginRedirectDropsToken(int $status): void
    {
        $sent = $this->redirect(
            static fn (HandlerStack $stack, TokenSource $ts) => $ts->pushTo($stack),
            $status,
            'https://api.example.com/a',
            'https://other.example.com/b',
        );
        self::assertSame('other.example.com', $sent[1]->getUri()->getHost());
        self::assertFalse($sent[1]->hasHeader('Authorization'));
    }

    /**
     * Guzzle < 7.4.5 kept the Authorization header when only the port changed or on an
     * https -> http downgrade (CVE-2022-31043, CVE-2022-31091).
     *
     * @return iterable<string, array{int, string}>
     */
    public static function sameHostRedirectProvider(): iterable
    {
        foreach ([302, 307] as $status) {
            yield "$status other port" => [$status, 'https://api.example.com:8443/b'];
            yield "$status https to http" => [$status, 'http://api.example.com/b'];
        }
    }

    #[DataProvider('sameHostRedirectProvider')]
    public function testPushToRedirectToOtherPortOrSchemeDropsToken(int $status, string $location): void
    {
        $sent = $this->redirect(
            static fn (HandlerStack $stack, TokenSource $ts) => $ts->pushTo($stack),
            $status,
            'https://api.example.com/a',
            $location,
        );
        self::assertSame($location, (string) $sent[1]->getUri());
        self::assertFalse($sent[1]->hasHeader('Authorization'));
    }

    #[DataProvider('redirectStatusProvider')]
    public function testPushToSameOriginRedirectKeepsToken(int $status): void
    {
        $sent = $this->redirect(
            static fn (HandlerStack $stack, TokenSource $ts) => $ts->pushTo($stack),
            $status,
            'https://api.example.com/a',
            '/b',
        );
        self::assertSame('/b', $sent[1]->getUri()->getPath());
        self::assertSame($sent[0]->getHeaderLine('Authorization'), $sent[1]->getHeaderLine('Authorization'));
    }

    #[DataProvider('redirectStatusProvider')]
    public function testPushedMiddlewareDoesNotLeakOnCrossOriginRedirect(int $status): void
    {
        $sent = $this->redirect(
            static fn (HandlerStack $stack, TokenSource $ts) => $stack->push($ts->middleware()),
            $status,
            'https://api.example.com/a',
            'https://other.example.com/b',
        );
        self::assertSame('other.example.com', $sent[1]->getUri()->getHost());
        self::assertFalse($sent[1]->hasHeader('Authorization'));
    }

    /**
     * Guzzle's PSR-18 sendRequest() does not follow redirects, so with AuthenticatedClient the
     * token never reaches the redirect target, whether same- or cross-origin.
     */
    #[DataProvider('redirectStatusProvider')]
    public function testAuthenticatedGuzzleClientDoesNotFollowRedirects(int $status): void
    {
        $ts = $this->source(new FakeHttpClient(FakeHttpClient::issue($this->clock, 3600)));
        foreach (['https://other.example.com/b', '/b'] as $location) {
            $mock = new MockHandler([new Response($status, ['Location' => $location]), new Response(200)]);
            $client = new AuthenticatedClient(new GuzzleClient(['handler' => HandlerStack::create($mock)]), $ts);

            $response = $client->sendRequest(new Request('GET', 'https://api.example.com/a'));

            self::assertSame($status, $response->getStatusCode());
            self::assertCount(1, $mock, 'the redirect to ' . $location . ' must not be followed');
            self::assertSame('Bearer ' . $ts->token()->value, $mock->getLastRequest()?->getHeaderLine('Authorization'));
        }
    }

    public function testPushToWithoutRedirectMiddleware(): void
    {
        $ts = $this->source(new FakeHttpClient(FakeHttpClient::issue($this->clock, 3600)));
        $mock = new MockHandler([new Response(204)]);
        $stack = new HandlerStack($mock);
        $ts->pushTo($stack);
        (new GuzzleClient(['handler' => $stack]))->get('https://api.example.com/');
        $request = $mock->getLastRequest();
        self::assertNotNull($request);
        self::assertSame('Bearer ' . $ts->token()->value, $request->getHeaderLine('Authorization'));
    }
}
