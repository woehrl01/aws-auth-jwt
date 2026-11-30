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
