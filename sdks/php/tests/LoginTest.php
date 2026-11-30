<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Tests;

use Aws\Credentials\CredentialProvider;
use Aws\Credentials\Credentials;
use Aws\Exception\CredentialsException as AwsCredentialsException;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\PumpStream;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Woehrl01\AwsAuthJwt\Client;
use Woehrl01\AwsAuthJwt\Exception\AwsAuthJwtException;
use Woehrl01\AwsAuthJwt\Exception\CredentialsException;
use Woehrl01\AwsAuthJwt\Exception\InvalidArgumentException;
use Woehrl01\AwsAuthJwt\Exception\LoginException;
use Woehrl01\AwsAuthJwt\Exception\RuntimeException;
use Woehrl01\AwsAuthJwt\Internal\Login;
use Woehrl01\AwsAuthJwt\LoginOptions;
use Woehrl01\AwsAuthJwt\Tests\Support\FakeHttpClient;
use Woehrl01\AwsAuthJwt\Token;

final class LoginTest extends TestCase
{
    private const SECRET_KEY = 'test-secret-key-do-not-leak';
    private const SESSION_TOKEN = 'test-session-token-do-not-leak';
    private const ADDR = 'https://auth.example.com';

    /**
     * @param array<string, string> $claims
     * @param callable|Credentials|null $credentials
     */
    private static function options(
        FakeHttpClient $http,
        string $audience = LoginOptions::DEFAULT_AUDIENCE,
        array $claims = [],
        callable|Credentials|null $credentials = null,
    ): LoginOptions {
        return new LoginOptions(
            audience: $audience,
            claims: $claims,
            credentials: $credentials ?? new Credentials('AKIDTEST', self::SECRET_KEY, self::SESSION_TOKEN),
            httpClient: $http,
        );
    }

    public function testLoginRequest(): void
    {
        $exp = time() + 3600;
        $http = new FakeHttpClient(
            static fn (RequestInterface $r, int $n) => FakeHttpClient::tokenResponse(FakeHttpClient::fakeJwt($exp, $n)),
        );

        $token = Client::login(self::ADDR, self::options($http, audience: 'aud1', claims: ['team' => 'x']));

        $req = $http->requests[0];
        self::assertSame('PUT', $req->getMethod());
        self::assertSame('https://auth.example.com/v1/auth/aws/login', (string) $req->getUri());
        self::assertSame('application/json', $req->getHeaderLine('Content-Type'));
        self::assertSame('application/json', $req->getHeaderLine('Accept'));

        $body = $http->lastBody();
        self::assertSame('aud1', $body['audience']);
        self::assertSame('aud1', $body['role']);
        self::assertSame('x', $body['team']);
        self::assertSame('POST', $body['iam_http_request_method']);
        foreach (['iam_request_url', 'iam_request_body', 'iam_request_headers'] as $key) {
            self::assertIsString($body[$key]);
            self::assertNotFalse(base64_decode($body[$key], true), $key . ' is not base64');
        }

        self::assertSame(FakeHttpClient::fakeJwt($exp, 1), $token->value);
        self::assertNotNull($token->expiry);
        self::assertSame($exp, $token->expiry->getTimestamp());
        self::assertTrue($token->isValid());
    }

    public function testDefaultAudience(): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse(FakeHttpClient::fakeJwt(time() + 3600, 1)));
        Client::login(self::ADDR, self::options($http));
        $body = $http->lastBody();
        self::assertSame('generic', $body['audience']);
        self::assertSame('generic', $body['role']);
    }

    public function testReservedClaims(): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse('x'));
        foreach (['role', 'audience', 'jwt', 'iam_request_url', ''] as $name) {
            try {
                Client::login(self::ADDR, self::options($http, claims: [$name => 'x']));
                self::fail(sprintf('claim "%s": expected an exception', $name));
            } catch (InvalidArgumentException $e) {
                self::assertStringStartsWith('aws-auth-jwt: ', $e->getMessage());
            }
        }
        self::assertSame(0, $http->logins());
    }

    /**
     * @return iterable<string, array{int, string, bool, string}>
     */
    public static function errorProvider(): iterable
    {
        yield '400' => [400, 'bad', false, 'aws-auth-jwt: login failed: 400 Bad Request: bad'];
        yield '401 empty' => [401, '', false, 'aws-auth-jwt: login failed: 401 Unauthorized'];
        yield '429' => [429, 'slow down', true, 'aws-auth-jwt: login failed: 429 Too Many Requests: slow down'];
        yield '503' => [503, "no signing key available\n", true, 'aws-auth-jwt: login failed: 503 Service Unavailable: no signing key available'];
    }

    #[DataProvider('errorProvider')]
    public function testErrorMapping(int $status, string $body, bool $temporary, string $message): void
    {
        $http = new FakeHttpClient(FakeHttpClient::fail($status, $body));
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected a LoginException');
        } catch (LoginException $e) {
            self::assertSame($status, $e->statusCode);
            self::assertSame(trim($body), $e->responseMessage);
            self::assertSame($temporary, $e->isTemporary());
            self::assertSame($message, $e->getMessage());
            self::assertInstanceOf(AwsAuthJwtException::class, $e);
        }
    }

    public function testErrorMessageTruncation(): void
    {
        self::assertSame(str_repeat('a', 512) . '…', Login::errorMessage(str_repeat('a', 600)));
        self::assertSame(str_repeat('a', 512), Login::errorMessage(' ' . str_repeat('a', 512) . "\n"));
        // a multi-byte character crossing the limit is dropped, not cut in half
        self::assertSame(str_repeat('a', 511) . '…', Login::errorMessage(str_repeat('a', 511) . 'é' . 'bbb'));

        $http = new FakeHttpClient(FakeHttpClient::fail(500, str_repeat('x', 2 << 20)));
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected a LoginException');
        } catch (LoginException $e) {
            self::assertSame(str_repeat('x', 512) . '…', $e->responseMessage);
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function badResponseProvider(): iterable
    {
        yield 'not json' => ['<html>proxy error</html>'];
        yield 'empty token' => ['{"auth":{"client_token":""}}'];
        yield 'no auth' => ['{}'];
        yield 'token not a string' => ['{"auth":{"client_token":42}}'];
        yield 'too large' => ['{"auth":{"client_token":"' . str_repeat('a', Login::MAX_RESPONSE_BYTES) . '"}}'];
    }

    #[DataProvider('badResponseProvider')]
    public function testBadResponse(string $body): void
    {
        $http = new FakeHttpClient(FakeHttpClient::fail(200, $body));
        $this->expectException(RuntimeException::class);
        Client::login(self::ADDR, self::options($http));
    }

    public function testResponseAtTheLimit(): void
    {
        $prefix = '{"auth":{"client_token":"';
        $suffix = '"}}';
        $token = str_repeat('a', Login::MAX_RESPONSE_BYTES - strlen($prefix) - strlen($suffix));
        $http = new FakeHttpClient(FakeHttpClient::fail(200, $prefix . $token . $suffix));
        self::assertSame($token, Client::login(self::ADDR, self::options($http))->value);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function urlProvider(): iterable
    {
        yield 'plain' => ['https://auth.example.com', 'https://auth.example.com/v1/auth/aws/login'];
        yield 'trailing slash' => ['https://auth.example.com/', 'https://auth.example.com/v1/auth/aws/login'];
        yield 'prefix' => ['http://auth.example.com:8080/prefix', 'http://auth.example.com:8080/prefix/v1/auth/aws/login'];
        yield 'query and fragment' => ['https://auth.example.com/prefix/?x=1#frag', 'https://auth.example.com/prefix/v1/auth/aws/login'];
        yield 'upper case scheme' => ['HTTPS://auth.example.com', 'https://auth.example.com/v1/auth/aws/login'];
        yield 'ipv6' => ['http://[::1]:8200', 'http://[::1]:8200/v1/auth/aws/login'];
    }

    #[DataProvider('urlProvider')]
    public function testUrlJoin(string $addr, string $want): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse('t'));
        Client::login($addr, self::options($http));
        self::assertSame($want, (string) $http->requests[0]->getUri());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidUrlProvider(): iterable
    {
        yield 'empty' => [''];
        yield 'no scheme' => ['auth.example.com'];
        yield 'ftp' => ['ftp://auth.example.com'];
        yield 'no host' => ['https://'];
        yield 'path only' => ['/v1/auth'];
    }

    #[DataProvider('invalidUrlProvider')]
    public function testInvalidUrl(string $addr): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse('t'));
        try {
            Client::login($addr, self::options($http));
            self::fail('expected an exception');
        } catch (InvalidArgumentException $e) {
            self::assertStringStartsWith('aws-auth-jwt: invalid server address', $e->getMessage());
        }
        self::assertSame(0, $http->logins());
    }

    public function testNoSecretsInErrors(): void
    {
        $http = new FakeHttpClient(FakeHttpClient::fail(500, 'upstream failed'));
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected an exception');
        } catch (LoginException $e) {
            self::assertStringNotContainsString(self::SECRET_KEY, $e->getMessage());
            self::assertStringNotContainsString(self::SESSION_TOKEN, $e->getMessage());
        }

        // nor a transport error
        $http->setHandler(static function (RequestInterface $r): never {
            throw new ConnectException('cURL error 7: connection refused', $r);
        });
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected an exception');
        } catch (RuntimeException $e) {
            self::assertNotInstanceOf(LoginException::class, $e);
            self::assertSame('aws-auth-jwt: login: cURL error 7: connection refused', $e->getMessage());
            self::assertInstanceOf(ConnectException::class, $e->getPrevious());
            self::assertStringNotContainsString(self::SECRET_KEY, $e->getMessage());
            self::assertStringNotContainsString(self::SESSION_TOKEN, $e->getMessage());
        }
    }

    public function testCredentialsError(): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse('t'));
        $cause = new AwsCredentialsException('no identity');
        $providers = [
            'throws' => static function () use ($cause): never {
                throw $cause;
            },
            'rejected promise' => static fn () => Create::rejectionFor($cause),
            'returns nothing' => static fn () => null,
            'empty credentials' => static fn () => new Credentials('', ''),
        ];
        foreach ($providers as $name => $provider) {
            try {
                Client::login(self::ADDR, self::options($http, credentials: $provider));
                self::fail($name . ': expected a CredentialsException');
            } catch (CredentialsException $e) {
                self::assertStringStartsWith('aws-auth-jwt: no usable AWS credentials', $e->getMessage(), $name);
                if ($name === 'throws' || $name === 'rejected promise') {
                    self::assertSame($cause, $e->getPrevious(), $name);
                    self::assertStringContainsString('no identity', $e->getMessage(), $name);
                }
            }
        }
        self::assertSame(0, $http->logins());
    }

    public function testCredentialProviders(): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse('t'));
        $calls = 0;
        $provider = static function () use (&$calls) {
            ++$calls;
            return Create::promiseFor(new Credentials('AKIDPROMISE', 'secret'));
        };
        $login = new Login(self::options($http, credentials: $provider));
        $login->login(self::ADDR);
        $login->login(self::ADDR);
        // the provider is asked on every login, so rotating credentials keep working
        self::assertSame(2, $calls);
        self::assertStringContainsString('Credential=AKIDPROMISE/', self::authorization($http->lastBody()));

        Client::login(self::ADDR, self::options($http, credentials: CredentialProvider::fromCredentials(new Credentials('AKIDAWS', 'secret'))));
        self::assertStringContainsString('Credential=AKIDAWS/', self::authorization($http->lastBody()));
    }

    public function testParseExpiry(): void
    {
        self::assertSame(1767323045, Token::parseExpiry(FakeHttpClient::fakeJwt(1767323045, 1))?->getTimestamp());
        self::assertSame('1767323045.250000', Token::parseExpiry(FakeHttpClient::fakeJwt(1767323045.25, 1))?->format('U.u'));
        // padding is tolerated
        $padded = 'e30.' . base64_encode('{"exp": 1767323045}') . '.c2ln';
        self::assertStringEndsWith('=', explode('.', $padded)[1]);
        self::assertSame(1767323045, Token::parseExpiry($padded)?->getTimestamp());

        $invalid = [
            '', 'a.b', 'a.!!!.c', 'a.e30.c', 'a.b.c.d',
            FakeHttpClient::fakeJwt(null, 1),
            FakeHttpClient::fakeJwt(0, 1),
            FakeHttpClient::fakeJwt(-5, 1),
            FakeHttpClient::fakeJwt(1e300, 1),
            'a.' . rtrim(base64_encode('{"exp":"1767323045"}'), '=') . '.c',
            'a.' . rtrim(base64_encode('[1]'), '=') . '.c',
            'a.' . base64_encode('{"exp":1}') . 'x+/.c',
        ];
        foreach ($invalid as $jwt) {
            self::assertNull(Token::parseExpiry($jwt), $jwt);
        }
    }

    public function testParseIssuedAt(): void
    {
        self::assertSame(1767320000, Token::parseIssuedAt(FakeHttpClient::fakeJwt(1767323045, 1, 1767320000))?->getTimestamp());
        self::assertSame('1767320000.500000', Token::parseIssuedAt(FakeHttpClient::fakeJwt(null, 1, 1767320000.5))?->format('U.u'));
        $invalid = [
            FakeHttpClient::fakeJwt(1767323045, 1),
            FakeHttpClient::fakeJwt(1767323045, 1, 0),
            FakeHttpClient::fakeJwt(1767323045, 1, 1e300),
            'a.' . rtrim(base64_encode('{"iat":"1767320000"}'), '=') . '.c',
        ];
        foreach ($invalid as $jwt) {
            self::assertNull(Token::parseIssuedAt($jwt), $jwt);
        }
    }

    public function testTokenIsValid(): void
    {
        $now = new \DateTimeImmutable('2026-01-01T00:00:00Z');
        self::assertTrue((new Token('t'))->isValid($now));
        self::assertFalse((new Token(''))->isValid($now));
        self::assertTrue((new Token('t', $now->modify('+1 second')))->isValid($now));
        self::assertFalse((new Token('t', $now))->isValid($now));
    }

    public function testTokenDebugOutputIsRedacted(): void
    {
        $secret = 'eyJhbGciOiJub25lIn0.c2VjcmV0.c2ln';
        $token = new Token($secret, new \DateTimeImmutable('2026-01-02T03:04:05Z'));

        ob_start();
        var_dump($token);
        var_dump(['nested' => $token]);
        $dump = (string) ob_get_clean();
        foreach ([$dump, print_r($token, true), print_r([$token], true)] as $out) {
            self::assertStringNotContainsString($secret, $out);
            self::assertStringNotContainsString('c2VjcmV0', $out);
            self::assertStringContainsString('REDACTED', $out);
        }
        self::assertStringContainsString('2026-01-02T03:04:05', print_r($token, true));
        self::assertSame($secret, $token->value, 'the raw value must stay accessible');
    }

    public function testDefaultHttpClientIsUsedWithoutOne(): void
    {
        // only checks that the defaults can be built; nothing is sent
        $this->expectException(InvalidArgumentException::class);
        Client::login('not-a-url', new LoginOptions(credentials: new Credentials('a', 'b')));
    }

    /** @param array<string, mixed> $body */
    private static function authorization(array $body): string
    {
        self::assertIsString($body['iam_request_headers']);
        $headers = json_decode((string) base64_decode($body['iam_request_headers'], true), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($headers);
        self::assertIsArray($headers['Authorization']);
        self::assertIsString($headers['Authorization'][0]);
        return $headers['Authorization'][0];
    }

    public function testRequestBodyIsReadFromStart(): void
    {
        $http = new FakeHttpClient(static function (): ResponseInterface {
            $response = FakeHttpClient::tokenResponse('tok');
            $response->getBody()->getContents(); // leaves the stream at its end
            return $response;
        });
        self::assertSame('tok', Client::login(self::ADDR, self::options($http))->value);
    }

    public function testDefaultHttpClientStreams(): void
    {
        self::assertSame(
            ['timeout' => LoginOptions::DEFAULT_HTTP_TIMEOUT, 'stream' => true],
            Login::defaultHttpClientConfig(),
        );
        $client = (new \ReflectionProperty(Login::class, 'httpClient'))->getValue(new Login());
        self::assertInstanceOf(GuzzleClient::class, $client);
        self::assertTrue($client->getConfig('stream'));
        self::assertSame(LoginOptions::DEFAULT_HTTP_TIMEOUT, $client->getConfig('timeout'));
    }

    public function testOversizedResponseIsNotReadFully(): void
    {
        $pulled = 0;
        $closed = false;
        $body = FnStream::decorate(
            new PumpStream(static function (int $length) use (&$pulled): string {
                $pulled += $length;
                return str_repeat('a', $length);
            }),
            ['close' => static function () use (&$closed): void {
                $closed = true;
            }],
        );
        $http = new FakeHttpClient(static fn (): ResponseInterface => new Response(200, [], $body));

        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected an exception');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('too large', $e->getMessage());
        }
        self::assertSame(Login::MAX_RESPONSE_BYTES + 1, $pulled);
        self::assertTrue($closed, 'the body must be closed');
    }

    /** @return iterable<string, array{int}> */
    public static function resendStatusProvider(): iterable
    {
        yield '307' => [307];
        yield '308' => [308];
    }

    #[DataProvider('resendStatusProvider')]
    public function testResendsLoginRequestOn307And308(int $status): void
    {
        $http = new FakeHttpClient(static fn (RequestInterface $r, int $n): ResponseInterface => match ($n) {
            1 => new Response($status, ['Location' => '/moved']), // relative
            2 => new Response($status, ['Location' => 'https://auth2.example.com/v2']), // another origin
            default => FakeHttpClient::tokenResponse('a.b.c'),
        });

        self::assertSame('a.b.c', Client::login(self::ADDR, self::options($http))->value);

        self::assertSame(
            ['https://auth.example.com/v1/auth/aws/login', 'https://auth.example.com/moved', 'https://auth2.example.com/v2'],
            array_map(static fn (RequestInterface $r): string => (string) $r->getUri(), $http->requests),
        );
        $first = $http->requests[0];
        foreach ($http->requests as $request) {
            self::assertSame('PUT', $request->getMethod());
            self::assertSame('application/json', $request->getHeaderLine('Content-Type'));
            self::assertSame('application/json', $request->getHeaderLine('Accept'));
            self::assertSame((string) $first->getBody(), (string) $request->getBody());
        }
    }

    /** @return iterable<string, array{int}> */
    public static function getStatusProvider(): iterable
    {
        yield '301' => [301];
        yield '302' => [302];
        yield '303' => [303];
    }

    #[DataProvider('getStatusProvider')]
    public function testContinuesWithGetWithoutBodyOn301To303(int $status): void
    {
        $http = new FakeHttpClient(static fn (RequestInterface $r, int $n): ResponseInterface => $n === 1
            ? new Response($status, ['Location' => 'https://auth.example.com/elsewhere'])
            : FakeHttpClient::tokenResponse('a.b.c'));

        Client::login(self::ADDR, self::options($http));

        self::assertCount(2, $http->requests);
        $second = $http->requests[1];
        self::assertSame('GET', $second->getMethod());
        self::assertSame('/elsewhere', $second->getUri()->getPath());
        self::assertFalse($second->hasHeader('Content-Type'));
        self::assertSame('', (string) $second->getBody());
    }

    /** @return iterable<string, array{int}> */
    public static function redirectStatusProvider(): iterable
    {
        yield from self::getStatusProvider();
        yield from self::resendStatusProvider();
    }

    /** The signed, replayable login request is never resent in plain text. */
    #[DataProvider('redirectStatusProvider')]
    public function testRefusesRedirectFromHttpsToHttp(int $status): void
    {
        $http = new FakeHttpClient(static fn (): ResponseInterface => new Response($status, [
            'Location' => 'http://auth.example.com/v1/auth/aws/login',
        ]));
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected an exception');
        } catch (RuntimeException $e) {
            self::assertNotInstanceOf(LoginException::class, $e);
            self::assertSame('aws-auth-jwt: login: refusing to follow redirect from https to http', $e->getMessage());
        }
        self::assertCount(1, $http->requests);
    }

    public function testFollowsHttpToHttpsRedirect(): void
    {
        $http = new FakeHttpClient(static fn (RequestInterface $r, int $n): ResponseInterface => $n === 1
            ? new Response(308, ['Location' => 'https://auth.example.com/v1/auth/aws/login'])
            : FakeHttpClient::tokenResponse('a.b.c'));
        self::assertSame('a.b.c', Client::login('http://auth.example.com', self::options($http))->value);
        self::assertSame('https', $http->requests[1]->getUri()->getScheme());
    }

    public function testStopsAfter10Redirects(): void
    {
        $http = new FakeHttpClient(static fn (): ResponseInterface => new Response(307, ['Location' => '/again']));
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected an exception');
        } catch (RuntimeException $e) {
            self::assertSame('aws-auth-jwt: login: stopped after 10 redirects', $e->getMessage());
        }
        self::assertSame(10, $http->logins());
    }

    public function testReturnsRedirectWithoutLocationAsIs(): void
    {
        $http = new FakeHttpClient(static fn (): ResponseInterface => new Response(302, [], 'moved'));
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected a LoginException');
        } catch (LoginException $e) {
            self::assertSame(302, $e->statusCode);
            self::assertSame('moved', $e->responseMessage);
        }
        self::assertCount(1, $http->requests);
    }

    /**
     * The default client (Guzzle via PSR-18 sendRequest(), which disables allow_redirects)
     * does not follow redirects itself, so the SDK's own checks apply. The stack includes
     * Guzzle's redirect middleware, as in production.
     */
    public function testDefaultHttpClientRedirects(): void
    {
        $mock = new MockHandler([
            new Response(307, ['Location' => 'https://auth.example.com/other']),
            FakeHttpClient::tokenResponse('tok'),
            new Response(307, ['Location' => 'http://auth.example.com/other']),
            FakeHttpClient::tokenResponse('tok'),
        ]);
        $client = new GuzzleClient(Login::defaultHttpClientConfig() + ['handler' => HandlerStack::create($mock)]);
        $options = new LoginOptions(credentials: new Credentials('a', 'b'), httpClient: $client);

        self::assertSame('tok', Client::login(self::ADDR, $options)->value);
        self::assertSame('/other', $mock->getLastRequest()?->getUri()->getPath());
        self::assertSame('PUT', $mock->getLastRequest()->getMethod());

        try {
            Client::login(self::ADDR, $options);
            self::fail('expected an exception');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('refusing to follow redirect from https to http', $e->getMessage());
        }
        self::assertCount(1, $mock, 'the redirect to http must not be followed');
        self::assertSame('https', $mock->getLastRequest()?->getUri()->getScheme());
    }

    /**
     * A body stream that returns $first and then fails, like a connection reset mid-body.
     */
    private static function failingBody(string $first): FnStream
    {
        $reads = 0;
        return new FnStream([
            'isSeekable' => static fn (): bool => false,
            'eof' => static fn (): bool => false,
            'read' => static function () use (&$reads, $first): string {
                if ($reads++ === 0) {
                    return $first;
                }
                throw new \RuntimeException('connection reset');
            },
            'close' => static function (): void {
            },
        ]);
    }

    public function testErrorStatusWinsOverBodyReadFailure(): void
    {
        $http = new FakeHttpClient(static fn (): ResponseInterface => new Response(503, [], self::failingBody('upstream unavail')));
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected a LoginException');
        } catch (LoginException $e) {
            self::assertSame(503, $e->statusCode);
            self::assertSame('upstream unavail', $e->responseMessage);
            self::assertTrue($e->isTemporary());
        }
    }

    public function testSuccessBodyReadFailureIsTransportError(): void
    {
        $http = new FakeHttpClient(static fn (): ResponseInterface => new Response(200, [], self::failingBody('{"auth":')));
        try {
            Client::login(self::ADDR, self::options($http));
            self::fail('expected a RuntimeException');
        } catch (RuntimeException $e) {
            self::assertNotInstanceOf(LoginException::class, $e);
            self::assertSame('aws-auth-jwt: read login response: connection reset', $e->getMessage());
            self::assertInstanceOf(\RuntimeException::class, $e->getPrevious());
        }
    }

    /** @return iterable<string, array{array<string, string|false>, string|null, string}> */
    public static function regionProvider(): iterable
    {
        $none = ['AWS_REGION' => false, 'AWS_DEFAULT_REGION' => false];
        yield 'nothing configured' => [$none, null, 'us-east-1'];
        yield 'AWS_REGION' => [['AWS_REGION' => 'eu-west-1', 'AWS_DEFAULT_REGION' => 'eu-central-1'], "[default]\nregion = ap-south-1\n", 'eu-west-1'];
        yield 'AWS_DEFAULT_REGION' => [['AWS_REGION' => false, 'AWS_DEFAULT_REGION' => 'eu-central-1'], "[default]\nregion = ap-south-1\n", 'eu-central-1'];
        yield 'shared config' => [$none, "[default]\nregion = ap-south-1\n", 'ap-south-1'];
        yield 'shared config without region' => [$none, "[default]\noutput = json\n", 'us-east-1'];
    }

    /**
     * @param array<string, string|false> $env
     */
    #[DataProvider('regionProvider')]
    public function testDefaultProviderRegion(array $env, ?string $configFile, string $want): void
    {
        $dir = sys_get_temp_dir() . '/aws-auth-jwt-test-' . bin2hex(random_bytes(4));
        mkdir($dir);
        $file = $dir . '/config';
        if ($configFile !== null) {
            file_put_contents($file, $configFile);
        }
        $env += ['AWS_CONFIG_FILE' => $file, 'AWS_PROFILE' => false];
        $saved = [];
        foreach ($env as $name => $value) {
            $saved[$name] = getenv($name);
            putenv($value === false ? $name : $name . '=' . $value);
        }
        try {
            self::assertSame(['region' => $want], Login::defaultProviderConfig());
        } finally {
            foreach ($saved as $name => $value) {
                putenv($value === false ? $name : $name . '=' . $value);
            }
            @unlink($file);
            rmdir($dir);
        }
    }
}
