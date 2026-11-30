<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Tests;

use PHPUnit\Framework\TestCase;
use Woehrl01\AwsAuthJwt\Client;
use Woehrl01\AwsAuthJwt\Exception\CredentialsException;
use Woehrl01\AwsAuthJwt\Exception\InvalidArgumentException;
use Woehrl01\AwsAuthJwt\LoginOptions;
use Woehrl01\AwsAuthJwt\Tests\Support\ArrayCache;
use Woehrl01\AwsAuthJwt\Tests\Support\FakeClock;
use Woehrl01\AwsAuthJwt\Tests\Support\FakeHttpClient;
use Woehrl01\AwsAuthJwt\TokenSource;

/** Mirrors sdk/kubernetes_test.go. */
final class KubernetesTest extends TestCase
{
    private const ADDR = 'https://auth.example.com';

    private string $dir;
    private int $credentialCalls = 0;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/aws-auth-jwt-test-' . bin2hex(random_bytes(6));
        mkdir($this->dir, 0o700);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->dir);
    }

    private function writeTokenFile(string $content, string $name = 'token'): string
    {
        $file = $this->dir . '/' . $name;
        file_put_contents($file, $content);
        return $file;
    }

    /**
     * @param array<string, string> $claims
     */
    private function options(
        FakeHttpClient $http,
        string $file,
        string $audience = LoginOptions::DEFAULT_AUDIENCE,
        array $claims = [],
        ?FakeClock $clock = null,
    ): LoginOptions {
        return new LoginOptions(
            audience: $audience,
            claims: $claims,
            // must not be asked: a Kubernetes login resolves no AWS credentials
            credentials: function (): never {
                $this->credentialCalls++;
                throw new \RuntimeException('AWS credentials resolved');
            },
            httpClient: $http,
            clock: $clock,
            kubernetesTokenFile: $file,
        );
    }

    public function testDefaultTokenFile(): void
    {
        self::assertSame('/var/run/secrets/aws-auth-jwt/token', LoginOptions::DEFAULT_KUBERNETES_TOKEN_FILE);
    }

    public function testKubernetesLogin(): void
    {
        $exp = time() + 3600;
        $http = new FakeHttpClient(static fn ($r, int $n) => FakeHttpClient::tokenResponse(FakeHttpClient::fakeJwt($exp, $n)));
        $file = $this->writeTokenFile("sa-token-1\n");

        $token = Client::login(self::ADDR . '/prefix', $this->options($http, $file, 'aud1', ['team' => 'x']));

        $request = $http->requests[0];
        self::assertSame('PUT', $request->getMethod());
        self::assertSame('/prefix/v1/auth/kubernetes/login', $request->getUri()->getPath());
        self::assertSame('application/json', $request->getHeaderLine('Content-Type'));
        self::assertSame('application/json', $request->getHeaderLine('Accept'));
        self::assertSame(['jwt' => 'sa-token-1', 'team' => 'x', 'audience' => 'aud1', 'role' => 'aud1'], $http->lastBody());
        foreach (array_keys($http->lastBody()) as $name) {
            self::assertStringStartsNotWith('iam_', $name, 'AWS field in a Kubernetes login');
        }
        self::assertSame($exp, $token->expiry?->getTimestamp());
        self::assertSame(0, $this->credentialCalls);

        // the token file is read on every login, as the kubelet rotates it
        file_put_contents($file, 'sa-token-2');
        Client::login(self::ADDR, $this->options($http, $file));
        self::assertSame('sa-token-2', $http->lastBody()['jwt']);
        self::assertSame('/v1/auth/kubernetes/login', $http->lastPath());
    }

    public function testTokenFileErrors(): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse('t'));
        $files = [
            'missing' => $this->dir . '/missing',
            'empty' => $this->writeTokenFile(" \n"),
            'directory' => $this->dir,
        ];
        foreach ($files as $name => $file) {
            try {
                Client::login(self::ADDR, $this->options($http, $file));
                self::fail($name . ': expected a CredentialsException');
            } catch (CredentialsException $e) {
                self::assertStringStartsWith('aws-auth-jwt: no usable Kubernetes service account token: ', $e->getMessage(), $name);
                self::assertStringContainsString($file, $e->getMessage(), $name);
            }
        }
        self::assertSame(0, $http->logins(), 'server contacted without a token');
        self::assertSame(0, $this->credentialCalls);
    }

    public function testReservedClaim(): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse('t'));
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('aws-auth-jwt: claim name "jwt" is reserved');
        Client::login(self::ADDR, $this->options($http, $this->writeTokenFile('x'), claims: ['jwt' => 'other']));
    }

    public function testTokenSource(): void
    {
        $clock = new FakeClock();
        $http = new FakeHttpClient(FakeHttpClient::issue($clock, 600));
        $file = $this->writeTokenFile('sa-token-1');
        $ts = new TokenSource(self::ADDR, $this->options($http, $file, clock: $clock));

        $first = $ts->token();
        self::assertSame($first, $ts->token());
        self::assertSame(1, $http->logins());

        file_put_contents($file, 'sa-token-2');
        $clock->advance(9 * 60 + 1);
        self::assertNotSame($first->value, $ts->token()->value);
        self::assertSame('sa-token-2', $http->lastBody()['jwt']);
        self::assertSame('/v1/auth/kubernetes/login', $http->lastPath());
    }

    public function testTokenSourceSharedCacheKey(): void
    {
        $clock = new FakeClock();
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($clock, 600));
        $aws = new LoginOptions(
            credentials: new \Aws\Credentials\Credentials('AKIDTEST', 'secret'),
            httpClient: $http,
            clock: $clock,
        );
        $fileA = $this->writeTokenFile('sa-a', 'a');
        $fileB = $this->writeTokenFile('sa-b', 'b');

        $awsToken = (new TokenSource(self::ADDR, $aws, $cache))->token();
        $k8sToken = (new TokenSource(self::ADDR, $this->options($http, $fileA, clock: $clock), $cache))->token();
        $otherToken = (new TokenSource(self::ADDR, $this->options($http, $fileB, clock: $clock), $cache))->token();

        // AWS and Kubernetes logins, and different token files, don't share a token
        self::assertSame(3, $http->logins());
        self::assertCount(3, $cache->values);
        self::assertCount(3, array_unique([$awsToken->value, $k8sToken->value, $otherToken->value]));

        // the same token file does
        $again = (new TokenSource(self::ADDR, $this->options($http, $fileA, clock: $clock), $cache))->token();
        self::assertSame($k8sToken->value, $again->value);
        self::assertSame(3, $http->logins());
    }

    public function testTokenSourceSharesTokenFileError(): void
    {
        $clock = new FakeClock();
        $cache = new ArrayCache();
        $http = new FakeHttpClient(FakeHttpClient::issue($clock, 600));
        $missing = $this->dir . '/missing';

        foreach ([1, 2] as $process) {
            try {
                (new TokenSource(self::ADDR, $this->options($http, $missing, clock: $clock), $cache))->token();
                self::fail('expected a CredentialsException');
            } catch (CredentialsException $e) {
                self::assertStringStartsWith('aws-auth-jwt: no usable Kubernetes service account token: read ', $e->getMessage(), "process $process");
            }
        }
        self::assertSame(0, $http->logins());
    }
}
