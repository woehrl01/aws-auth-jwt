<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Tests;

use Aws\Credentials\Credentials;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Woehrl01\AwsAuthJwt\Client;
use Woehrl01\AwsAuthJwt\Internal\StsSigner;
use Woehrl01\AwsAuthJwt\LoginOptions;
use Woehrl01\AwsAuthJwt\Tests\Support\FakeClock;
use Woehrl01\AwsAuthJwt\Tests\Support\FakeHttpClient;

/**
 * Reproduces signatures generated with the Go SDK's signedLoginData (see sdks/SPEC.md).
 */
final class SignatureTest extends TestCase
{
    private const SCOPE = 'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, ';

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function fixtureProvider(): iterable
    {
        yield 'no server id' => ['', self::SCOPE
            . 'SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token, '
            . 'Signature=3a5b9da8903b824aa09753aefcc9ff57c5078b49102ded8da20c67a10d630365'];
        yield 'server id' => ['auth.example.com', self::SCOPE
            . 'SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-vault-aws-iam-server-id, '
            . 'Signature=faf96fdb677bbfcce8e840b6ef68c58944f6a5d4dd769583c2d3d5249ff0a38d'];
    }

    #[DataProvider('fixtureProvider')]
    public function testGoFixture(string $serverId, string $authorization): void
    {
        $http = new FakeHttpClient(static fn () => FakeHttpClient::tokenResponse('t'));
        Client::login('https://auth.example.com', new LoginOptions(
            iamServerId: $serverId,
            credentials: new Credentials('AKIDEXAMPLE', 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', 'session-token-example'),
            httpClient: $http,
            // a non-UTC zone must not change the signature
            clock: new FakeClock('2026-11-30T13:00:00+01:00'),
        ));
        $body = $http->lastBody();

        self::assertSame('POST', $body['iam_http_request_method']);
        self::assertSame('aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8=', $body['iam_request_url']);
        self::assertSame('QWN0aW9uPUdldENhbGxlcklkZW50aXR5JlZlcnNpb249MjAxMS0wNi0xNQ==', $body['iam_request_body']);

        $headers = self::headers($body);
        self::assertSame([$authorization], $headers['Authorization']);
        self::assertSame(['20261130T120000Z'], $headers['X-Amz-Date']);
        self::assertSame(['session-token-example'], $headers['X-Amz-Security-Token']);
        self::assertSame(['application/x-www-form-urlencoded; charset=utf-8'], $headers['Content-Type']);
        if ($serverId === '') {
            self::assertArrayNotHasKey(StsSigner::IAM_SERVER_ID_HEADER, $headers);
        } else {
            self::assertSame([$serverId], $headers[StsSigner::IAM_SERVER_ID_HEADER]);
        }
    }

    public function testWithoutSessionToken(): void
    {
        $data = StsSigner::signedLoginData(
            new Credentials('AKIDEXAMPLE', 'secret'),
            new \DateTimeImmutable('2026-01-02T03:04:05Z'),
            'my-server',
        );
        $headers = self::headers($data);
        self::assertArrayNotHasKey('X-Amz-Security-Token', $headers);
        self::assertIsString($headers['Authorization'][0]);
        self::assertStringContainsString(
            'Credential=AKIDEXAMPLE/20260102/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-vault-aws-iam-server-id, ',
            $headers['Authorization'][0],
        );
        self::assertSame(['20260102T030405Z'], $headers['X-Amz-Date']);
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, list<mixed>>
     */
    private static function headers(array $data): array
    {
        self::assertIsString($data['iam_request_headers']);
        $raw = base64_decode($data['iam_request_headers'], true);
        self::assertIsString($raw);
        $headers = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($headers);
        foreach ($headers as $name => $values) {
            self::assertIsString($name);
            self::assertIsList($values);
        }
        /** @var array<string, list<mixed>> $headers */
        return $headers;
    }
}
