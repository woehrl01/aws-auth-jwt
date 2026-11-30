<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Tests\Support;

use GuzzleHttp\Psr7\Response;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * A PSR-18 client standing in for the login endpoint. It counts and records requests.
 */
final class FakeHttpClient implements ClientInterface
{
    private int $logins = 0;
    /** @var list<RequestInterface> */
    public array $requests = [];
    /** @var \Closure(RequestInterface, int): ResponseInterface */
    private \Closure $handler;

    /**
     * @param \Closure(RequestInterface, int): ResponseInterface $handler
     */
    public function __construct(\Closure $handler)
    {
        $this->handler = $handler;
    }

    /**
     * @param \Closure(RequestInterface, int): ResponseInterface $handler
     */
    public function setHandler(\Closure $handler): void
    {
        $this->handler = $handler;
    }

    /** The number of requests received so far. */
    public function logins(): int
    {
        return $this->logins;
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;
        return ($this->handler)($request, ++$this->logins);
    }

    /** @return array<string, mixed> */
    public function lastBody(): array
    {
        $last = $this->requests[array_key_last($this->requests) ?? 0];
        $body = json_decode((string) $last->getBody(), true, 512, JSON_THROW_ON_ERROR);
        \assert(is_array($body));
        /** @var array<string, mixed> $body */
        return $body;
    }

    public function lastPath(): string
    {
        return $this->requests[array_key_last($this->requests) ?? 0]->getUri()->getPath();
    }

    /**
     * Unsigned JWT with the given exp (omitted if null) and a marker claim, so tokens of
     * consecutive logins differ, and the given iat (omitted if null).
     */
    public static function fakeJwt(int|float|null $exp, int $n, int|float|null $iat = null): string
    {
        $claims = ['n' => $n];
        if ($exp !== null) {
            $claims['exp'] = $exp;
        }
        if ($iat !== null) {
            $claims['iat'] = $iat;
        }
        $payload = rtrim(strtr(base64_encode(json_encode($claims, JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        return 'eyJhbGciOiJub25lIn0.' . $payload . '.c2ln';
    }

    public static function tokenResponse(string $token): ResponseInterface
    {
        return new Response(200, ['Content-Type' => 'application/json'], json_encode(
            ['auth' => ['client_token' => $token]],
            JSON_THROW_ON_ERROR,
        ));
    }

    /**
     * Issues tokens living for $lifetime seconds from $clock's now, or without exp if 0.
     *
     * @return \Closure(RequestInterface, int): ResponseInterface
     */
    public static function issue(FakeClock $clock, float $lifetime): \Closure
    {
        return static function (RequestInterface $r, int $n) use ($clock, $lifetime): ResponseInterface {
            $exp = $lifetime !== 0.0 ? (int) ((float) $clock->now()->format('U.u') + $lifetime) : null;
            return self::tokenResponse(self::fakeJwt($exp, $n));
        };
    }

    /**
     * Issues tokens like a server whose clock is $serverAhead seconds ahead of $clock (negative:
     * behind): iat is the server's now, exp $lifetime seconds later.
     *
     * @return \Closure(RequestInterface, int): ResponseInterface
     */
    public static function issueSkewed(FakeClock $clock, float $lifetime, float $serverAhead): \Closure
    {
        return static function (RequestInterface $r, int $n) use ($clock, $lifetime, $serverAhead): ResponseInterface {
            $iat = (int) ((float) $clock->now()->format('U.u') + $serverAhead);
            return self::tokenResponse(self::fakeJwt($iat + (int) $lifetime, $n, $iat));
        };
    }

    /**
     * @return \Closure(RequestInterface, int): ResponseInterface
     */
    public static function fail(int $status, string $body): \Closure
    {
        return static fn (): ResponseInterface => new Response($status, [], $body);
    }
}
