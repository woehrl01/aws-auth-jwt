<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Woehrl01\AwsAuthJwt\Exception\AwsAuthJwtException;

/**
 * A PSR-18 client that sets "Authorization: Bearer <token>" on every request and then
 * sends it with the wrapped client. The caller's request is not modified.
 *
 * The token goes to every host this client is used for. Redirects are up to the wrapped
 * client: Guzzle's sendRequest() does not follow them. A client that follows redirects
 * itself must remove the Authorization header when redirecting to another origin.
 */
final class AuthenticatedClient implements ClientInterface
{
    public function __construct(
        private readonly ClientInterface $client,
        private readonly TokenSource $tokenSource,
    ) {
    }

    /**
     * @throws AwsAuthJwtException if no token could be obtained (the request is not sent)
     */
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        return $this->client->sendRequest($this->tokenSource->authorize($request));
    }
}
