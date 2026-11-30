<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Exception;

use GuzzleHttp\Psr7\Response;

/**
 * The server rejected the login (a non-2xx response).
 */
final class LoginException extends RuntimeException
{
    /**
     * @param int    $statusCode    HTTP status of the response, e.g. 401 when STS or the server's policy rejected the identity
     * @param string $responseMessage the (trimmed, truncated) response body, if any
     */
    public function __construct(
        public readonly int $statusCode,
        public readonly string $responseMessage = '',
    ) {
        $message = rtrim(sprintf(
            'aws-auth-jwt: login failed: %d %s',
            $statusCode,
            (new Response($statusCode >= 100 && $statusCode < 600 ? $statusCode : 500))->getReasonPhrase(),
        ));
        if ($responseMessage !== '') {
            $message .= ': ' . $responseMessage;
        }
        parent::__construct($message, $statusCode);
    }

    /**
     * Whether retrying the same login may succeed (429 and 5xx).
     */
    public function isTemporary(): bool
    {
        return $this->statusCode === 429 || $this->statusCode >= 500;
    }
}
