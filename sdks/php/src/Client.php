<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt;

use Woehrl01\AwsAuthJwt\Exception\AwsAuthJwtException;
use Woehrl01\AwsAuthJwt\Exception\CredentialsException;
use Woehrl01\AwsAuthJwt\Exception\InvalidArgumentException;
use Woehrl01\AwsAuthJwt\Exception\LoginException;
use Woehrl01\AwsAuthJwt\Internal\Login;

/**
 * One-shot login. For long-running code use {@see TokenSource}, which caches the token.
 */
final class Client
{
    private function __construct()
    {
    }

    /**
     * Logs in to the aws-auth-jwt server at $addr (for example "https://auth.example.com")
     * with the caller's AWS identity, or with its Kubernetes service account if
     * {@see LoginOptions::$kubernetesTokenFile} is set, and returns the issued token. It does not retry; see
     * {@see LoginException::isTemporary()} and {@see TokenSource}.
     *
     * @throws InvalidArgumentException for an invalid address or claim name (before any I/O)
     * @throws CredentialsException     if no AWS credentials could be resolved, or the Kubernetes token
     *                                  file is unreadable or empty (before any I/O)
     * @throws LoginException           if the server rejected the login
     * @throws AwsAuthJwtException      for transport errors and unusable responses
     */
    public static function login(string $addr, ?LoginOptions $options = null): Token
    {
        return (new Login($options))->login($addr);
    }
}
