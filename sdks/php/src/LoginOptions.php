<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt;

use Aws\Credentials\CredentialsInterface;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * Options for {@see Client::login()} and {@see TokenSource}. Use named arguments:
 *
 *     new LoginOptions(audience: 'billing', iamServerId: 'auth.example.com')
 */
final class LoginOptions
{
    /** The audience the server uses when none is requested. */
    public const DEFAULT_AUDIENCE = 'generic';

    /** Timeout of the default HTTP client in seconds. */
    public const DEFAULT_HTTP_TIMEOUT = 30;

    /** The conventional path of a projected service account token for {@see $kubernetesTokenFile}. */
    public const DEFAULT_KUBERNETES_TOKEN_FILE = '/var/run/secrets/aws-auth-jwt/token';

    /**
     * Where the AWS credentials come from: null for the AWS SDK's default provider chain,
     * a provider callable (as returned by {@see \Aws\Credentials\CredentialProvider}) that
     * returns a promise of / or a {@see CredentialsInterface}, or static credentials.
     * Providers are asked on every login; wrap ones that do not cache in
     * {@see \Aws\Credentials\CredentialProvider::memoize()}.
     */
    public readonly \Closure|CredentialsInterface|null $credentials;

    /**
     * @param string                       $audience       the requested audience (the token's aud claim). It is
     *                                                     sent as both "audience" and "role", so policies written
     *                                                     against either field keep working.
     * @param array<string, string>        $claims         requested claims; the server's policy sees them as
     *                                                     input.requested.<name> and decides which end up in the
     *                                                     token. Names starting with "iam_" and the names
     *                                                     "audience", "role" and "jwt" are reserved.
     * @param string                       $iamServerId    adds the signed X-Vault-AWS-IAM-Server-ID header. It must
     *                                                     match the server's IAM_SERVER_ID, if the server sets one.
     * @param callable|CredentialsInterface|null $credentials see {@see $credentials}
     * @param ClientInterface|null         $httpClient     PSR-18 client used to call the server; defaults to Guzzle
     *                                                     with a 30s timeout. The SDK follows redirects itself (at
     *                                                     most 10, never from https to http). A custom client that
     *                                                     follows redirects itself must not follow one from https to
     *                                                     http: for 307/308 it would resend the signed, replayable
     *                                                     login request in plain text.
     * @param RequestFactoryInterface|null $requestFactory PSR-17 factory; defaults to Guzzle's
     * @param StreamFactoryInterface|null  $streamFactory  PSR-17 factory; defaults to Guzzle's
     * @param float                        $refreshBefore  seconds before its expiry a {@see TokenSource} replaces a
     *                                                     token. 0 means the smaller of 60s and 20% of the
     *                                                     token's lifetime. Capped at half the lifetime.
     *                                                     {@see Client::login()} ignores it.
     * @param ClockInterface|null          $clock          the current time (signing time and token caching);
     *                                                     defaults to the system clock. Meant for tests.
     * @param string                       $kubernetesTokenFile if set, logs in with the Kubernetes service account
     *                                                     token in this file (usually a projected token, see
     *                                                     {@see DEFAULT_KUBERNETES_TOKEN_FILE}) instead of the AWS
     *                                                     identity: AWS credentials are not resolved and nothing is
     *                                                     signed. The file is read on every login, as the kubelet
     *                                                     rotates it.
     */
    public function __construct(
        public readonly string $audience = self::DEFAULT_AUDIENCE,
        public readonly array $claims = [],
        public readonly string $iamServerId = '',
        callable|CredentialsInterface|null $credentials = null,
        public readonly ?ClientInterface $httpClient = null,
        public readonly ?RequestFactoryInterface $requestFactory = null,
        public readonly ?StreamFactoryInterface $streamFactory = null,
        public readonly float $refreshBefore = 0.0,
        public readonly ?ClockInterface $clock = null,
        public readonly string $kubernetesTokenFile = '',
    ) {
        $this->credentials = is_callable($credentials) ? \Closure::fromCallable($credentials) : $credentials;
    }
}
