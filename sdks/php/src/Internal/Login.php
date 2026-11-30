<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Internal;

use Aws\Configuration\ConfigurationResolver;
use Aws\Credentials\CredentialProvider;
use Aws\Credentials\CredentialsInterface;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Woehrl01\AwsAuthJwt\Exception\CredentialsException;
use Woehrl01\AwsAuthJwt\Exception\InvalidArgumentException;
use Woehrl01\AwsAuthJwt\Exception\LoginException;
use Woehrl01\AwsAuthJwt\Exception\RuntimeException;
use Woehrl01\AwsAuthJwt\LoginOptions;
use Woehrl01\AwsAuthJwt\Token;

/**
 * Performs logins with resolved options. The credentials provider is resolved once and
 * asked on every login, so rotating credentials (IRSA, ECS) keep working.
 *
 * @internal
 */
final class Login
{
    public const PATH = '/v1/auth/aws/login';
    public const KUBERNETES_PATH = '/v1/auth/kubernetes/login';
    /** Caps how much of a response is read. */
    public const MAX_RESPONSE_BYTES = 1 << 20;
    /** Caps the response body kept in a LoginException. */
    public const MAX_ERROR_MESSAGE = 512;
    /** Like Go's net/http: at most 10 requests per login. */
    public const MAX_REQUESTS = 10;
    private const REDIRECT_STATUSES = [301, 302, 303, 307, 308];

    public readonly LoginOptions $options;
    public readonly ClockInterface $clock;
    private readonly ClientInterface $httpClient;
    private readonly RequestFactoryInterface $requestFactory;
    private readonly StreamFactoryInterface $streamFactory;
    /** @var \Closure|CredentialsInterface|null */
    private \Closure|CredentialsInterface|null $provider;

    public function __construct(?LoginOptions $options = null)
    {
        $this->options = $options ?? new LoginOptions();
        $this->clock = $this->options->clock ?? new SystemClock();
        $this->httpClient = $this->options->httpClient
            ?? new GuzzleClient(self::defaultHttpClientConfig());
        $factory = new HttpFactory();
        $this->requestFactory = $this->options->requestFactory ?? $factory;
        $this->streamFactory = $this->options->streamFactory ?? $factory;
        $this->provider = $this->options->credentials;
    }

    /** The region the default credential chain uses for its own STS calls if none is configured. */
    public const FALLBACK_REGION = 'us-east-1';

    /**
     * The config of the default Guzzle client. It streams the response, so that no more than
     * MAX_RESPONSE_BYTES + 1 bytes are downloaded instead of buffering the whole body first.
     *
     * Guzzle does not follow redirects itself: the login is sent with PSR-18 sendRequest(), for
     * which Guzzle disables allow_redirects. {@see send()} follows them, and never resends the
     * signed (replayable) login request to an http:// URL after an https:// one.
     *
     * @return array{timeout: int, stream: true}
     */
    public static function defaultHttpClientConfig(): array
    {
        return ['timeout' => LoginOptions::DEFAULT_HTTP_TIMEOUT, 'stream' => true];
    }

    /**
     * The config of the AWS SDK's default credential chain. Its own STS calls (assume role
     * profiles, web identity / IRSA) need a region: a configured one (AWS_REGION,
     * AWS_DEFAULT_REGION, or the profile's region in the shared config file) is kept,
     * otherwise it falls back to us-east-1, the region the login request is signed for.
     *
     * @return array{region: string}
     */
    public static function defaultProviderConfig(): array
    {
        $region = getenv('AWS_REGION') ?: getenv('AWS_DEFAULT_REGION') ?: null;
        if ($region === null) {
            $ini = ConfigurationResolver::ini('region', 'string');
            $region = is_string($ini) && $ini !== '' ? $ini : self::FALLBACK_REGION;
        }
        return ['region' => $region];
    }

    public function login(string $addr): Token
    {
        $kubernetes = $this->options->kubernetesTokenFile !== '';
        $endpoint = self::loginUrl($addr, $kubernetes ? self::KUBERNETES_PATH : self::PATH);
        $claims = self::validateClaims($this->options->claims);

        $data = $kubernetes
            ? ['jwt' => self::readKubernetesToken($this->options->kubernetesTokenFile)]
            : StsSigner::signedLoginData($this->credentials(), $this->clock->now(), $this->options->iamServerId);
        foreach ($claims as $name => $value) {
            $data[$name] = $value;
        }
        // the server derives aud from audience, falling back to role, and rejects
        // differing values; old servers and policies only know role
        $data['audience'] = $this->options->audience;
        $data['role'] = $this->options->audience;

        try {
            $body = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new InvalidArgumentException('aws-auth-jwt: encode login request: ' . $e->getMessage(), 0, $e);
        }
        $response = $this->send($endpoint, $body);

        [$respBody, $readError] = self::readBody($response);
        $status = $response->getStatusCode();
        // the status decides: a rejected login stays a LoginException even if its body
        // could not be read completely
        if ($status < 200 || $status > 299) {
            throw new LoginException($status, self::errorMessage($respBody));
        }
        if ($readError !== null) {
            throw new RuntimeException('aws-auth-jwt: read login response: ' . $readError->getMessage(), 0, $readError);
        }
        if (strlen($respBody) > self::MAX_RESPONSE_BYTES) {
            throw new RuntimeException('aws-auth-jwt: login response too large');
        }

        try {
            $secret = json_decode($respBody, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new RuntimeException('aws-auth-jwt: decode login response: ' . $e->getMessage(), 0, $e);
        }
        $token = is_array($secret) && is_array($secret['auth'] ?? null) ? ($secret['auth']['client_token'] ?? null) : null;
        if (!is_string($token) || $token === '') {
            throw new RuntimeException('aws-auth-jwt: login response contains no token');
        }
        return Token::fromJwt($token);
    }

    /**
     * PUTs the login request, following redirects itself (PSR-18 clients such as Guzzle's
     * sendRequest() don't): 307/308 resend the request, 301/302/303 continue with a GET without
     * body, like Go's net/http, at most MAX_REQUESTS requests. A redirect from https to anything
     * else is refused: for 307/308 the signed, replayable login request would be sent in plain
     * text. A redirect without Location or to another scheme is returned as is.
     */
    private function send(string $endpoint, string $body): ResponseInterface
    {
        $uri = new Uri($endpoint);
        $method = 'PUT';
        $reqBody = $body;
        for ($requests = 1; ; $requests++) {
            $request = $this->requestFactory->createRequest($method, $uri)
                ->withHeader('Accept', 'application/json');
            if ($reqBody !== null) {
                $request = $request
                    ->withHeader('Content-Type', 'application/json')
                    ->withBody($this->streamFactory->createStream($reqBody));
            }
            try {
                $response = $this->httpClient->sendRequest($request);
            } catch (ClientExceptionInterface $e) {
                throw new RuntimeException('aws-auth-jwt: login: ' . $e->getMessage(), 0, $e);
            }

            $status = $response->getStatusCode();
            $location = $response->getHeaderLine('Location');
            if (!in_array($status, self::REDIRECT_STATUSES, true) || $location === '') {
                return $response;
            }
            try {
                $next = UriResolver::resolve($uri, new Uri($location));
            } catch (\InvalidArgumentException) {
                return $response;
            }
            $scheme = strtolower($next->getScheme());
            if ($uri->getScheme() === 'https' && $scheme !== 'https') {
                $response->getBody()->close();
                throw new RuntimeException('aws-auth-jwt: login: refusing to follow redirect from https to ' . $scheme);
            }
            if ($scheme !== 'http' && $scheme !== 'https') {
                return $response;
            }
            $response->getBody()->close();
            if ($requests >= self::MAX_REQUESTS) {
                throw new RuntimeException(sprintf('aws-auth-jwt: login: stopped after %d redirects', self::MAX_REQUESTS));
            }
            if ($status !== 307 && $status !== 308) {
                $method = 'GET';
                $reqBody = null;
            }
            $uri = $next;
        }
    }

    /**
     * Appends the login path to $addr, keeping a path prefix such as a reverse proxy's.
     * Query and fragment are dropped.
     */
    public static function loginUrl(string $addr, string $path = self::PATH): string
    {
        $u = parse_url($addr);
        $scheme = strtolower((string) ($u['scheme'] ?? ''));
        if ($u === false || ($scheme !== 'http' && $scheme !== 'https') || ($u['host'] ?? '') === '') {
            throw new InvalidArgumentException(sprintf(
                'aws-auth-jwt: invalid server address %s: want http(s)://host',
                json_encode($addr, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
            ));
        }
        $url = $scheme . '://';
        if (isset($u['user'])) {
            $url .= $u['user'] . (isset($u['pass']) ? ':' . $u['pass'] : '') . '@';
        }
        $url .= $u['host'];
        if (isset($u['port'])) {
            $url .= ':' . $u['port'];
        }
        return $url . rtrim($u['path'] ?? '', '/') . $path;
    }

    /**
     * @param array<array-key, mixed> $claims
     * @return array<string, string>
     */
    public static function validateClaims(array $claims): array
    {
        $valid = [];
        foreach ($claims as $name => $value) {
            $name = (string) $name;
            if ($name === '') {
                throw new InvalidArgumentException('aws-auth-jwt: empty claim name');
            }
            if ($name === 'audience' || $name === 'role' || $name === 'jwt' || str_starts_with($name, 'iam_')) {
                throw new InvalidArgumentException(sprintf('aws-auth-jwt: claim name "%s" is reserved', $name));
            }
            if (!is_string($value)) {
                throw new InvalidArgumentException(sprintf('aws-auth-jwt: claim "%s" must be a string', $name));
            }
            $valid[$name] = $value;
        }
        return $valid;
    }

    public static function errorMessage(string $body): string
    {
        $msg = trim($body);
        if (strlen($msg) > self::MAX_ERROR_MESSAGE) {
            $msg = substr($msg, 0, self::MAX_ERROR_MESSAGE);
            // do not cut a UTF-8 sequence in half
            while ($msg !== '' && preg_match('//u', $msg) !== 1) {
                $msg = substr($msg, 0, -1);
            }
            $msg .= '…';
        }
        return $msg;
    }

    /**
     * Reads at most MAX_RESPONSE_BYTES + 1 bytes, so oversized responses are detected, and
     * closes the body so a streamed response is not downloaded further. Returns what was read
     * and the read error, if any.
     *
     * @return array{string, ?\RuntimeException}
     */
    private static function readBody(ResponseInterface $response): array
    {
        $stream = $response->getBody();
        $data = '';
        try {
            if ($stream->isSeekable() && $stream->tell() !== 0) {
                $stream->rewind();
            }
            while (strlen($data) <= self::MAX_RESPONSE_BYTES && !$stream->eof()) {
                $chunk = $stream->read(self::MAX_RESPONSE_BYTES + 1 - strlen($data));
                if ($chunk === '') {
                    break;
                }
                $data .= $chunk;
            }
            return [$data, null];
        } catch (\RuntimeException $e) {
            return [$data, $e];
        } finally {
            $stream->close();
        }
    }

    /**
     * Reads the Kubernetes service account token, on every login: the kubelet replaces it
     * before it expires.
     */
    private static function readKubernetesToken(string $file): string
    {
        $what = 'Kubernetes service account token';
        $error = 'unknown error';
        set_error_handler(static function (int $errno, string $message) use (&$error): bool {
            $error = $message;
            return true;
        });
        try {
            $raw = is_dir($file) ? false : file_get_contents($file);
        } finally {
            restore_error_handler();
        }
        if ($raw === false) {
            if (is_dir($file)) {
                $error = 'is a directory';
            }
            throw new CredentialsException(sprintf('read %s: %s', $file, $error), null, $what);
        }
        $token = trim($raw);
        if ($token === '') {
            throw new CredentialsException(sprintf('token file %s is empty', $file), null, $what);
        }
        return $token;
    }

    private function credentials(): CredentialsInterface
    {
        try {
            $this->provider ??= \Closure::fromCallable(CredentialProvider::defaultProvider(self::defaultProviderConfig()));
            $provider = $this->provider;
            $creds = $provider instanceof CredentialsInterface ? $provider : $provider();
            if ($creds instanceof PromiseInterface) {
                $creds = $creds->wait();
            }
        } catch (\Throwable $e) {
            throw new CredentialsException($e->getMessage(), $e);
        }
        if (!$creds instanceof CredentialsInterface) {
            throw new CredentialsException('the credentials provider returned no credentials');
        }
        if ($creds->getAccessKeyId() === '' || $creds->getSecretKey() === '') {
            throw new CredentialsException('the credentials are empty');
        }
        return $creds;
    }
}
