<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt;

/**
 * A JWT issued by the aws-auth-jwt server.
 */
final class Token
{
    /**
     * @param string                  $value  the raw JWT, to be sent as bearer token
     * @param \DateTimeImmutable|null $expiry the token's exp claim, or null if it has none. It is read
     *                                        without verifying the signature and only meant for deciding
     *                                        when to get a new token.
     */
    public function __construct(
        public readonly string $value,
        public readonly ?\DateTimeImmutable $expiry = null,
    ) {
    }

    /**
     * Creates a token from a raw JWT, reading its expiry from the (unverified) exp claim.
     */
    public static function fromJwt(string $jwt): self
    {
        return new self($jwt, self::parseExpiry($jwt));
    }

    /**
     * Keeps the value out of var_dump() and print_r() output; read it with {@see $value}.
     *
     * @return array{value: string, expiry: ?string}
     */
    public function __debugInfo(): array
    {
        return ['value' => 'REDACTED', 'expiry' => $this->expiry?->format(\DateTimeInterface::RFC3339_EXTENDED)];
    }

    /**
     * Whether the token is not empty and not expired. A token without expiry is valid.
     */
    public function isValid(?\DateTimeImmutable $now = null): bool
    {
        if ($this->value === '') {
            return false;
        }
        if ($this->expiry === null) {
            return true;
        }
        return ($now ?? new \DateTimeImmutable()) < $this->expiry;
    }

    /**
     * Returns the exp claim of a JWT, or null if it has none or the token is malformed.
     * The signature is not verified.
     */
    public static function parseExpiry(string $jwt): ?\DateTimeImmutable
    {
        return self::parseTime($jwt, 'exp');
    }

    /**
     * Returns the iat claim of a JWT (the server's time when it issued the token), parsed like
     * {@see parseExpiry()}. The signature is not verified.
     */
    public static function parseIssuedAt(string $jwt): ?\DateTimeImmutable
    {
        return self::parseTime($jwt, 'iat');
    }

    /** Reads a NumericDate claim; null if missing, malformed or out of range. */
    private static function parseTime(string $jwt, string $claim): ?\DateTimeImmutable
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }
        $payload = rtrim($parts[1], '=');
        if (preg_match('/^[A-Za-z0-9_-]*$/', $payload) !== 1) {
            return null;
        }
        $json = base64_decode(strtr($payload, '-_', '+/'), true);
        if ($json === false) {
            return null;
        }
        try {
            $claims = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        if (!is_array($claims) || !isset($claims[$claim])) {
            return null;
        }
        $exp = $claims[$claim];
        if (!is_int($exp) && !is_float($exp)) {
            return null;
        }
        $exp = (float) $exp;
        // 253402300799 is 9999-12-31T23:59:59Z, the largest time DateTime formats sanely
        if (!is_finite($exp) || $exp <= 0 || $exp > 253402300799.0) {
            return null;
        }
        $time = \DateTimeImmutable::createFromFormat('U.u', sprintf('%.6F', $exp), new \DateTimeZone('UTC'));
        return $time === false ? null : $time;
    }
}
