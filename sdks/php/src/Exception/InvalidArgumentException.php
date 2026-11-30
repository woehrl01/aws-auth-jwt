<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Exception;

/**
 * An invalid server address or requested claim. Thrown before any I/O.
 */
final class InvalidArgumentException extends \InvalidArgumentException implements AwsAuthJwtException
{
}
