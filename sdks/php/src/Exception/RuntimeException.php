<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Exception;

/**
 * A login that could not be completed: transport failure, unusable response or an
 * already expired token. {@see LoginException} and {@see CredentialsException} extend it.
 */
class RuntimeException extends \RuntimeException implements AwsAuthJwtException
{
}
