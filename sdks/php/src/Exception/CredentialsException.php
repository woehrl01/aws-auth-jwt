<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Exception;

/**
 * The caller's AWS credentials could not be resolved; the server was not contacted.
 * The cause is available as {@see getPrevious()}. Retrying rarely helps: the AWS
 * credential chain already retries transient failures itself.
 */
final class CredentialsException extends RuntimeException
{
    public function __construct(string $detail, ?\Throwable $previous = null)
    {
        $message = 'aws-auth-jwt: no usable AWS credentials';
        if ($detail !== '') {
            $message .= ': ' . $detail;
        }
        parent::__construct($message, 0, $previous);
    }
}
