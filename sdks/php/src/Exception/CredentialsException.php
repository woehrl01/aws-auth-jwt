<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Exception;

/**
 * The caller's credentials could not be resolved: its AWS credentials, or with
 * {@see \Woehrl01\AwsAuthJwt\LoginOptions::$kubernetesTokenFile} its Kubernetes service
 * account token. The server was not contacted. The cause, if any, is available as
 * {@see getPrevious()}. Retrying rarely helps: the AWS credential chain already retries
 * transient failures itself.
 */
final class CredentialsException extends RuntimeException
{
    /**
     * @param string $detail what went wrong
     * @param string $what   the missing credentials, part of the message
     */
    public function __construct(string $detail, ?\Throwable $previous = null, string $what = 'AWS credentials')
    {
        $message = 'aws-auth-jwt: no usable ' . $what;
        if ($detail !== '') {
            $message .= ': ' . $detail;
        }
        parent::__construct($message, 0, $previous);
    }

    /**
     * Recreates an exception with the given full message (for the shared cache).
     *
     * @internal
     */
    public static function withMessage(string $message): self
    {
        $e = new self('');
        $e->message = $message;
        return $e;
    }
}
