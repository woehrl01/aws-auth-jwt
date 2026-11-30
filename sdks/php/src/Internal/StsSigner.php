<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Internal;

use Aws\Credentials\CredentialsInterface;

/**
 * Builds the signed, never executed sts:GetCallerIdentity request of a login.
 *
 * SigV4 is implemented here instead of using {@see \Aws\Signature\SignatureV4}, because
 * that signer never signs Content-Length and always signs with the current time, so its
 * signatures cannot match the Go SDK's (content-length;content-type;host;x-amz-date...).
 *
 * @internal
 */
final class StsSigner
{
    // The server forwards the signed request to the global STS endpoint, so it must be
    // signed for that host and us-east-1, whatever region the caller uses.
    public const ENDPOINT = 'https://sts.amazonaws.com/';
    public const HOST = 'sts.amazonaws.com';
    public const REGION = 'us-east-1';
    public const SERVICE = 'sts';
    public const BODY = 'Action=GetCallerIdentity&Version=2011-06-15';
    public const CONTENT_TYPE = 'application/x-www-form-urlencoded; charset=utf-8';
    /** Binds a signed login request to a server (see IAM_SERVER_ID). */
    public const IAM_SERVER_ID_HEADER = 'X-Vault-AWS-IAM-Server-ID';

    /**
     * Returns the signed request in the format of the login endpoint. If $iamServerId is
     * not empty, it is added as signed X-Vault-AWS-IAM-Server-ID header.
     *
     * @return array{iam_http_request_method: string, iam_request_url: string, iam_request_headers: string, iam_request_body: string}
     */
    public static function signedLoginData(
        CredentialsInterface $credentials,
        \DateTimeImmutable $signingTime,
        string $iamServerId = '',
    ): array {
        $utc = $signingTime->setTimezone(new \DateTimeZone('UTC'));
        $amzDate = $utc->format('Ymd\THis\Z');
        $date = $utc->format('Ymd');

        // header name => value; the canonical (lower case) names sort like this already
        $headers = [
            'Content-Length' => (string) strlen(self::BODY),
            'Content-Type' => self::CONTENT_TYPE,
            'Host' => self::HOST,
            'X-Amz-Date' => $amzDate,
        ];
        $sessionToken = (string) $credentials->getSecurityToken();
        if ($sessionToken !== '') {
            $headers['X-Amz-Security-Token'] = $sessionToken;
        }
        if ($iamServerId !== '') {
            // set before signing, so the header is part of the signature
            $headers[self::IAM_SERVER_ID_HEADER] = $iamServerId;
        }

        $canonicalHeaders = '';
        $signedHeaders = [];
        foreach ($headers as $name => $value) {
            $lower = strtolower($name);
            $canonicalHeaders .= $lower . ':' . self::canonicalValue($value) . "\n";
            $signedHeaders[] = $lower;
        }
        $signedHeaderList = implode(';', $signedHeaders);

        $canonicalRequest = implode("\n", [
            'POST',
            '/',
            '',
            $canonicalHeaders,
            $signedHeaderList,
            hash('sha256', self::BODY),
        ]);
        $scope = $date . '/' . self::REGION . '/' . self::SERVICE . '/aws4_request';
        $stringToSign = implode("\n", [
            'AWS4-HMAC-SHA256',
            $amzDate,
            $scope,
            hash('sha256', $canonicalRequest),
        ]);

        $key = hash_hmac('sha256', $date, 'AWS4' . $credentials->getSecretKey(), true);
        $key = hash_hmac('sha256', self::REGION, $key, true);
        $key = hash_hmac('sha256', self::SERVICE, $key, true);
        $key = hash_hmac('sha256', 'aws4_request', $key, true);
        $signature = hash_hmac('sha256', $stringToSign, $key);

        $authorization = sprintf(
            'AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s',
            $credentials->getAccessKeyId(),
            $scope,
            $signedHeaderList,
            $signature,
        );

        // like Go's http.Header: name => [value]; Host and Content-Length are implied
        $sent = ['Authorization' => [$authorization]];
        foreach ($headers as $name => $value) {
            if ($name !== 'Host' && $name !== 'Content-Length') {
                $sent[$name] = [$value];
            }
        }

        return [
            'iam_http_request_method' => 'POST',
            'iam_request_url' => base64_encode(self::ENDPOINT),
            'iam_request_headers' => base64_encode(json_encode($sent, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)),
            'iam_request_body' => base64_encode(self::BODY),
        ];
    }

    /** Trims a header value and collapses inner runs of spaces, as SigV4 requires. */
    private static function canonicalValue(string $value): string
    {
        return (string) preg_replace('/ {2,}/', ' ', trim($value, " \t"));
    }
}
