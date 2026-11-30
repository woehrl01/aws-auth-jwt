using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Amazon.Runtime;

namespace AwsAuthJwt.Internal;

/// <summary>
/// Builds the signed, never executed sts:GetCallerIdentity request of a login (AWS Signature
/// Version 4). The signed headers match the Go SDK byte for byte.
/// </summary>
internal static class StsLoginSigner
{
    // The server forwards the signed request to the global STS endpoint, so it must be
    // signed for that host and us-east-1, whatever region the caller uses.
    internal const string StsEndpoint = "https://sts.amazonaws.com/";
    internal const string StsHost = "sts.amazonaws.com";
    internal const string StsRegion = "us-east-1";
    internal const string StsService = "sts";
    internal const string StsLoginBody = "Action=GetCallerIdentity&Version=2011-06-15";
    internal const string StsContentType = "application/x-www-form-urlencoded; charset=utf-8";

    /// <summary>Binds a signed login request to a server (see the server's IAM_SERVER_ID).</summary>
    internal const string IamServerIdHeader = "X-Vault-AWS-IAM-Server-ID";

    private const string Algorithm = "AWS4-HMAC-SHA256";

    /// <summary>The iam_* fields of a login request, already base64 encoded.</summary>
    internal sealed record SignedLoginData(string Method, string Url, string Headers, string Body, string Authorization);

    internal static SignedLoginData Sign(ImmutableCredentials creds, DateTimeOffset signingTime, string? iamServerId)
    {
        var utc = signingTime.UtcDateTime;
        var amzDate = utc.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var date = utc.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var scope = $"{date}/{StsRegion}/{StsService}/aws4_request";
        var body = Encoding.UTF8.GetBytes(StsLoginBody);
        var hasToken = !string.IsNullOrEmpty(creds.Token);
        var hasServerId = !string.IsNullOrEmpty(iamServerId);

        // lower case names in sorted order, as the canonical request requires
        var signed = new List<KeyValuePair<string, string>>
        {
            new("content-length", body.Length.ToString(CultureInfo.InvariantCulture)),
            new("content-type", StsContentType),
            new("host", StsHost),
            new("x-amz-date", amzDate),
        };
        if (hasToken)
        {
            signed.Add(new("x-amz-security-token", creds.Token));
        }
        if (hasServerId)
        {
            signed.Add(new("x-vault-aws-iam-server-id", iamServerId!));
        }

        var canonicalHeaders = new StringBuilder();
        foreach (var h in signed)
        {
            canonicalHeaders.Append(h.Key).Append(':').Append(CanonicalValue(h.Value)).Append('\n');
        }
        var signedHeaders = string.Join(";", signed.Select(h => h.Key));

        var canonicalRequest = string.Join("\n",
            "POST",
            "/",
            "",
            canonicalHeaders.ToString(),
            signedHeaders,
            Hex.Lower(Sha256(body)));
        var stringToSign = string.Join("\n",
            Algorithm,
            amzDate,
            scope,
            Hex.Lower(Sha256(Encoding.UTF8.GetBytes(canonicalRequest))));

        var key = HmacSha256(Encoding.UTF8.GetBytes("AWS4" + creds.SecretKey), date);
        key = HmacSha256(key, StsRegion);
        key = HmacSha256(key, StsService);
        key = HmacSha256(key, "aws4_request");
        var signature = Hex.Lower(HmacSha256(key, stringToSign));

        var authorization = $"{Algorithm} Credential={creds.AccessKey}/{scope}, SignedHeaders={signedHeaders}, Signature={signature}";

        // the same names (Go's canonical header keys) and order as the Go SDK; the server
        // treats them case-insensitively. Host and Content-Length are implied.
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            WriteHeader(w, "Authorization", authorization);
            WriteHeader(w, "Content-Type", StsContentType);
            WriteHeader(w, "X-Amz-Date", amzDate);
            if (hasToken)
            {
                WriteHeader(w, "X-Amz-Security-Token", creds.Token);
            }
            if (hasServerId)
            {
                WriteHeader(w, "X-Vault-Aws-Iam-Server-Id", iamServerId!);
            }
            w.WriteEndObject();
        }

        return new SignedLoginData(
            Method: "POST",
            Url: Convert.ToBase64String(Encoding.UTF8.GetBytes(StsEndpoint)),
            Headers: Convert.ToBase64String(buffer.ToArray()),
            Body: Convert.ToBase64String(body),
            Authorization: authorization);
    }

    private static void WriteHeader(Utf8JsonWriter w, string name, string value)
    {
        w.WriteStartArray(name);
        w.WriteStringValue(value);
        w.WriteEndArray();
    }

    // trims the value and collapses runs of spaces, like the Go SDK's signer
    private static string CanonicalValue(string value)
    {
        var trimmed = value.Trim(' ');
        if (trimmed.IndexOf("  ", StringComparison.Ordinal) < 0)
        {
            return trimmed;
        }
        var sb = new StringBuilder(trimmed.Length);
        foreach (var c in trimmed)
        {
            if (c == ' ' && sb.Length > 0 && sb[sb.Length - 1] == ' ')
            {
                continue;
            }
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static byte[] Sha256(byte[] data)
    {
#if NET8_0_OR_GREATER
        return SHA256.HashData(data);
#else
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
#endif
    }

    private static byte[] HmacSha256(byte[] key, string data)
    {
#if NET8_0_OR_GREATER
        return HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(data));
#else
        using var hmac = new HMACSHA256(key);
        return hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
#endif
    }
}
