using System.Net;

namespace AwsAuthJwt;

/// <summary>
/// Base class of the errors of this library: invalid responses, transport failures and timeouts
/// of a login, and the more specific <see cref="LoginException"/> and <see cref="CredentialsException"/>.
/// </summary>
public class AwsAuthJwtException : Exception
{
    /// <summary>Creates an exception with the given message.</summary>
    public AwsAuthJwtException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with the given message and cause.</summary>
    public AwsAuthJwtException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The server rejected a login (a non-2xx response).</summary>
public sealed class LoginException : AwsAuthJwtException
{
    /// <summary>Creates an exception for a response with the given status and (truncated) body.</summary>
    public LoginException(HttpStatusCode statusCode, string responseMessage)
        : this(statusCode, responseMessage, null)
    {
    }

    internal LoginException(HttpStatusCode statusCode, string responseMessage, string? reasonPhrase)
        : base(FormatMessage(statusCode, responseMessage, reasonPhrase))
    {
        StatusCode = statusCode;
        ResponseMessage = responseMessage;
    }

    /// <summary>
    /// The HTTP status of the response, for example 401 when STS or the server's policy rejected
    /// the identity.
    /// </summary>
    public HttpStatusCode StatusCode { get; }

    /// <summary>The response body, trimmed and truncated to 512 characters; empty if there was none.</summary>
    public string ResponseMessage { get; }

    /// <summary>Whether retrying the same login may succeed (429 and 5xx).</summary>
    public bool IsTransient => (int)StatusCode == 429 || (int)StatusCode >= 500;

    private static string FormatMessage(HttpStatusCode statusCode, string responseMessage, string? reasonPhrase)
    {
        var code = (int)statusCode;
        var text = StatusText(code) ?? reasonPhrase;
        var msg = string.IsNullOrEmpty(text)
            ? $"aws-auth-jwt: login failed: {code}"
            : $"aws-auth-jwt: login failed: {code} {text}";
        return string.IsNullOrEmpty(responseMessage) ? msg : msg + ": " + responseMessage;
    }

    // the reason phrases of Go's http.StatusText for the statuses a login can realistically return
    private static string? StatusText(int code) => code switch
    {
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => null,
    };
}

/// <summary>
/// The caller's AWS credentials (or the Kubernetes service account token of
/// <see cref="LoginOptions.KubernetesTokenFile"/>) could not be resolved, before the server was contacted. The cause is
/// the <see cref="Exception.InnerException"/>. Retrying rarely helps: the AWS credential providers
/// already retry transient failures themselves.
/// </summary>
public sealed class CredentialsException : AwsAuthJwtException
{
    /// <summary>Creates an exception with the given cause.</summary>
    public CredentialsException(Exception? innerException)
        : base(innerException is null ? Prefix : Prefix + ": " + innerException.Message, innerException)
    {
    }

    /// <summary>Creates an exception with the given detail message and cause.</summary>
    public CredentialsException(string detail, Exception? innerException)
        : base(Prefix + ": " + detail, innerException)
    {
    }

    private CredentialsException(string message, Exception? innerException, bool _)
        : base(message, innerException)
    {
    }

    private const string Prefix = "aws-auth-jwt: no usable AWS credentials";

    /// <summary>The Kubernetes service account token could not be read.</summary>
    internal static CredentialsException Kubernetes(string detail, Exception? innerException) =>
        new("aws-auth-jwt: no usable credentials: " + detail, innerException, false);
}
