using AwsAuthJwt.Internal;

namespace AwsAuthJwt;

/// <summary>
/// Logs in to an aws-auth-jwt server with the caller's AWS identity, or with its Kubernetes service
/// account if <see cref="LoginOptions.KubernetesTokenFile"/> is set. For long-running services
/// use a <see cref="TokenSource"/>, which caches and refreshes tokens.
/// </summary>
public static class AwsAuthJwtClient
{
    /// <summary>
    /// Logs in to the aws-auth-jwt server at <paramref name="addr"/> (for example
    /// <c>https://auth.example.com</c>, a path prefix is kept) and returns the issued token.
    /// It does not retry; see <see cref="LoginException.IsTransient"/>.
    /// </summary>
    /// <param name="addr">The server's base address, <c>http(s)://host[:port][/prefix]</c>.</param>
    /// <param name="options">Login options; <see langword="null"/> for the defaults.</param>
    /// <param name="cancellationToken">Cancels the login.</param>
    /// <returns>The issued token.</returns>
    /// <exception cref="ArgumentException">The address is invalid or a claim name is reserved (before any I/O).</exception>
    /// <exception cref="CredentialsException">The AWS credentials could not be resolved, or the Kubernetes token file could not be read.</exception>
    /// <exception cref="LoginException">The server rejected the login.</exception>
    /// <exception cref="AwsAuthJwtException">The server could not be reached, timed out or sent an invalid response.</exception>
    public static Task<Token> LoginAsync(string addr, LoginOptions? options = null, CancellationToken cancellationToken = default)
        => new LoginClient(options).LoginAsync(addr, cancellationToken);
}
