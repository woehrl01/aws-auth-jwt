using System.Net.Http.Headers;

namespace AwsAuthJwt;

/// <summary>
/// A <see cref="DelegatingHandler"/> that sets <c>Authorization: Bearer &lt;token&gt;</c> on every
/// request, with the token of a <see cref="TokenSource"/>. Logins use the request's cancellation token.
/// </summary>
/// <remarks>
/// The token goes to every host the client is used for. Redirects are followed by the inner handler
/// (<c>HttpClientHandler</c>/<c>SocketsHttpHandler</c>), which removes the <c>Authorization</c> header
/// on every redirect, so a redirect to another origin never carries the token; a redirect to the same
/// origin does not carry it either.
/// </remarks>
/// <example>
/// <code>
/// var source = new TokenSource("https://auth.example.com");
/// var http = new HttpClient(new BearerTokenHandler(source, new HttpClientHandler()));
/// // or with IHttpClientFactory:
/// services.AddHttpClient("api").AddHttpMessageHandler(() => new BearerTokenHandler(source));
/// </code>
/// </example>
public sealed class BearerTokenHandler : DelegatingHandler
{
    private readonly TokenSource _source;

    /// <summary>Creates a handler without inner handler, for example for <c>AddHttpMessageHandler</c>.</summary>
    public BearerTokenHandler(TokenSource source)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
    }

    /// <summary>Creates a handler that passes requests to <paramref name="innerHandler"/>.</summary>
    public BearerTokenHandler(TokenSource source, HttpMessageHandler innerHandler)
        : base(innerHandler)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
    }

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var token = await _source.GetTokenAsync(cancellationToken).ConfigureAwait(false);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Value);
        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

#if NET5_0_OR_GREATER
    /// <inheritdoc />
    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // the synchronous HttpClient.Send blocks anyway; the library never captures a context
        var token = _source.GetTokenAsync(cancellationToken).ConfigureAwait(false).GetAwaiter().GetResult();
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Value);
        return base.Send(request, cancellationToken);
    }
#endif
}
