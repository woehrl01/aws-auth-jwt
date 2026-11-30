using AwsAuthJwt;

// the conventional namespace of IHttpClientBuilder extensions
namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Adds the aws-auth-jwt bearer token to the requests of an <see cref="HttpClient"/> from <c>IHttpClientFactory</c>.</summary>
public static class AwsAuthJwtHttpClientBuilderExtensions
{
    /// <summary>
    /// Sets <c>Authorization: Bearer &lt;token&gt;</c> with a token of <paramref name="source"/> on every
    /// request of the client.
    /// </summary>
    /// <param name="builder">The client builder.</param>
    /// <param name="source">The token source, shared by all handler instances.</param>
    /// <returns>The builder, for chaining.</returns>
    public static IHttpClientBuilder AddAwsAuthJwt(this IHttpClientBuilder builder, TokenSource source)
    {
        _ = builder ?? throw new ArgumentNullException(nameof(builder));
        _ = source ?? throw new ArgumentNullException(nameof(source));
        return builder.AddHttpMessageHandler(() => new BearerTokenHandler(source));
    }

    /// <summary>
    /// Sets <c>Authorization: Bearer &lt;token&gt;</c> with a token of the <see cref="TokenSource"/>
    /// returned by <paramref name="sourceFactory"/> on every request of the client. The factory is
    /// called for every handler instance, so it should return a shared (singleton) source.
    /// </summary>
    /// <param name="builder">The client builder.</param>
    /// <param name="sourceFactory">Returns the token source, for example <c>sp =&gt; sp.GetRequiredService&lt;TokenSource&gt;()</c>.</param>
    /// <returns>The builder, for chaining.</returns>
    public static IHttpClientBuilder AddAwsAuthJwt(this IHttpClientBuilder builder, Func<IServiceProvider, TokenSource> sourceFactory)
    {
        _ = builder ?? throw new ArgumentNullException(nameof(builder));
        _ = sourceFactory ?? throw new ArgumentNullException(nameof(sourceFactory));
        return builder.AddHttpMessageHandler(sp => new BearerTokenHandler(sourceFactory(sp)));
    }
}
