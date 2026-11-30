using System.Net;
using Microsoft.Extensions.DependencyInjection;

namespace AwsAuthJwt.Tests;

public class HandlerTests
{
    /// <summary>The API behind the handler, recording the Authorization header.</summary>
    private sealed class Api : HttpMessageHandler
    {
        public string? Authorization { get; private set; }

        public string? Original { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Authorization = request.Headers.Authorization?.ToString();
            Original = request.Headers.TryGetValues("X-Original", out var v) ? v.Single() : null;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            SendAsync(request, cancellationToken).GetAwaiter().GetResult();
    }

    private static TokenSource Source(FakeServer server) => new(Fake.Addr, Fake.Options(server, Fake.Clock()));

    [Fact]
    public async Task SetsBearerToken()
    {
        var clock = Fake.Clock();
        var server = new FakeServer(Fake.Issue(clock, TimeSpan.FromHours(1)));
        var source = new TokenSource(Fake.Addr, Fake.Options(server, clock));
        var api = new Api();
        using var http = new HttpClient(new BearerTokenHandler(source, api));

        using var request = new HttpRequestMessage(HttpMethod.Get, "http://api.test/");
        request.Headers.Add("X-Original", "1");
        request.Headers.TryAddWithoutValidation("Authorization", "Basic old");
        using var response = await http.SendAsync(request);

        Assert.Equal("Bearer " + (await source.GetTokenAsync()).Value, api.Authorization);
        Assert.Equal("1", api.Original);

        // the cached token is reused
        using var second = await http.GetAsync(new Uri("http://api.test/"));
        Assert.Equal(1, server.Logins);
    }

#if !LIBRARY_NETSTANDARD2_0 // the netstandard2.0 build cannot override the synchronous DelegatingHandler.Send
    [Fact]
    public void SetsBearerTokenOnSyncSend()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var source = new TokenSource(Fake.Addr, Fake.Options(server));
        var api = new Api();
        using var http = new HttpClient(new BearerTokenHandler(source, api));

        using var response = http.Send(new HttpRequestMessage(HttpMethod.Get, "http://api.test/"));
        Assert.StartsWith("Bearer ey", api.Authorization, StringComparison.Ordinal);
    }
#endif

    [Fact]
    public async Task PropagatesLoginError()
    {
        var server = new FakeServer(Fake.Fail(HttpStatusCode.Unauthorized, ""));
        var api = new Api();
        using var http = new HttpClient(new BearerTokenHandler(Source(server), api));

        var e = await Assert.ThrowsAsync<LoginException>(() => http.GetAsync(new Uri("http://api.test/")));
        Assert.Equal(HttpStatusCode.Unauthorized, e.StatusCode);
        Assert.Null(api.Authorization);
    }

    [Fact]
    public async Task HttpClientFactoryIntegration()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var source = Source(server);
        var api = new Api();

        var services = new ServiceCollection();
        services.AddSingleton(source);
        services.AddHttpClient("direct").AddAwsAuthJwt(source).ConfigurePrimaryHttpMessageHandler(() => api);
        services.AddHttpClient("resolved").AddAwsAuthJwt(sp => sp.GetRequiredService<TokenSource>()).ConfigurePrimaryHttpMessageHandler(() => api);
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();
        var expected = "Bearer " + (await source.GetTokenAsync()).Value;

        foreach (var name in new[] { "direct", "resolved" })
        {
            using var response = await factory.CreateClient(name).GetAsync(new Uri("http://api.test/"));
            Assert.Equal(expected, api.Authorization);
        }
        Assert.Equal(1, server.Logins);
    }
}
