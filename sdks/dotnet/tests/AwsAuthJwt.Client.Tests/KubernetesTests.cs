using System.Net;
using Microsoft.Extensions.DependencyInjection;

namespace AwsAuthJwt.Tests;

public sealed class KubernetesTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("aws-auth-jwt-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string WriteTokenFile(string content, string name = "token")
    {
        var file = Path.Combine(_dir, name);
        File.WriteAllText(file, content);
        return file;
    }

    /// <summary>Options logging in with the token file; the AWS credentials fail, so using them is noticed.</summary>
    private static TokenSourceOptions Options(FakeServer server, string file, TimeProvider? time = null)
    {
        var options = Fake.Options(server, time);
        options.KubernetesTokenFile = file;
        options.Credentials = new FailingCredentials(new InvalidOperationException("AWS credentials used"));
        return options;
    }

    [Fact]
    public void DefaultTokenFile() => Assert.Equal("/var/run/secrets/aws-auth-jwt/token", LoginOptions.DefaultKubernetesTokenFile);

    [Fact]
    public async Task Login()
    {
        var exp = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds());
        var server = new FakeServer((_, n, _) => Task.FromResult(Fake.TokenResponse(Fake.Jwt(exp, n))));
        var file = WriteTokenFile("sa-token-1\n");
        var options = Options(server, file);
        options.Audience = "aud1";
        options.Claims = new Dictionary<string, string> { ["team"] = "x" };
        options.IamServerId = "ignored";

        var token = await AwsAuthJwtClient.LoginAsync(Fake.Addr + "/prefix", options);

        var request = server.LastRequest;
        Assert.Equal(HttpMethod.Put, request.Method);
        Assert.Equal("/prefix/v1/auth/kubernetes/login", request.Uri.AbsolutePath);
        Assert.Equal("application/json", request.ContentType);
        Assert.Equal("application/json", request.Accept);
        var body = request.Json;
        Assert.Equal("sa-token-1", body["jwt"].GetString());
        Assert.Equal("aud1", body["audience"].GetString());
        Assert.Equal("aud1", body["role"].GetString());
        Assert.Equal("x", body["team"].GetString());
        Assert.Equal(4, body.Count); // no iam_ fields
        Assert.Equal(exp, token.Expiry);

        // the token file is read on every login, as the kubelet rotates it
        File.WriteAllText(file, "sa-token-2");
        await AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server, file));
        Assert.Equal("/v1/auth/kubernetes/login", server.LastRequest.Uri.AbsolutePath);
        Assert.Equal("sa-token-2", server.LastRequest.Field("jwt"));
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("empty")]
    [InlineData("directory")]
    public async Task TokenFileErrors(string kind)
    {
        var file = kind switch
        {
            "missing" => Path.Combine(_dir, "missing"),
            "empty" => WriteTokenFile(" \n", "empty"),
            _ => _dir,
        };
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));

        var e = await Assert.ThrowsAsync<CredentialsException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server, file)));
        Assert.StartsWith("aws-auth-jwt: no usable credentials: ", e.Message, StringComparison.Ordinal);
        Assert.IsNotType<InvalidOperationException>(e.InnerException); // the AWS credentials were not asked
        await Assert.ThrowsAsync<CredentialsException>(() => new TokenSource(Fake.Addr, Options(server, file)).GetTokenAsync());
        Assert.Equal(0, server.Logins);
    }

    [Fact]
    public async Task ReservedClaim()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var options = Options(server, WriteTokenFile("x"));
        options.Claims = new Dictionary<string, string> { ["jwt"] = "other" };

        await Assert.ThrowsAsync<ArgumentException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, options));
        Assert.Throws<ArgumentException>(() => new TokenSource(Fake.Addr, options));
        Assert.Equal(0, server.Logins);
    }

    [Fact]
    public async Task CallerCancellation()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server, WriteTokenFile("x")), cts.Token));
        Assert.Equal(0, server.Logins);
    }

    [Fact]
    public async Task TokenSourceReadsTheRotatedToken()
    {
        var clock = Fake.Clock();
        var server = new FakeServer(Fake.Issue(clock, TimeSpan.FromMinutes(10)));
        var file = WriteTokenFile("sa-token-1");
        var source = new TokenSource(Fake.Addr, Options(server, file, clock));

        await source.GetTokenAsync();
        Assert.Equal("sa-token-1", server.LastRequest.Field("jwt"));

        File.WriteAllText(file, "sa-token-2");
        clock.Advance(TimeSpan.FromMinutes(9) + TimeSpan.FromSeconds(30)); // in the refresh window
        await source.GetTokenAsync();
        Assert.Equal(2, server.Logins);
        Assert.Equal("/v1/auth/kubernetes/login", server.LastRequest.Uri.AbsolutePath);
        Assert.Equal("sa-token-2", server.LastRequest.Field("jwt"));
    }

    [Fact]
    public async Task HttpClientFactoryIntegration()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var source = new TokenSource(Fake.Addr, Options(server, WriteTokenFile("sa-token")));
        var api = new RecordingApi();

        var services = new ServiceCollection();
        services.AddHttpClient("api").AddAwsAuthJwt(source).ConfigurePrimaryHttpMessageHandler(() => api);
        await using var provider = services.BuildServiceProvider();
        using var response = await provider.GetRequiredService<IHttpClientFactory>().CreateClient("api").GetAsync(new Uri("http://api.test/"));

        Assert.Equal("Bearer " + (await source.GetTokenAsync()).Value, api.Authorization);
        Assert.Equal(1, server.Logins);
        Assert.Equal("/v1/auth/kubernetes/login", server.LastRequest.Uri.AbsolutePath);
        Assert.Equal("sa-token", server.LastRequest.Field("jwt"));
    }

    private sealed class RecordingApi : HttpMessageHandler
    {
        public string? Authorization { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Authorization = request.Headers.Authorization?.ToString();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
