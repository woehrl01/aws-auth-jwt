using System.Net;
using AwsAuthJwt.Internal;

namespace AwsAuthJwt.Tests;

public class RedirectTests
{
    private static HttpResponseMessage Redirect(int status, string location)
    {
        var response = new HttpResponseMessage((HttpStatusCode)status);
        response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
        return response;
    }

    /// <summary>A login client over the fake server that follows redirects like the one with the default HttpClient.</summary>
    private static LoginClient Following(FakeServer server) => new(Fake.Options(server)) { FollowRedirects = true };

    [Fact]
    public void DefaultClientFollowsRedirectsItself()
    {
        Assert.True(new LoginClient(new LoginOptions()).FollowRedirects);
        Assert.False(new LoginClient(new LoginOptions { HttpClient = new HttpClient() }).FollowRedirects);
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    public async Task RefusesDowngrade(int status)
    {
        var server = new FakeServer((_, _, _) => Task.FromResult(Redirect(status, "http://auth.test/v1/auth/aws/login")));

        var e = await Assert.ThrowsAsync<AwsAuthJwtException>(() => Following(server).LoginAsync("https://auth.test", default));
        Assert.Equal("aws-auth-jwt: refusing to follow redirect from https to http", e.Message);
        Assert.Equal(1, server.Logins);
    }

    [Theory]
    [InlineData(307)]
    [InlineData(308)]
    public async Task ResendsBodyOnSameSchemeRedirect(int status)
    {
        var server = new FakeServer((request, n, _) => Task.FromResult(n == 1
            ? Redirect(status, "/moved/login")
            : Fake.TokenResponse(Fake.Jwt(null, n))));

        var token = await Following(server).LoginAsync("https://auth.test", default);

        Assert.Equal(Fake.Jwt(null, 2), token.Value);
        Assert.Equal(2, server.Logins);
        var second = server.LastRequest;
        Assert.Equal(HttpMethod.Put, second.Method);
        Assert.Equal(new Uri("https://auth.test/moved/login"), second.Uri);
        Assert.Equal("application/json", second.ContentType);
        Assert.Equal("application/json", second.Accept);
        Assert.Equal("generic", second.Field("audience"));
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    public async Task OtherRedirectsBecomeGet(int status)
    {
        var server = new FakeServer((_, n, _) => Task.FromResult(n == 1
            ? Redirect(status, "https://other.test/login")
            : Fake.TokenResponse(Fake.Jwt(null, n))));

        await Following(server).LoginAsync("https://auth.test", default);

        var second = server.LastRequest;
        Assert.Equal(HttpMethod.Get, second.Method);
        Assert.Equal(new Uri("https://other.test/login"), second.Uri);
        Assert.Equal("", second.Body);
        Assert.Null(second.ContentType);
    }

    [Fact]
    public async Task UpgradeIsFollowed()
    {
        var server = new FakeServer((_, n, _) => Task.FromResult(n == 1
            ? Redirect(307, "https://auth.test/v1/auth/aws/login")
            : Fake.TokenResponse(Fake.Jwt(null, n))));

        await Following(server).LoginAsync("http://auth.test", default);
        Assert.Equal(Uri.UriSchemeHttps, server.LastRequest.Uri.Scheme);
    }

    [Fact]
    public async Task StopsAfterTenRedirects()
    {
        var server = new FakeServer((_, n, _) => Task.FromResult(Redirect(307, "/r" + n)));

        var e = await Assert.ThrowsAsync<AwsAuthJwtException>(() => Following(server).LoginAsync(Fake.Addr, default));
        Assert.Equal("aws-auth-jwt: login: stopped after 10 redirects", e.Message);
        Assert.Equal(11, server.Logins);
    }

    [Fact]
    public async Task RedirectWithoutLocationIsLoginError()
    {
        var server = new FakeServer(Fake.Fail(HttpStatusCode.TemporaryRedirect, "elsewhere"));

        var e = await Assert.ThrowsAsync<LoginException>(() => Following(server).LoginAsync(Fake.Addr, default));
        Assert.Equal(HttpStatusCode.TemporaryRedirect, e.StatusCode);
    }

    [Fact]
    public async Task CustomClientRedirectsAreNotFollowed()
    {
        // a custom client decides itself; one that does not follow returns the redirect
        var server = new FakeServer((_, _, _) => Task.FromResult(Redirect(307, "/elsewhere")));

        var e = await Assert.ThrowsAsync<LoginException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Fake.Options(server)));
        Assert.Equal(HttpStatusCode.TemporaryRedirect, e.StatusCode);
        Assert.Equal(1, server.Logins);
    }

    [Fact]
    public async Task DefaultClientOverLoopback()
    {
        // the real default HttpClient: 307 resends the PUT with its body, 302 becomes a GET
        // (HttpClientHandler would keep the PUT for a 302, so the redirect is followed by the library)
        LoopbackServer? self = null;
        using var server = new LoopbackServer((request, response) =>
        {
            switch (request.Path)
            {
                case "/v1/auth/aws/login":
                    LoopbackServer.Redirect(response, 307, new Uri("/second", UriKind.Relative));
                    break;
                case "/second":
                    LoopbackServer.Redirect(response, 302, self!.At("/third"));
                    break;
                default:
                    LoopbackServer.Write(response, """{"auth":{"client_token":"tok"}}""");
                    break;
            }
        });
        self = server;

        var token = await AwsAuthJwtClient.LoginAsync(server.Url.ToString(), new LoginOptions { Credentials = Fake.Credentials });

        Assert.Equal("tok", token.Value);
        var requests = server.Requests;
        Assert.Equal(["PUT /v1/auth/aws/login", "PUT /second", "GET /third"], requests.Select(r => r.Method + " " + r.Path));
        Assert.Equal(requests[0].Body, requests[1].Body);
        Assert.Contains("iam_request_headers", requests[1].Body, StringComparison.Ordinal);
        Assert.Equal("application/json", requests[1].ContentType);
        Assert.Equal("", requests[2].Body);
    }
}
