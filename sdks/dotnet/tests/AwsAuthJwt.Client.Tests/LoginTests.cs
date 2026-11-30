using System.Net;
using System.Text.Json;

namespace AwsAuthJwt.Tests;

public class LoginTests
{
    private static TokenSourceOptions Options(FakeServer server) => Fake.Options(server);

    [Fact]
    public async Task Request()
    {
        var exp = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds());
        var server = new FakeServer((_, n, _) => Task.FromResult(Fake.TokenResponse(Fake.Jwt(exp, n))));
        var options = Options(server);
        options.Audience = "aud1";
        options.Claims = new Dictionary<string, string> { ["team"] = "x" };

        var token = await AwsAuthJwtClient.LoginAsync(Fake.Addr, options);

        var request = server.LastRequest;
        Assert.Equal(HttpMethod.Put, request.Method);
        Assert.Equal("/v1/auth/aws/login", request.Uri.AbsolutePath);
        Assert.Equal("application/json", request.ContentType);
        Assert.Equal("application/json", request.Accept);

        var body = request.Json;
        Assert.Equal("aud1", body["audience"].GetString());
        Assert.Equal("aud1", body["role"].GetString());
        Assert.Equal("x", body["team"].GetString());
        Assert.Equal("POST", body["iam_http_request_method"].GetString());
        foreach (var key in new[] { "iam_request_url", "iam_request_body", "iam_request_headers" })
        {
            Assert.Equal(JsonValueKind.String, body[key].ValueKind);
        }
        Assert.Equal(7, body.Count);

        var headers = request.SignedHeaders;
        Assert.StartsWith("AWS4-HMAC-SHA256 Credential=AKIDTEST/", headers["Authorization"][0], StringComparison.Ordinal);
        Assert.Equal([Fake.SessionToken], headers["X-Amz-Security-Token"]);
        Assert.False(headers.ContainsKey("X-Vault-Aws-Iam-Server-Id"));

        Assert.Equal(Fake.Jwt(exp, 1), token.Value);
        Assert.Equal(exp, token.Expiry);
        Assert.True(token.IsValid);
    }

    [Fact]
    public async Task DefaultAudience()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        await AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server));

        var body = server.LastRequest.Json;
        Assert.Equal("generic", body["audience"].GetString());
        Assert.Equal("generic", body["role"].GetString());
    }

    [Fact]
    public async Task IamServerIdIsSigned()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var options = Options(server);
        options.IamServerId = "my-server";
        await AwsAuthJwtClient.LoginAsync(Fake.Addr, options);

        var headers = server.LastRequest.SignedHeaders;
        Assert.Equal(["my-server"], headers["X-Vault-Aws-Iam-Server-Id"]);
        Assert.Contains(";x-vault-aws-iam-server-id,", headers["Authorization"][0], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("role")]
    [InlineData("audience")]
    [InlineData("jwt")]
    [InlineData("iam_request_url")]
    [InlineData("iam_x")]
    [InlineData("")]
    public async Task ReservedClaim(string name)
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var options = Options(server);
        options.Claims = new Dictionary<string, string> { [name] = "x" };

        var e = await Assert.ThrowsAsync<ArgumentException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, options));
        Assert.StartsWith("aws-auth-jwt: ", e.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => new TokenSource(Fake.Addr, options));
        Assert.Equal(0, server.Logins);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "bad", false, "aws-auth-jwt: login failed: 400 Bad Request: bad")]
    [InlineData(HttpStatusCode.Unauthorized, "", false, "aws-auth-jwt: login failed: 401 Unauthorized")]
    [InlineData((HttpStatusCode)429, "slow down", true, "aws-auth-jwt: login failed: 429 Too Many Requests: slow down")]
    [InlineData(HttpStatusCode.ServiceUnavailable, "no signing key available\n", true, "aws-auth-jwt: login failed: 503 Service Unavailable: no signing key available")]
    [InlineData((HttpStatusCode)599, " odd ", true, "aws-auth-jwt: login failed: 599: odd")]
    public async Task ErrorMapping(HttpStatusCode status, string body, bool transient, string message)
    {
        var server = new FakeServer(Fake.Fail(status, body));
        var e = await Assert.ThrowsAsync<LoginException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));

        Assert.Equal(status, e.StatusCode);
        Assert.Equal(body.Trim(), e.ResponseMessage);
        Assert.Equal(transient, e.IsTransient);
        Assert.Equal(message, e.Message);
        Assert.IsAssignableFrom<AwsAuthJwtException>(e);
    }

    [Fact]
    public async Task ErrorMessageIsTruncated()
    {
        var server = new FakeServer(Fake.Fail(HttpStatusCode.Forbidden, "  " + new string('x', 600) + "  "));
        var e = await Assert.ThrowsAsync<LoginException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));
        Assert.Equal(new string('x', 512) + "…", e.ResponseMessage);

        // a surrogate pair is not split
        server.SetResponder(Fake.Fail(HttpStatusCode.Forbidden, new string('x', 511) + "😀" + "tail"));
        e = await Assert.ThrowsAsync<LoginException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));
        Assert.Equal(new string('x', 511) + "…", e.ResponseMessage);
    }

    [Theory]
    [InlineData("<html>proxy error</html>", "decode login response")]
    [InlineData("""{"auth":{"client_token":""}}""", "contains no token")]
    [InlineData("""{"auth":null}""", "contains no token")]
    [InlineData("{}", "contains no token")]
    [InlineData("[]", "contains no token")]
    public async Task BadResponse(string body, string message)
    {
        var server = new FakeServer(Fake.Fail(HttpStatusCode.OK, body));
        var e = await Assert.ThrowsAsync<AwsAuthJwtException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));
        Assert.Contains(message, e.Message, StringComparison.Ordinal);
        Assert.StartsWith("aws-auth-jwt: ", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ResponseIsCapped()
    {
        var server = new FakeServer(Fake.Fail(HttpStatusCode.OK, """{"auth":{"client_token":""" + "\"" + new string('a', 1 << 20) + "\"}}"));
        var e = await Assert.ThrowsAsync<AwsAuthJwtException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));
        Assert.Equal("aws-auth-jwt: login response too large", e.Message);

        // exactly at the cap is fine
        var token = new string('a', (1 << 20) - """{"auth":{"client_token":""}}""".Length);
        server.SetResponder((_, _, _) => Task.FromResult(Fake.TokenResponse(token)));
        Assert.Equal(token, (await AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server))).Value);
    }

    [Theory]
    [InlineData("http://auth.test", "/v1/auth/aws/login")]
    [InlineData("http://auth.test/", "/v1/auth/aws/login")]
    [InlineData("http://auth.test/prefix", "/prefix/v1/auth/aws/login")]
    [InlineData("http://auth.test/prefix/?x=1#frag", "/prefix/v1/auth/aws/login")]
    [InlineData("http://auth.test:8080/a/b//", "/a/b/v1/auth/aws/login")]
    public async Task UrlJoin(string addr, string path)
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        await AwsAuthJwtClient.LoginAsync(addr, Options(server));
        Assert.Equal(path, server.LastRequest.Uri.AbsolutePath);
        Assert.Equal("", server.LastRequest.Uri.Query);
    }

    [Fact]
    public void LoginUrlKeepsHttpsAndPort()
    {
        Assert.Equal("https://auth.example.com/v1/auth/aws/login", Internal.LoginClient.LoginUrl("https://auth.example.com"));
        Assert.Equal("https://auth.example.com:8443/p/v1/auth/aws/login", Internal.LoginClient.LoginUrl("https://auth.example.com:8443/p/"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("auth.example.com")]
    [InlineData("ftp://auth.example.com")]
    [InlineData("https://")]
    [InlineData("/v1/auth")]
    public async Task InvalidAddress(string addr)
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var e = await Assert.ThrowsAsync<ArgumentException>(() => AwsAuthJwtClient.LoginAsync(addr, Options(server)));
        Assert.StartsWith("aws-auth-jwt: invalid server address", e.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => new TokenSource(addr, Fake.Options(server)));
        Assert.Equal(0, server.Logins);
    }

    [Fact]
    public async Task NoSecretsInErrors()
    {
        var server = new FakeServer(Fake.Fail(HttpStatusCode.InternalServerError, "upstream failed"));
        var e = await Assert.ThrowsAsync<LoginException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));
        AssertNoSecrets(e);

        // a transport error must not leak them either
        server.SetResponder((_, _, _) => throw new HttpRequestException("connection refused"));
        var te = await Assert.ThrowsAsync<AwsAuthJwtException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));
        Assert.Equal("aws-auth-jwt: login: connection refused", te.Message);
        Assert.IsType<HttpRequestException>(te.InnerException);
        AssertNoSecrets(te);
    }

    private static void AssertNoSecrets(Exception e)
    {
        var text = e.ToString();
        Assert.DoesNotContain(Fake.SecretKey, text, StringComparison.Ordinal);
        Assert.DoesNotContain(Fake.SessionToken, text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CredentialsError()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var options = Options(server);
        var cause = new InvalidOperationException("no identity");
        options.Credentials = new FailingCredentials(cause);

        var e = await Assert.ThrowsAsync<CredentialsException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, options));
        Assert.Same(cause, e.InnerException);
        Assert.Equal("aws-auth-jwt: no usable AWS credentials: no identity", e.Message);
        Assert.Equal(0, server.Logins);
    }

    [Fact]
    public async Task Timeout()
    {
        var server = new FakeServer(async (_, _, ct) =>
        {
            await Task.Delay(System.Threading.Timeout.Infinite, ct);
            throw new InvalidOperationException("unreachable");
        });
        var options = Options(server);
        options.Timeout = TimeSpan.FromMilliseconds(50);

        var e = await Assert.ThrowsAsync<AwsAuthJwtException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, options));
        Assert.Equal("aws-auth-jwt: login timed out", e.Message);
    }

    [Fact]
    public async Task CallerCancellation()
    {
        var server = new FakeServer(async (_, _, ct) =>
        {
            await Task.Delay(System.Threading.Timeout.Infinite, ct);
            throw new InvalidOperationException("unreachable");
        });
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server), cts.Token));
    }

    [Fact]
    public async Task CallerCancellationWhileResolvingCredentials()
    {
        var server = new FakeServer(Fake.Issue(TimeProvider.System, TimeSpan.FromHours(1)));
        var options = Options(server);
        var credentials = new StalledCredentials(int.MaxValue);
        options.Credentials = credentials;
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        var start = DateTime.UtcNow;
        var e = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, options, cts.Token));
        Assert.True(DateTime.UtcNow - start < TimeSpan.FromSeconds(5));
        Assert.Equal(cts.Token, e.CancellationToken);
        Assert.Equal(1, credentials.Calls);
        Assert.Equal(0, server.Logins);
    }

    [Fact]
    public void TokenToStringHidesTheValue()
    {
        var token = new Token("secret.jwt.value", DateTimeOffset.FromUnixTimeSeconds(1767323045));
        Assert.DoesNotContain("secret", token.ToString(), StringComparison.Ordinal);
        Assert.Contains("2026-01-02T03:04:05", token.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void TokenValidity()
    {
        Assert.True(new Token("t", null).IsValid);
        Assert.True(new Token("t", DateTimeOffset.UtcNow.AddMinutes(1)).IsValid);
        Assert.False(new Token("t", DateTimeOffset.UtcNow.AddMinutes(-1)).IsValid);
        Assert.False(new Token("", null).IsValid);
    }

    [Fact]
    public async Task StatusDecidesWhenBodyReadFails()
    {
        // a non-2xx response cut off mid-body is still a login error with what was read
        var server = new FakeServer((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
        {
            Content = new StreamContent(new BrokenStream("no signing key")),
        }));
        var e = await Assert.ThrowsAsync<LoginException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, e.StatusCode);
        Assert.Equal("no signing key", e.ResponseMessage);
        Assert.True(e.IsTransient);

        // a 2xx response cut off is a transport error
        server.SetResponder((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new BrokenStream("{\"auth\"")),
        }));
        var e2 = await Assert.ThrowsAsync<AwsAuthJwtException>(() => AwsAuthJwtClient.LoginAsync(Fake.Addr, Options(server)));
        Assert.IsNotType<LoginException>(e2);
        Assert.StartsWith("aws-auth-jwt: read login response: ", e2.Message, StringComparison.Ordinal);
    }
}
