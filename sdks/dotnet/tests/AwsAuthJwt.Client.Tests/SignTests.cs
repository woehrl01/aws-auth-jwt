using System.Text;
using System.Text.Json;
using Amazon.Runtime;
using AwsAuthJwt.Internal;
using Microsoft.Extensions.Time.Testing;

namespace AwsAuthJwt.Tests;

public class SignTests
{
    // generated with the Go SDK's signedLoginData, see sdks/SPEC.md
    private static readonly ImmutableCredentials FixtureCredentials = new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "session-token-example");
    private static readonly DateTimeOffset FixtureTime = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

    private const string FixtureNoServerId =
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token, Signature=3a5b9da8903b824aa09753aefcc9ff57c5078b49102ded8da20c67a10d630365";

    private const string FixtureServerId =
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-vault-aws-iam-server-id, Signature=faf96fdb677bbfcce8e840b6ef68c58944f6a5d4dd769583c2d3d5249ff0a38d";

    private static Dictionary<string, string[]> Headers(StsLoginSigner.SignedLoginData data) =>
        JsonSerializer.Deserialize<Dictionary<string, string[]>>(Convert.FromBase64String(data.Headers))!;

    [Theory]
    [InlineData(null, FixtureNoServerId)]
    [InlineData("auth.example.com", FixtureServerId)]
    public void ReproducesTheGoFixture(string? serverId, string authorization)
    {
        var data = StsLoginSigner.Sign(FixtureCredentials, FixtureTime, serverId);

        Assert.Equal("POST", data.Method);
        Assert.Equal("aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8=", data.Url);
        Assert.Equal("QWN0aW9uPUdldENhbGxlcklkZW50aXR5JlZlcnNpb249MjAxMS0wNi0xNQ==", data.Body);

        var headers = Headers(data);
        Assert.Equal([authorization], headers["Authorization"]);
        Assert.Equal(["application/x-www-form-urlencoded; charset=utf-8"], headers["Content-Type"]);
        Assert.Equal(["20261130T120000Z"], headers["X-Amz-Date"]);
        Assert.Equal(["session-token-example"], headers["X-Amz-Security-Token"]);
        if (serverId is null)
        {
            Assert.Equal(4, headers.Count);
        }
        else
        {
            Assert.Equal([serverId], headers["X-Vault-Aws-Iam-Server-Id"]);
        }
    }

    [Fact]
    public async Task LoginSendsTheFixtureSignature()
    {
        var server = new FakeServer((_, n, _) => Task.FromResult(Fake.TokenResponse(Fake.Jwt(null, n))));
        await AwsAuthJwtClient.LoginAsync(Fake.Addr, new LoginOptions
        {
            Credentials = new SessionAWSCredentials(FixtureCredentials.AccessKey, FixtureCredentials.SecretKey, FixtureCredentials.Token),
            HttpClient = new HttpClient(server),
            TimeProvider = new FakeTimeProvider(FixtureTime),
            IamServerId = "auth.example.com",
        });

        var request = server.LastRequest;
        Assert.Equal("POST", request.Field("iam_http_request_method"));
        Assert.Equal("https://sts.amazonaws.com/", request.Decoded("iam_request_url"));
        Assert.Equal("Action=GetCallerIdentity&Version=2011-06-15", request.Decoded("iam_request_body"));
        Assert.Equal([FixtureServerId], request.SignedHeaders["Authorization"]);
    }

    [Fact]
    public void WithoutSessionToken()
    {
        var data = StsLoginSigner.Sign(new ImmutableCredentials("AKIDEXAMPLE", "secret", null), FixtureTime, "my-server");
        var headers = Headers(data);

        Assert.False(headers.ContainsKey("X-Amz-Security-Token"));
        Assert.Equal(["my-server"], headers["X-Vault-Aws-Iam-Server-Id"]);
        Assert.Contains("SignedHeaders=content-length;content-type;host;x-amz-date;x-vault-aws-iam-server-id,", headers["Authorization"][0], StringComparison.Ordinal);
        Assert.StartsWith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request", headers["Authorization"][0], StringComparison.Ordinal);
    }

    [Fact]
    public void SigningUsesUtc()
    {
        var local = new DateTimeOffset(2026, 11, 30, 14, 0, 0, TimeSpan.FromHours(2));
        var data = StsLoginSigner.Sign(FixtureCredentials, local, null);
        Assert.Equal([FixtureNoServerId], Headers(data)["Authorization"]);
        Assert.Equal("20261130T120000Z", Headers(data)["X-Amz-Date"][0]);
        Assert.Equal("Action=GetCallerIdentity&Version=2011-06-15", Encoding.UTF8.GetString(Convert.FromBase64String(data.Body)));
    }
}
