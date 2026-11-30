using System.Net;
using System.Text;
using System.Text.Json;
using Amazon.Runtime;
using Microsoft.Extensions.Time.Testing;

namespace AwsAuthJwt.Tests;

internal delegate Task<HttpResponseMessage> Responder(HttpRequestMessage request, int n, CancellationToken ct);

/// <summary>A fake login endpoint that records and counts requests.</summary>
internal sealed class FakeServer : HttpMessageHandler
{
    private readonly object _lock = new();
    private readonly List<RecordedRequest> _requests = [];
    private Responder _responder;
    private int _logins;

    public FakeServer(Responder responder) => _responder = responder;

    public int Logins => Volatile.Read(ref _logins);

    public RecordedRequest LastRequest
    {
        get
        {
            lock (_lock)
            {
                return _requests[^1];
            }
        }
    }

    public void SetResponder(Responder responder)
    {
        lock (_lock)
        {
            _responder = responder;
        }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var n = Interlocked.Increment(ref _logins);
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        Responder responder;
        lock (_lock)
        {
            _requests.Add(new RecordedRequest(
                request.Method,
                request.RequestUri!,
                request.Content?.Headers.ContentType?.ToString(),
                request.Headers.Accept.ToString(),
                body));
            responder = _responder;
        }
        return await responder(request, n, cancellationToken);
    }
}

internal sealed record RecordedRequest(HttpMethod Method, Uri Uri, string? ContentType, string Accept, string Body)
{
    public Dictionary<string, JsonElement> Json => JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(Body)!;

    public string Field(string name) => Json[name].GetString()!;

    public string Decoded(string name) => Encoding.UTF8.GetString(Convert.FromBase64String(Field(name)));

    public Dictionary<string, string[]> SignedHeaders => JsonSerializer.Deserialize<Dictionary<string, string[]>>(Decoded("iam_request_headers"))!;
}

internal sealed class FailingCredentials(Exception error) : AWSCredentials
{
    public override ImmutableCredentials GetCredentials() => throw error;

    public override Task<ImmutableCredentials> GetCredentialsAsync() => Task.FromException<ImmutableCredentials>(error);
}

/// <summary>Credentials whose first <c>stalledCalls</c> lookups never complete; later ones return <see cref="Fake.Credentials"/>.</summary>
internal sealed class StalledCredentials(int stalledCalls) : AWSCredentials
{
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);

    public override ImmutableCredentials GetCredentials() => throw new NotSupportedException();

    public override Task<ImmutableCredentials> GetCredentialsAsync() =>
        Interlocked.Increment(ref _calls) <= stalledCalls
            ? new TaskCompletionSource<ImmutableCredentials>().Task
            : Fake.Credentials.GetCredentialsAsync();
}

internal static class Fake
{
    public const string Addr = "http://auth.test";
    public const string SecretKey = "test-secret-key-do-not-leak";
    public const string SessionToken = "test-session-token-do-not-leak";

    public static readonly AWSCredentials Credentials = new SessionAWSCredentials("AKIDTEST", SecretKey, SessionToken);

    public static FakeTimeProvider Clock() => new(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));

    public static TokenSourceOptions Options(FakeServer server, TimeProvider? time = null) => new()
    {
        Credentials = Credentials,
        HttpClient = new HttpClient(server),
        TimeProvider = time,
    };

    /// <summary>
    /// An unsigned JWT with the given exp (omitted if null) and a marker claim, so tokens of consecutive logins differ.
    /// <paramref name="iat"/> is added as is (a <see cref="DateTimeOffset"/> as Unix seconds) if not null.
    /// </summary>
    public static string Jwt(DateTimeOffset? exp, long n, object? iat = null)
    {
        var claims = new Dictionary<string, object> { ["n"] = n };
        if (exp is not null)
        {
            claims["exp"] = exp.Value.ToUnixTimeSeconds();
        }
        if (iat is not null)
        {
            claims["iat"] = iat is DateTimeOffset t ? t.ToUnixTimeSeconds() : iat;
        }
        return "eyJhbGciOiJub25lIn0." + Base64Url(JsonSerializer.Serialize(claims)) + ".c2ln";
    }

    public static string Base64Url(string s) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static HttpResponseMessage TokenResponse(string token) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(JsonSerializer.Serialize(new { auth = new { client_token = token } }), Encoding.UTF8, "application/json"),
    };

    /// <summary>Issues tokens living for lifetime from now, or without exp if lifetime is null.</summary>
    public static Responder Issue(TimeProvider time, TimeSpan? lifetime) => (_, n, _) =>
        Task.FromResult(TokenResponse(Jwt(lifetime is null ? null : time.GetUtcNow() + lifetime.Value, n)));

    public static Responder Fail(HttpStatusCode status, string body) => (_, _, _) =>
        Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) });
}
