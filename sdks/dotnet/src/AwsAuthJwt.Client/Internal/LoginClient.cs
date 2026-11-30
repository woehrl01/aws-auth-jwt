using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Amazon.Runtime;
using Amazon.Runtime.Credentials;

namespace AwsAuthJwt.Internal;

/// <summary>A snapshot of <see cref="LoginOptions"/> that performs logins.</summary>
internal sealed class LoginClient
{
    internal const string LoginPath = "/v1/auth/aws/login";
    internal const string KubernetesLoginPath = "/v1/auth/kubernetes/login";

    /// <summary>Caps how much of a response is read.</summary>
    internal const int MaxResponseBytes = 1 << 20;

    /// <summary>Caps the response body kept in a <see cref="LoginException"/>.</summary>
    internal const int MaxErrorMessage = 512;

    /// <summary>The most redirects followed with the default client, like Go's net/http.</summary>
    internal const int MaxRedirects = 10;

    private static readonly Lazy<HttpClient> SharedHttpClient = new(CreateHttpClient);

    private readonly string _audience;
    private readonly KeyValuePair<string, string>[] _claims;
    private readonly string? _iamServerId;
    private readonly AWSCredentials? _credentials;
    private readonly HttpClient? _httpClient;
    private readonly TimeSpan _timeout;
    private readonly string? _kubernetesTokenFile;

    // the default credential chain, resolved once and asked on every login
    private AWSCredentials? _resolvedCredentials;

    internal LoginClient(LoginOptions? options)
    {
        options ??= new LoginOptions();
        _audience = options.Audience ?? LoginOptions.DefaultAudience;
        _claims = options.Claims?.ToArray() ?? [];
        _iamServerId = options.IamServerId;
        _credentials = options.Credentials;
        _httpClient = options.HttpClient;
        FollowRedirects = options.HttpClient is null;
        _timeout = options.Timeout;
        _kubernetesTokenFile = string.IsNullOrEmpty(options.KubernetesTokenFile) ? null : options.KubernetesTokenFile;
        Time = options.TimeProvider ?? TimeProvider.System;
        if (_timeout <= TimeSpan.Zero && _timeout != System.Threading.Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "aws-auth-jwt: Timeout must be positive or Timeout.InfiniteTimeSpan");
        }
    }

    internal TimeProvider Time { get; }

    /// <summary>
    /// Whether redirects are followed here: true for the default client, which does not follow them itself.
    /// A custom client follows (or not) by its own rules.
    /// </summary>
    internal bool FollowRedirects { get; set; }

    /// <summary>Validates what can be checked before any I/O.</summary>
    internal string Validate(string addr)
    {
        var endpoint = LoginUrl(addr, _kubernetesTokenFile is null ? LoginPath : KubernetesLoginPath);
        ValidateClaims(_claims);
        return endpoint;
    }

    internal async Task<Token> LoginAsync(string addr, CancellationToken ct)
    {
        var endpoint = Validate(addr);
        byte[] body;
        if (_kubernetesTokenFile is not null)
        {
            var jwt = await ReadKubernetesTokenAsync(_kubernetesTokenFile, ct).ConfigureAwait(false);
            body = BuildBody(w => w.WriteString("jwt", jwt));
        }
        else
        {
            var creds = await GetCredentialsAsync(ct).ConfigureAwait(false);
            var signed = StsLoginSigner.Sign(creds, Time.GetUtcNow(), _iamServerId);
            body = BuildBody(w =>
            {
                w.WriteString("iam_http_request_method", signed.Method);
                w.WriteString("iam_request_url", signed.Url);
                w.WriteString("iam_request_body", signed.Body);
                w.WriteString("iam_request_headers", signed.Headers);
            });
        }

        byte[] responseBody;
        System.Net.HttpStatusCode status;
        string? reasonPhrase;
        using (var cts = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            if (_timeout != System.Threading.Timeout.InfiniteTimeSpan)
            {
                cts.CancelAfter(_timeout);
            }
            try
            {
                var http = _httpClient ?? SharedHttpClient.Value;
                using var response = await SendAsync(http, new Uri(endpoint), body, cts.Token).ConfigureAwait(false);
                status = response.StatusCode;
                reasonPhrase = response.ReasonPhrase;
                using var buffer = new MemoryStream();
                try
                {
                    await ReadCappedAsync(response.Content, buffer, MaxResponseBytes + 1, cts.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (!IsSuccess(status) && !ct.IsCancellationRequested
                    && e is IOException or HttpRequestException or OperationCanceledException)
                {
                    // the status decides whether to retry, even if the body was cut off
                }
                responseBody = buffer.ToArray();
            }
            catch (OperationCanceledException e) when (!ct.IsCancellationRequested)
            {
                // our Timeout or the HttpClient's own timeout, not the caller's cancellation
                throw new AwsAuthJwtException("aws-auth-jwt: login timed out", e);
            }
            catch (HttpRequestException e)
            {
                throw new AwsAuthJwtException("aws-auth-jwt: login: " + e.Message, e);
            }
            catch (IOException e)
            {
                throw new AwsAuthJwtException("aws-auth-jwt: read login response: " + e.Message, e);
            }
        }

        if (!IsSuccess(status))
        {
            throw new LoginException(status, ErrorMessage(responseBody), reasonPhrase);
        }
        if (responseBody.Length > MaxResponseBytes)
        {
            throw new AwsAuthJwtException("aws-auth-jwt: login response too large");
        }

        var token = ParseClientToken(responseBody);
        return new Token(token, Token.ParseExpiry(token));
    }

    private static bool IsSuccess(System.Net.HttpStatusCode status) => (int)status is >= 200 and <= 299;

    /// <summary>
    /// Sends the login request. With the default client, which does not follow redirects itself, redirects are
    /// followed here like Go's net/http does (at most <see cref="MaxRedirects"/>; 301/302/303 become a GET without
    /// body, 307/308 resend the request), except from https to http: for 307/308 that would send the signed,
    /// replayable login request in plain text.
    /// </summary>
    private async Task<HttpResponseMessage> SendAsync(HttpClient http, Uri uri, byte[] body, CancellationToken ct)
    {
        var method = HttpMethod.Put;
        byte[]? content = body;
        for (var redirects = 0; ; redirects++)
        {
            HttpResponseMessage response;
            using (var request = new HttpRequestMessage(method, uri))
            {
                if (content is not null)
                {
                    request.Content = new ByteArrayContent(content);
                    request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
                }
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            }

            var code = (int)response.StatusCode;
            var location = response.Headers.Location;
            if (!FollowRedirects || code is not (301 or 302 or 303 or 307 or 308) || location is null)
            {
                return response;
            }
            var next = new Uri(uri, location);
            if (next.Scheme != Uri.UriSchemeHttp && next.Scheme != Uri.UriSchemeHttps)
            {
                // like HttpClientHandler: not followed, the redirect is the answer
                return response;
            }
            response.Dispose();
            if (redirects >= MaxRedirects)
            {
                throw new AwsAuthJwtException($"aws-auth-jwt: login: stopped after {MaxRedirects} redirects");
            }
            if (uri.Scheme == Uri.UriSchemeHttps && next.Scheme != Uri.UriSchemeHttps)
            {
                throw new AwsAuthJwtException("aws-auth-jwt: refusing to follow redirect from https to " + next.Scheme);
            }
            if (code is 301 or 302 or 303)
            {
                method = HttpMethod.Get;
                content = null;
            }
            uri = next;
        }
    }

    internal static string LoginUrl(string addr, string path = LoginPath)
    {
        if (!Uri.TryCreate(addr, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            || string.IsNullOrEmpty(uri.Host))
        {
            throw new ArgumentException($"aws-auth-jwt: invalid server address \"{addr}\": want http(s)://host", nameof(addr));
        }
        // keeps a path prefix such as a reverse proxy's, drops query and fragment
        return uri.GetLeftPart(UriPartial.Authority) + uri.AbsolutePath.TrimEnd('/') + path;
    }

    private static void ValidateClaims(KeyValuePair<string, string>[] claims)
    {
        foreach (var claim in claims)
        {
            if (string.IsNullOrEmpty(claim.Key))
            {
                throw new ArgumentException("aws-auth-jwt: empty claim name");
            }
            if (claim.Key is "audience" or "role" or "jwt" || claim.Key.StartsWith("iam_", StringComparison.Ordinal))
            {
                throw new ArgumentException($"aws-auth-jwt: claim name \"{claim.Key}\" is reserved");
            }
            if (claim.Value is null)
            {
                throw new ArgumentException($"aws-auth-jwt: claim \"{claim.Key}\" has no value");
            }
        }
    }

    private async Task<ImmutableCredentials> GetCredentialsAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        ImmutableCredentials? creds;
        try
        {
            var provider = _credentials ?? _resolvedCredentials;
            if (provider is null)
            {
                // the SDK's tasks take no token: stop waiting on cancellation, leave them running
                provider = await DefaultAWSCredentialsIdentityResolver.GetCredentialsAsync().WaitOrCancelAsync(ct).ConfigureAwait(false)
                    ?? throw new InvalidOperationException("no credentials provider configured");
                _resolvedCredentials = provider;
            }
            creds = await provider.GetCredentialsAsync().WaitOrCancelAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception e)
        {
            throw new CredentialsException(e);
        }
        if (creds is null || string.IsNullOrEmpty(creds.AccessKey) || string.IsNullOrEmpty(creds.SecretKey))
        {
            throw new CredentialsException("the credentials are empty", null);
        }
        ct.ThrowIfCancellationRequested();
        return creds;
    }

    /// <summary>
    /// Reads the Kubernetes service account token, on every login as the kubelet replaces it before it expires.
    /// </summary>
    private static async Task<string> ReadKubernetesTokenAsync(string path, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        string raw;
        try
        {
            raw = await FileCompat.ReadAllTextAsync(path, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // every failure to read the file is a credentials error
        catch (Exception e)
#pragma warning restore CA1031
        {
            throw CredentialsException.Kubernetes("read Kubernetes service account token: " + e.Message, e);
        }
        var token = raw.Trim();
        if (token.Length == 0)
        {
            throw CredentialsException.Kubernetes($"Kubernetes service account token file {path} is empty", null);
        }
        return token;
    }

    /// <summary>Builds the login body: the credential fields written by <paramref name="writeCredentials"/>, the claims, audience and role.</summary>
    private byte[] BuildBody(Action<Utf8JsonWriter> writeCredentials)
    {
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            writeCredentials(w);
            foreach (var claim in _claims)
            {
                w.WriteString(claim.Key, claim.Value);
            }
            // the server derives aud from audience, falling back to role, and rejects
            // differing values; old servers and policies only know role
            w.WriteString("audience", _audience);
            w.WriteString("role", _audience);
            w.WriteEndObject();
        }
        return buffer.ToArray();
    }

    /// <summary>Reads up to <paramref name="limit"/> bytes into <paramref name="buffer"/>, which keeps what was read if this throws.</summary>
    private static async Task ReadCappedAsync(HttpContent content, MemoryStream buffer, int limit, CancellationToken ct)
    {
#if NET8_0_OR_GREATER
        using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
#else
        using var stream = await content.ReadAsStreamAsync().ConfigureAwait(false);
#endif
        var chunk = new byte[16 * 1024];
        while (buffer.Length < limit)
        {
            var max = (int)Math.Min(chunk.Length, limit - buffer.Length);
#if NET8_0_OR_GREATER
            var n = await stream.ReadAsync(chunk.AsMemory(0, max), ct).ConfigureAwait(false);
#else
            var n = await stream.ReadAsync(chunk, 0, max, ct).ConfigureAwait(false);
#endif
            if (n == 0)
            {
                break;
            }
            buffer.Write(chunk, 0, n);
        }
    }

    internal static string ErrorMessage(byte[] body)
    {
        var msg = Encoding.UTF8.GetString(body).Trim();
        if (msg.Length > MaxErrorMessage)
        {
            var cut = MaxErrorMessage;
            if (char.IsHighSurrogate(msg[cut - 1]))
            {
                cut--;
            }
            msg = msg.Remove(cut) + "…";
        }
        return msg;
    }

    private static string ParseClientToken(byte[] body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("auth", out var auth)
                && auth.ValueKind == JsonValueKind.Object
                && auth.TryGetProperty("client_token", out var token)
                && token.ValueKind == JsonValueKind.String
                && token.GetString() is { Length: > 0 } value)
            {
                return value;
            }
        }
        catch (JsonException e)
        {
            throw new AwsAuthJwtException("aws-auth-jwt: decode login response: " + e.Message, e);
        }
        throw new AwsAuthJwtException("aws-auth-jwt: login response contains no token");
    }

    private static HttpClient CreateHttpClient()
    {
        // redirects are followed by SendAsync, which refuses https -> http on every runtime
        // (.NET Framework's HttpClientHandler would follow such a redirect)
#if NET8_0_OR_GREATER
        // recycle connections so DNS changes of the server are picked up
        var handler = new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5), AllowAutoRedirect = false };
#else
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
#endif
        return new HttpClient(handler) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
    }
}
