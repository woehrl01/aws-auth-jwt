using System.Runtime.ExceptionServices;
using AwsAuthJwt.Internal;

namespace AwsAuthJwt;

/// <summary>
/// Returns a cached token and gets a new one shortly before it expires. It is safe for concurrent
/// use; concurrent callers share a single login. While the cached token is still valid, only the
/// caller that started a refresh waits for it; the others get the cached token. Create one per server and audience and keep it for
/// the lifetime of the application.
/// </summary>
/// <remarks>
/// <para>
/// If getting a new token fails while the cached one is still valid, the cached token is returned
/// and the login is retried at most every 5 seconds. Without a valid token, the error is thrown,
/// and for one second without contacting the server again. A login cancelled by its caller is not
/// cached.
/// </para>
/// <para>
/// The server's clock is taken into account: if the token's <c>iat</c> is in the future (the local
/// clock is behind the server's), the token is refreshed that much earlier; <see cref="Token.Expiry"/>
/// stays the token's <c>exp</c>.
/// </para>
/// </remarks>
public sealed class TokenSource
{
    /// <summary>How long a token without exp is used.</summary>
    private static readonly TimeSpan NoExpiryLifetime = TimeSpan.FromMinutes(5);

    /// <summary>Caps the default refresh margin.</summary>
    private static readonly TimeSpan MaxRefreshBefore = TimeSpan.FromMinutes(1);

    /// <summary>The minimum time between refresh attempts while the cached token is still valid.</summary>
    private static readonly TimeSpan RetryWhileValid = TimeSpan.FromSeconds(5);

    /// <summary>How long a failed login is rethrown when there is no valid token.</summary>
    private static readonly TimeSpan RetryWithoutToken = TimeSpan.FromSeconds(1);

    private readonly string _addr;
    private readonly LoginClient _client;
    private readonly TimeSpan _refreshBefore;

    private readonly object _lock = new();
    private Token? _token;
    private DateTimeOffset _refreshAt; // when to get a new token
    private DateTimeOffset _expiresAt; // when the cached token can no longer be used
    private DateTimeOffset _nextAttempt; // no login before this time
    private ExceptionDispatchInfo? _lastError;
    private Task? _inflight;

    /// <summary>
    /// Creates a token source for the aws-auth-jwt server at <paramref name="addr"/>. No login
    /// happens until the first token is requested. The options are copied.
    /// </summary>
    /// <param name="addr">The server's base address, <c>http(s)://host[:port][/prefix]</c>.</param>
    /// <param name="options">Options; <see langword="null"/> for the defaults.</param>
    /// <exception cref="ArgumentException">The address is invalid or a claim name is reserved.</exception>
    public TokenSource(string addr, TokenSourceOptions? options = null)
    {
        _client = new LoginClient(options);
        _client.Validate(addr);
        _addr = addr;
        _refreshBefore = options?.RefreshBefore ?? TimeSpan.Zero;
    }

    /// <summary>Returns a valid token, logging in if there is none or it expires soon.</summary>
    /// <param name="cancellationToken">
    /// Cancels waiting for the token. A login started by this call is cancelled too; other callers
    /// waiting for it then start a new one.
    /// </param>
    /// <returns>A token that is valid now.</returns>
    /// <exception cref="CredentialsException">The AWS credentials could not be resolved, or the Kubernetes token file could not be read.</exception>
    /// <exception cref="LoginException">The server rejected the login.</exception>
    /// <exception cref="AwsAuthJwtException">The login failed otherwise.</exception>
    public async Task<Token> GetTokenAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task? inflight;
            TaskCompletionSource<bool> call;
            lock (_lock)
            {
                var now = _client.Time.GetUtcNow();
                var valid = _token is not null && now < _expiresAt;
                if (valid && now < _refreshAt)
                {
                    return _token!;
                }
                if (now < _nextAttempt)
                {
                    if (valid)
                    {
                        return _token!;
                    }
                    _lastError!.Throw();
                }

                inflight = _inflight;
                if (inflight is not null && valid)
                {
                    // only the caller that started the refresh waits for it
                    return _token!;
                }
                call = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                if (inflight is null)
                {
                    _inflight = call.Task;
                }
            }

            if (inflight is not null)
            {
                // the outcome is in the cache; if the login was cancelled by its caller, this
                // caller starts a new one
                await inflight.WaitOrCancelAsync(cancellationToken).ConfigureAwait(false);
                continue;
            }

            var error = await RefreshAsync(call, cancellationToken).ConfigureAwait(false);
            if (error is not null && cancellationToken.IsCancellationRequested)
            {
                error.Throw();
            }
        }
    }

    /// <summary>Logs in and stores the outcome. A failure caused by the caller's cancellation is not stored.</summary>
    private async Task<ExceptionDispatchInfo?> RefreshAsync(TaskCompletionSource<bool> call, CancellationToken cancellationToken)
    {
        Token? token = null;
        ExceptionDispatchInfo? error = null;
        try
        {
            token = await _client.LoginAsync(_addr, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // every failure is stored for the waiting callers
        catch (Exception e)
#pragma warning restore CA1031
        {
            error = ExceptionDispatchInfo.Capture(e);
        }

        lock (_lock)
        {
            _inflight = null;
            call.TrySetResult(true);

            var now = _client.Time.GetUtcNow();
            if (token is not null)
            {
                var expiresAt = token.Expiry ?? now + NoExpiryLifetime;
                if (token.Expiry is not null && Token.ParseIssuedAt(token.Value) is { } issuedAt && issuedAt > now)
                {
                    // the local clock is behind the server's (which set iat): the token expires
                    // that much earlier here. A local clock ahead only makes the refresh early.
                    expiresAt -= issuedAt - now;
                }
                if (now < expiresAt)
                {
                    _token = token;
                    _expiresAt = expiresAt;
                    _refreshAt = expiresAt - RefreshMargin(expiresAt - now, token.Expiry is not null);
                    _nextAttempt = default;
                    _lastError = null;
                    return null;
                }
                error = ExceptionDispatchInfo.Capture(new AwsAuthJwtException("aws-auth-jwt: server issued an already expired token"));
            }
            if (cancellationToken.IsCancellationRequested)
            {
                return error;
            }

            _lastError = error;
            _nextAttempt = now + (_token is not null && now < _expiresAt ? RetryWhileValid : RetryWithoutToken);
            return error;
        }
    }

    /// <summary>
    /// How long before its expiry a token with the given remaining lifetime is replaced. A token
    /// without exp is used for its whole (assumed) lifetime.
    /// </summary>
    private TimeSpan RefreshMargin(TimeSpan lifetime, bool hasExpiry)
    {
        if (!hasExpiry)
        {
            return TimeSpan.Zero;
        }
        var margin = _refreshBefore;
        if (margin <= TimeSpan.Zero)
        {
            margin = Min(MaxRefreshBefore, TimeSpan.FromTicks(lifetime.Ticks / 5));
        }
        return Min(margin, TimeSpan.FromTicks(lifetime.Ticks / 2));
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;
}
