using System.Net;
using Microsoft.Extensions.Time.Testing;

namespace AwsAuthJwt.Tests;

public class TokenSourceTests
{
    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);

    private static (FakeTimeProvider Clock, FakeServer Server, TokenSource Source) Setup(TimeSpan? lifetime, TimeSpan refreshBefore = default)
    {
        var clock = Fake.Clock();
        var server = new FakeServer(Fake.Issue(clock, lifetime));
        var options = Fake.Options(server, clock);
        options.RefreshBefore = refreshBefore;
        return (clock, server, new TokenSource(Fake.Addr, options));
    }

    [Fact]
    public async Task Caches()
    {
        var (clock, server, source) = Setup(Hour);

        var first = await source.GetTokenAsync();
        clock.Advance(TimeSpan.FromMinutes(30));
        Assert.Same(first, await source.GetTokenAsync());
        Assert.Equal(1, server.Logins);
    }

    /// <summary>A source whose server's clock is <paramref name="serverAhead"/> ahead of the client's and issues tokens living 1 hour.</summary>
    private static (FakeTimeProvider Clock, FakeServer Server, TokenSource Source) SetupSkewed(TimeSpan serverAhead)
    {
        var clock = Fake.Clock();
        var server = new FakeServer((_, n, _) =>
        {
            var serverNow = clock.GetUtcNow() + serverAhead;
            return Task.FromResult(Fake.TokenResponse(Fake.Jwt(serverNow + Hour, n, serverNow)));
        });
        return (clock, server, new TokenSource(Fake.Addr, Fake.Options(server, clock)));
    }

    [Fact]
    public async Task ClockBehindServerRefreshesBeforeServerExp()
    {
        var (clock, server, source) = SetupSkewed(TimeSpan.FromMinutes(10));
        var start = clock.GetUtcNow();

        var first = await source.GetTokenAsync();
        Assert.Equal(start + TimeSpan.FromMinutes(70), first.Expiry); // Expiry stays exp

        // the server's exp is at start+60m local time; margin 1m of the 60m lifetime
        clock.Advance(TimeSpan.FromMinutes(58) + TimeSpan.FromSeconds(59));
        Assert.Same(first, await source.GetTokenAsync());
        Assert.Equal(1, server.Logins);

        clock.Advance(TimeSpan.FromSeconds(2)); // 59m01s, before the server-side exp
        Assert.NotEqual(first, await source.GetTokenAsync());
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task ClockBehindServerSkewSetsTheMarginsLifetime()
    {
        // 1m tokens from a server 30s ahead: expire 60s from now locally, margin 20% of 60s = 12s
        // (not 20% of the 90s until exp)
        var clock = Fake.Clock();
        var server = new FakeServer((_, n, _) =>
        {
            var serverNow = clock.GetUtcNow() + TimeSpan.FromSeconds(30);
            return Task.FromResult(Fake.TokenResponse(Fake.Jwt(serverNow + TimeSpan.FromMinutes(1), n, serverNow)));
        });
        var source = new TokenSource(Fake.Addr, Fake.Options(server, clock));

        await source.GetTokenAsync();
        clock.Advance(TimeSpan.FromSeconds(47));
        await source.GetTokenAsync();
        Assert.Equal(1, server.Logins);
        clock.Advance(TimeSpan.FromSeconds(2)); // 49s: less than 12s left
        await source.GetTokenAsync();
        Assert.Equal(2, server.Logins);
    }

    [Theory]
    [InlineData(0)] // equal clocks change nothing
    [InlineData(-10)] // a local clock ahead is ignored (the token is refreshed early)
    public async Task ClockNotBehindServerIsIgnored(int serverAheadMinutes)
    {
        var serverAhead = TimeSpan.FromMinutes(serverAheadMinutes);
        var (clock, server, source) = SetupSkewed(serverAhead);
        var start = clock.GetUtcNow();

        var first = await source.GetTokenAsync();
        Assert.Equal(start + serverAhead + Hour, first.Expiry);

        // refreshed 1m before exp, read on the local clock
        clock.Advance(serverAhead + TimeSpan.FromMinutes(58) + TimeSpan.FromSeconds(59));
        Assert.Same(first, await source.GetTokenAsync());
        Assert.Equal(1, server.Logins);

        clock.Advance(TimeSpan.FromSeconds(2));
        await source.GetTokenAsync();
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task UnusableIatIsNoSkew()
    {
        var clock = Fake.Clock();
        var iat = (clock.GetUtcNow() + TimeSpan.FromMinutes(10)).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
        var server = new FakeServer((_, n, _) => Task.FromResult(Fake.TokenResponse(Fake.Jwt(clock.GetUtcNow() + Hour, n, iat))));
        var source = new TokenSource(Fake.Addr, Fake.Options(server, clock));

        await source.GetTokenAsync();
        clock.Advance(TimeSpan.FromMinutes(58) + TimeSpan.FromSeconds(59));
        await source.GetTokenAsync();
        Assert.Equal(1, server.Logins);
    }

    [Fact]
    public async Task RefreshesEarly()
    {
        var (clock, server, source) = Setup(TimeSpan.FromMinutes(10));

        var first = await source.GetTokenAsync();
        clock.Advance(TimeSpan.FromMinutes(8) + TimeSpan.FromSeconds(59));
        await source.GetTokenAsync();
        Assert.Equal(1, server.Logins);

        clock.Advance(TimeSpan.FromSeconds(2)); // 9m01s: less than 1m left
        Assert.NotEqual(first, await source.GetTokenAsync());
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task ShortLifetime()
    {
        var (clock, server, source) = Setup(TimeSpan.FromMinutes(1));

        await source.GetTokenAsync();
        clock.Advance(TimeSpan.FromSeconds(47));
        await source.GetTokenAsync();
        Assert.Equal(1, server.Logins);

        clock.Advance(TimeSpan.FromSeconds(2)); // 49s: less than 20% (12s) left
        await source.GetTokenAsync();
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task RefreshBeforeOption()
    {
        var (clock, server, source) = Setup(Hour, TimeSpan.FromMinutes(10));

        await source.GetTokenAsync();
        clock.Advance(TimeSpan.FromMinutes(49));
        await source.GetTokenAsync();
        Assert.Equal(1, server.Logins);
        clock.Advance(TimeSpan.FromMinutes(2));
        await source.GetTokenAsync();
        Assert.Equal(2, server.Logins);

        // a margin longer than the lifetime is capped at half of it
        var options = Fake.Options(server, clock);
        options.RefreshBefore = TimeSpan.FromHours(2);
        source = new TokenSource(Fake.Addr, options);
        await source.GetTokenAsync();
        clock.Advance(TimeSpan.FromMinutes(29));
        await source.GetTokenAsync();
        Assert.Equal(3, server.Logins);
        clock.Advance(TimeSpan.FromMinutes(2));
        await source.GetTokenAsync();
        Assert.Equal(4, server.Logins);
    }

    [Fact]
    public async Task NoExp()
    {
        var (clock, server, source) = Setup(null);

        var token = await source.GetTokenAsync();
        Assert.Null(token.Expiry);
        clock.Advance(TimeSpan.FromMinutes(4) + TimeSpan.FromSeconds(59));
        await source.GetTokenAsync();
        Assert.Equal(1, server.Logins);

        clock.Advance(TimeSpan.FromSeconds(2));
        await source.GetTokenAsync();
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task FallbackOnRefreshFailure()
    {
        var (clock, server, source) = Setup(TimeSpan.FromMinutes(10));

        var first = await source.GetTokenAsync();
        server.SetResponder(Fake.Fail(HttpStatusCode.ServiceUnavailable, "down"));
        clock.Advance(TimeSpan.FromMinutes(9) + TimeSpan.FromSeconds(30)); // in the refresh window

        Assert.Same(first, await source.GetTokenAsync());
        Assert.Equal(2, server.Logins);

        clock.Advance(TimeSpan.FromSeconds(4)); // within 5s of the failed attempt
        Assert.Same(first, await source.GetTokenAsync());
        Assert.Equal(2, server.Logins);

        clock.Advance(TimeSpan.FromSeconds(1)); // 5s after it
        Assert.Same(first, await source.GetTokenAsync());
        Assert.Equal(3, server.Logins);

        clock.Advance(TimeSpan.FromSeconds(30)); // the cached token has expired
        var e = await Assert.ThrowsAsync<LoginException>(() => source.GetTokenAsync());
        Assert.Equal(HttpStatusCode.ServiceUnavailable, e.StatusCode);
    }

    [Fact]
    public async Task FailureWindow()
    {
        var clock = Fake.Clock();
        var server = new FakeServer(Fake.Fail(HttpStatusCode.ServiceUnavailable, "down"));
        var source = new TokenSource(Fake.Addr, Fake.Options(server, clock));

        var first = await Assert.ThrowsAsync<LoginException>(() => source.GetTokenAsync());
        clock.Advance(TimeSpan.FromMilliseconds(500));
        Assert.Same(first, await Assert.ThrowsAsync<LoginException>(() => source.GetTokenAsync()));
        Assert.Equal(1, server.Logins);

        server.SetResponder(Fake.Issue(clock, Hour));
        clock.Advance(TimeSpan.FromMilliseconds(600));
        await source.GetTokenAsync();
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task SingleFlight()
    {
        var clock = Fake.Clock();
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var issue = Fake.Issue(clock, Hour);
        var server = new FakeServer(async (r, n, ct) =>
        {
            await release.Task;
            return await issue(r, n, ct);
        });
        var source = new TokenSource(Fake.Addr, Fake.Options(server, clock));

        var callers = Enumerable.Range(0, 20).Select(_ => Task.Run(() => source.GetTokenAsync())).ToArray();
        await Task.Delay(100); // let all callers queue up
        release.SetResult(true);
        var tokens = await Task.WhenAll(callers);

        Assert.Equal(1, server.Logins);
        Assert.All(tokens, t => Assert.Same(tokens[0], t));
    }

    [Fact]
    public async Task WaitersGetCachedTokenWhileRefreshHangs()
    {
        var (clock, server, source) = Setup(TimeSpan.FromMinutes(10));
        var first = await source.GetTokenAsync();

        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var issue = Fake.Issue(clock, TimeSpan.FromMinutes(10));
        server.SetResponder(async (r, n, ct) =>
        {
            await release.Task;
            return await issue(r, n, ct);
        });
        clock.Advance(TimeSpan.FromMinutes(9) + TimeSpan.FromSeconds(30)); // inside the refresh window, still valid

        var leader = source.GetTokenAsync();
        await WaitFor(() => server.Logins > 1);
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            Assert.Same(first, await source.GetTokenAsync(cts.Token));
        }
        finally
        {
            release.SetResult(true);
        }
        Assert.NotSame(first, await leader);
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task WaiterCancel()
    {
        var clock = Fake.Clock();
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var issue = Fake.Issue(clock, Hour);
        var server = new FakeServer(async (r, n, ct) =>
        {
            await release.Task;
            return await issue(r, n, ct);
        });
        var source = new TokenSource(Fake.Addr, Fake.Options(server, clock));

        var leader = source.GetTokenAsync(); // blocked in the server
        await WaitFor(() => server.Logins > 0);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        var start = DateTime.UtcNow;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => source.GetTokenAsync(cts.Token));
        Assert.True(DateTime.UtcNow - start < TimeSpan.FromSeconds(1));

        release.SetResult(true);
        await leader;
        Assert.Equal(1, server.Logins);
    }

    [Fact]
    public async Task LeaderCancelled()
    {
        var clock = Fake.Clock();
        var issue = Fake.Issue(clock, Hour);
        var server = new FakeServer(async (r, n, ct) =>
        {
            if (n == 1)
            {
                // the first login hangs until its caller gives up
                await Task.Delay(System.Threading.Timeout.Infinite, ct);
            }
            return await issue(r, n, ct);
        });
        var source = new TokenSource(Fake.Addr, Fake.Options(server, clock));

        using var cts = new CancellationTokenSource();
        var leader = source.GetTokenAsync(cts.Token);
        await WaitFor(() => server.Logins > 0);

        var waiter = source.GetTokenAsync();
        await Task.Delay(20);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => leader);
        // the cancellation is not cached: the waiter logs in itself
        await waiter;
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task LeaderCancelledWhileResolvingCredentials()
    {
        var clock = Fake.Clock();
        var server = new FakeServer(Fake.Issue(clock, Hour));
        var options = Fake.Options(server, clock);
        var credentials = new StalledCredentials(1);
        options.Credentials = credentials;
        var source = new TokenSource(Fake.Addr, options);

        using var cts = new CancellationTokenSource();
        var leader = source.GetTokenAsync(cts.Token); // stalled in the credentials provider
        await WaitFor(() => credentials.Calls > 0);

        var waiter = source.GetTokenAsync();
        await Task.Delay(20);
        Assert.False(waiter.IsCompleted);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => leader);
        // the cancellation is not cached: the waiter logs in itself
        await waiter.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2, credentials.Calls);
        Assert.Equal(1, server.Logins);
    }

    [Fact]
    public async Task ExpiredToken()
    {
        var (clock, server, source) = Setup(TimeSpan.FromMinutes(-1));

        var e = await Assert.ThrowsAsync<AwsAuthJwtException>(() => source.GetTokenAsync());
        Assert.Equal("aws-auth-jwt: server issued an already expired token", e.Message);
        Assert.Same(e, await Assert.ThrowsAsync<AwsAuthJwtException>(() => source.GetTokenAsync()));
        Assert.Equal(1, server.Logins);

        clock.Advance(TimeSpan.FromMilliseconds(1100));
        await Assert.ThrowsAsync<AwsAuthJwtException>(() => source.GetTokenAsync());
        Assert.Equal(2, server.Logins);
    }

    [Fact]
    public async Task CredentialsErrorIsCached()
    {
        var clock = Fake.Clock();
        var server = new FakeServer(Fake.Issue(clock, Hour));
        var options = Fake.Options(server, clock);
        options.Credentials = new FailingCredentials(new InvalidOperationException("no identity"));
        var source = new TokenSource(Fake.Addr, options);

        var e = await Assert.ThrowsAsync<CredentialsException>(() => source.GetTokenAsync());
        Assert.Same(e, await Assert.ThrowsAsync<CredentialsException>(() => source.GetTokenAsync()));
        Assert.Equal(0, server.Logins);
    }

    private static async Task WaitFor(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "condition not met in time");
            await Task.Delay(1);
        }
    }
}
