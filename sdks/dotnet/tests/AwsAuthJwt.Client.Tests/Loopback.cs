using System.Net;
using System.Net.Sockets;
using System.Text;

namespace AwsAuthJwt.Tests;

internal sealed record LoopbackRequest(string Method, string Path, string? Authorization, string? ContentType, string Body);

/// <summary>A real HTTP server on 127.0.0.1 (HttpListener), so the real HttpClient handlers and their redirect handling run.</summary>
internal sealed class LoopbackServer : IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly Action<LoopbackRequest, HttpListenerResponse> _handle;
    private readonly List<LoopbackRequest> _requests = [];
    private readonly Task _loop;

    public LoopbackServer(Action<LoopbackRequest, HttpListenerResponse> handle)
    {
        _handle = handle;
        for (var attempt = 0; ; attempt++)
        {
            var port = FreePort();
            Url = new Uri($"http://127.0.0.1:{port}/");
            _listener.Prefixes.Add(Url.ToString());
            try
            {
                _listener.Start();
                break;
            }
            catch (HttpListenerException) when (attempt < 5)
            {
                // the port was taken in between, try another one
                _listener.Prefixes.Clear();
            }
        }
        _loop = Task.Run(LoopAsync);
    }

    public Uri Url { get; }

    public IReadOnlyList<LoopbackRequest> Requests
    {
        get
        {
            lock (_requests)
            {
                return [.. _requests];
            }
        }
    }

    public Uri At(string path) => new(Url, path);

    private static int FreePort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    private async Task LoopAsync()
    {
        while (_listener.IsListening)
        {
            HttpListenerContext ctx;
            try
            {
                ctx = await _listener.GetContextAsync();
            }
            catch (Exception e) when (e is HttpListenerException or ObjectDisposedException or InvalidOperationException)
            {
                return;
            }
            using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
            var request = new LoopbackRequest(
                ctx.Request.HttpMethod,
                ctx.Request.Url!.AbsolutePath,
                ctx.Request.Headers["Authorization"],
                ctx.Request.ContentType,
                await reader.ReadToEndAsync());
            lock (_requests)
            {
                _requests.Add(request);
            }
            try
            {
                _handle(request, ctx.Response);
            }
            finally
            {
                ctx.Response.Close();
            }
        }
    }

    public static void Redirect(HttpListenerResponse response, int status, Uri location)
    {
        response.StatusCode = status;
        response.RedirectLocation = location.ToString();
    }

    public static void Write(HttpListenerResponse response, string body)
    {
        var bytes = Encoding.UTF8.GetBytes(body);
        response.ContentType = "application/json";
        response.ContentLength64 = bytes.Length;
        response.OutputStream.Write(bytes, 0, bytes.Length);
    }

    public void Dispose()
    {
        _listener.Stop();
        _listener.Close();
        _loop.Wait(TimeSpan.FromSeconds(5));
    }
}

/// <summary>A response body that yields <c>prefix</c> and then fails, like a connection reset mid-body.</summary>
internal sealed class BrokenStream(string prefix) : Stream
{
    private readonly byte[] _prefix = Encoding.UTF8.GetBytes(prefix);
    private int _position;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_position >= _prefix.Length)
        {
            throw new IOException("connection reset");
        }
        var n = Math.Min(count, _prefix.Length - _position);
        Array.Copy(_prefix, _position, buffer, offset, n);
        _position += n;
        return n;
    }

    public override void Flush() { }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
