using System.Text;
using System.Text.Json;

namespace AwsAuthJwt;

/// <summary>A JWT issued by the aws-auth-jwt server.</summary>
/// <param name="Value">The raw JWT, to be sent as bearer token.</param>
/// <param name="Expiry">
/// The token's <c>exp</c> claim, or <see langword="null"/> if it has none. It is read without verifying
/// the signature and only meant for deciding when to get a new token.
/// </param>
public sealed record Token(string Value, DateTimeOffset? Expiry)
{
    /// <summary>
    /// Whether the token is not empty and not expired, according to the system clock. A token
    /// without expiry is considered valid.
    /// </summary>
    public bool IsValid => !string.IsNullOrEmpty(Value) && (Expiry is null || DateTimeOffset.UtcNow < Expiry.Value);

    /// <summary>Returns a description of the token that does not contain its value.</summary>
    public override string ToString() => $"Token {{ Expiry = {Expiry?.ToString("O", System.Globalization.CultureInfo.InvariantCulture) ?? "none"} }}";

    // latest exp a DateTimeOffset can represent (9999-12-31T23:59:59Z)
    private const double MaxUnixSeconds = 253402300799;

    /// <summary>
    /// Returns the <c>exp</c> claim of a JWT, or <see langword="null"/> if it has none or the token is
    /// malformed. The signature is not verified.
    /// </summary>
    internal static DateTimeOffset? ParseExpiry(string jwt) => ParseNumericDate(jwt, "exp");

    /// <summary>
    /// Returns the <c>iat</c> claim of a JWT, parsed like <c>exp</c> in <see cref="ParseExpiry"/>.
    /// The signature is not verified.
    /// </summary>
    internal static DateTimeOffset? ParseIssuedAt(string jwt) => ParseNumericDate(jwt, "iat");

    private static DateTimeOffset? ParseNumericDate(string jwt, string claim)
    {
        var parts = jwt.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }
        var payload = DecodeBase64Url(parts[1].TrimEnd('='));
        if (payload is null)
        {
            return null;
        }
        try
        {
            using var doc = JsonDocument.Parse(payload);
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty(claim, out var value)
                || value.ValueKind != JsonValueKind.Number
                || !value.TryGetDouble(out var seconds)
                || double.IsNaN(seconds) || double.IsInfinity(seconds)
                || seconds <= 0 || seconds > MaxUnixSeconds)
            {
                return null;
            }
            var whole = Math.Floor(seconds);
            var ticks = (long)((seconds - whole) * TimeSpan.TicksPerSecond);
            return DateTimeOffset.FromUnixTimeSeconds((long)whole).AddTicks(ticks);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static byte[]? DecodeBase64Url(string s)
    {
        if (s.Length % 4 == 1 || s.IndexOfAny(['+', '/', '=']) >= 0)
        {
            return null;
        }
        var b = new StringBuilder(s.Length + 3).Append(s).Replace('-', '+').Replace('_', '/');
        b.Append('=', (4 - (s.Length % 4)) % 4);
        try
        {
            return Convert.FromBase64String(b.ToString());
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
