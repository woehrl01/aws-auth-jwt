namespace AwsAuthJwt.Tests;

public class ExpiryTests
{
    private static string Jwt(string payloadJson) => "eyJhbGciOiJub25lIn0." + Fake.Base64Url(payloadJson) + ".c2ln";

    [Fact]
    public void ParsesExp()
    {
        var exp = DateTimeOffset.FromUnixTimeSeconds(1767323045);
        Assert.Equal(exp, Token.ParseExpiry(Fake.Jwt(exp, 1)));
    }

    [Fact]
    public void ParsesIat()
    {
        Assert.Equal(DateTimeOffset.FromUnixTimeMilliseconds(1767323045500), Token.ParseIssuedAt(Jwt("""{"iat":1767323045.5,"exp":1}""")));
        Assert.Null(Token.ParseIssuedAt(Jwt("""{"iat":"1767323045","exp":1767323045}""")));
        Assert.Null(Token.ParseIssuedAt(Jwt("""{"exp":1767323045}""")));
    }

    [Fact]
    public void ParsesFractionalExp()
    {
        Assert.Equal(DateTimeOffset.FromUnixTimeMilliseconds(1767323045500), Token.ParseExpiry(Jwt("""{"exp":1767323045.5}""")));
    }

    [Fact]
    public void ToleratesPadding()
    {
        // {"exp":1} is 9 bytes: 12 base64 characters without padding; {"exp":12} needs "=="
        var payload = Fake.Base64Url("""{"exp":12}""");
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(12), Token.ParseExpiry("a." + payload + "==.c"));
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(12), Token.ParseExpiry("a." + payload + ".c"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("a.b.c.d")]
    [InlineData("a.!!!.c")]
    [InlineData("a.e30.c")] // {}
    [InlineData("a.W10.c")] // []
    [InlineData("a.bnVsbA.c")] // null
    [InlineData("a.e30+.c")] // standard base64 alphabet
    public void MalformedHasNoExpiry(string token)
    {
        Assert.Null(Token.ParseExpiry(token));
    }

    [Theory]
    [InlineData("""{"exp":0}""")]
    [InlineData("""{"exp":-1}""")]
    [InlineData("""{"exp":"1767323045"}""")]
    [InlineData("""{"exp":null}""")]
    [InlineData("""{"exp":1e400}""")]
    [InlineData("""{"exp":1e300}""")]
    [InlineData("""{"n":1}""")]
    [InlineData("""{"exp":""")]
    public void InvalidExpHasNoExpiry(string payload)
    {
        Assert.Null(Token.ParseExpiry(Jwt(payload)));
    }
}
