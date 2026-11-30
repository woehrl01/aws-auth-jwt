using Amazon.Runtime;

namespace AwsAuthJwt;

/// <summary>Options of <see cref="AwsAuthJwtClient.LoginAsync"/>.</summary>
public class LoginOptions
{
    /// <summary>The audience the server uses when none is requested.</summary>
    public const string DefaultAudience = "generic";

    /// <summary>The default <see cref="Timeout"/> of a login.</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The conventional path of the projected service account token for <see cref="KubernetesTokenFile"/>
    /// (a <c>serviceAccountToken</c> volume mounted at <c>/var/run/secrets/aws-auth-jwt</c>).
    /// </summary>
    public const string DefaultKubernetesTokenFile = "/var/run/secrets/aws-auth-jwt/token";

    /// <summary>
    /// The requested audience (the token's <c>aud</c> claim), <see cref="DefaultAudience"/> by default.
    /// It is sent as both <c>audience</c> and <c>role</c>, so policies written against either field
    /// keep working.
    /// </summary>
    public string Audience { get; set; } = DefaultAudience;

    /// <summary>
    /// Requested claims. The server's policy sees them as <c>input.requested.&lt;name&gt;</c> and
    /// decides which ones end up in the token. Names starting with <c>iam_</c> and the names
    /// <c>audience</c>, <c>role</c> and <c>jwt</c> are reserved.
    /// </summary>
    public IReadOnlyDictionary<string, string>? Claims { get; set; }

    /// <summary>
    /// The value of the signed <c>X-Vault-AWS-IAM-Server-ID</c> header. It must match the server's
    /// <c>IAM_SERVER_ID</c>, if the server sets one.
    /// </summary>
    public string? IamServerId { get; set; }

    /// <summary>
    /// The AWS credentials to log in with, for example <c>AssumeRoleAWSCredentials</c>. By default the
    /// AWS SDK's default credential chain is used (environment, profiles, web identity/IRSA, ECS,
    /// EC2 instance metadata). They are asked on every login, so rotating credentials keep working.
    /// The chain's own STS calls (web identity, assume-role profiles) use the configured region and fall
    /// back to us-east-1 (done by the AWS SDK).
    /// The request is always signed for the global STS endpoint in us-east-1.
    /// </summary>
    public AWSCredentials? Credentials { get; set; }

    /// <summary>
    /// If set, logs in with the Kubernetes service account token in this file (for example
    /// <see cref="DefaultKubernetesTokenFile"/>) at <c>/v1/auth/kubernetes/login</c> instead of with the
    /// AWS identity: <see cref="Credentials"/> and <see cref="IamServerId"/> are then not used and nothing
    /// is signed. The file is read on every login, as the kubelet rotates the token; an unreadable or empty
    /// file is a <see cref="CredentialsException"/>.
    /// </summary>
    public string? KubernetesTokenFile { get; set; }

    /// <summary>
    /// The client used to call the server. By default a shared client is used, which follows at most 10
    /// redirects and never one from <c>https</c> to <c>http</c> (for 307/308 that would resend the signed,
    /// replayable login request in plain text). A custom client follows redirects by its own rules and
    /// should not follow <c>https</c> to <c>http</c> either: <c>SocketsHttpHandler</c> (.NET Core / .NET 5+)
    /// refuses them, .NET Framework's <c>HttpClientHandler</c> does not, so disable <c>AllowAutoRedirect</c>
    /// there. Do not pass a client whose handlers add the token of this library, the login would call itself.
    /// </summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>
    /// How long a login may take, 30 seconds by default; <see cref="System.Threading.Timeout.InfiniteTimeSpan"/>
    /// disables it. It also applies to a custom <see cref="HttpClient"/> (whose own timeout applies too).
    /// </summary>
    public TimeSpan Timeout { get; set; } = DefaultTimeout;

    /// <summary>The clock used for signing and token lifetimes, <see cref="TimeProvider.System"/> by default.</summary>
    public TimeProvider? TimeProvider { get; set; }
}

/// <summary>Options of a <see cref="TokenSource"/>.</summary>
public sealed class TokenSourceOptions : LoginOptions
{
    /// <summary>
    /// How long before its expiry a token is replaced. Zero (the default) means the smaller of
    /// 1 minute and 20% of the token's lifetime. It is capped at half the lifetime.
    /// </summary>
    public TimeSpan RefreshBefore { get; set; }
}
