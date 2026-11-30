package sdk

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
)

// Option configures [Login] and [NewTokenSource].
type Option func(*settings)

// DefaultAudience is the audience the server uses when none is requested.
const DefaultAudience = "generic"

const defaultHTTPTimeout = 30 * time.Second

type settings struct {
	audience    string
	claims      map[string]string
	iamServerID string
	// kubernetesTokenFile switches to the Kubernetes login.
	kubernetesTokenFile string
	awsCfg              *aws.Config
	creds               aws.CredentialsProvider
	httpClient          *http.Client
	refreshBefore       time.Duration
	now                 func() time.Time

	// provider is resolved once from creds, awsCfg or the default config.
	providerMu sync.Mutex
	provider   aws.CredentialsProvider
}

func newSettings(opts []Option) *settings {
	s := &settings{
		audience:   DefaultAudience,
		httpClient: &http.Client{Timeout: defaultHTTPTimeout, CheckRedirect: refuseDowngrade},
		now:        time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// WithAudience sets the requested audience (the token's aud claim). The default is
// [DefaultAudience]. It is sent as both "audience" and "role", so policies written
// against either field keep working.
func WithAudience(aud string) Option {
	return func(s *settings) { s.audience = aud }
}

// WithClaims adds requested claims to the login request. The server's policy sees them
// as input.requested.<name> and decides which ones end up in the token. Names starting
// with "iam_" and the names "audience", "role" and "jwt" are reserved.
func WithClaims(claims map[string]string) Option {
	return func(s *settings) {
		s.claims = make(map[string]string, len(claims))
		for k, v := range claims {
			s.claims[k] = v
		}
	}
}

// WithIAMServerID adds the signed X-Vault-AWS-IAM-Server-ID header. It must match the
// server's IAM_SERVER_ID, if the server sets one.
func WithIAMServerID(id string) Option {
	return func(s *settings) { s.iamServerID = id }
}

// WithKubernetesTokenFile logs in with the Kubernetes service account token in path
// instead of the AWS identity. The token must be a projected service account token
// issued for the audience the server is configured with (not the default token
// mounted for the API server). It is read on every login, since the kubelet rotates
// it. AWS options are ignored.
//
// DefaultKubernetesTokenFile is the conventional path for such a token.
func WithKubernetesTokenFile(path string) Option {
	return func(s *settings) { s.kubernetesTokenFile = path }
}

// DefaultKubernetesTokenFile is where the Helm chart's examples and docs/kubernetes.md mount
// the projected service account token for aws-auth-jwt.
const DefaultKubernetesTokenFile = "/var/run/secrets/aws-auth-jwt/token"

// WithAWSConfig uses the credentials of cfg instead of loading the default AWS config.
// The config's region does not matter: the request is always signed for the global STS
// endpoint in us-east-1.
func WithAWSConfig(cfg aws.Config) Option {
	return func(s *settings) { s.awsCfg = &cfg }
}

// WithCredentials uses p for the AWS credentials, for example an assume role provider.
// It takes precedence over [WithAWSConfig]. Wrap providers that do not cache in
// [aws.NewCredentialsCache], because they are asked on every login.
func WithCredentials(p aws.CredentialsProvider) Option {
	return func(s *settings) { s.creds = p }
}

// WithHTTPClient sets the client used to call the server. The default has a 30s timeout
// and refuses redirects from https to http, which would resend the signed login request
// in plain text; a custom client should do the same.
func WithHTTPClient(c *http.Client) Option {
	return func(s *settings) {
		if c != nil {
			s.httpClient = c
		}
	}
}

// WithRefreshBefore sets how long before its expiry a [TokenSource] replaces a token.
// The default is the smaller of 1 minute and 20% of the token's lifetime. It is capped at
// half the lifetime. [Login] ignores it.
func WithRefreshBefore(d time.Duration) Option {
	return func(s *settings) { s.refreshBefore = d }
}

// credentials returns the caller's AWS credentials. The provider is resolved once and
// asked on every login, so rotating credentials (IRSA, ECS) keep working.
func (s *settings) credentials(ctx context.Context) (aws.Credentials, error) {
	p, err := s.credentialsProvider(ctx)
	if err != nil {
		return aws.Credentials{}, err
	}
	creds, err := p.Retrieve(ctx)
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	return creds, nil
}

func (s *settings) credentialsProvider(ctx context.Context) (aws.CredentialsProvider, error) {
	s.providerMu.Lock()
	defer s.providerMu.Unlock()
	if s.provider != nil {
		return s.provider, nil
	}
	switch {
	case s.creds != nil:
		s.provider = s.creds
	case s.awsCfg != nil:
		s.provider = s.awsCfg.Credentials
	default:
		cfg, err := loadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: load AWS config: %w", ErrCredentials, err)
		}
		s.provider = cfg.Credentials
	}
	if s.provider == nil {
		return nil, fmt.Errorf("%w: no credentials provider configured", ErrCredentials)
	}
	return s.provider, nil
}

// loadDefaultConfig loads the default AWS config. The credential chain needs a region
// for its own STS calls (assume role profiles, web identity), so it falls back to the
// region the login request is signed for; a configured region is kept.
func loadDefaultConfig(ctx context.Context) (aws.Config, error) {
	return config.LoadDefaultConfig(ctx, config.WithDefaultRegion(stsRegion))
}

// refuseDowngrade keeps net/http's redirect limit, but refuses redirects from https to
// http: for 307/308 the signed (replayable) login request would be sent in plain text.
func refuseDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing to follow redirect from https to %s", req.URL.Scheme)
	}
	return nil
}
