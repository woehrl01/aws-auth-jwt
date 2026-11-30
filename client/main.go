// Command client logs in to an aws-auth-jwt server with the AWS identity of the
// environment, or with a Kubernetes service account token (--kubernetes-token-file),
// and prints the issued JWT to stdout. It is a thin wrapper around the Go
// SDK (github.com/woehrl01/aws-auth-jwt/sdk), which documents the protocol.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/woehrl01/aws-auth-jwt/internal/logging"
	"github.com/woehrl01/aws-auth-jwt/sdk"
)

// loginRetries is how often a temporarily failed login is retried.
const loginRetries = 2

type Config struct {
	Addr        string   `mapstructure:"addr"`
	Role        string   `mapstructure:"role"`
	Claims      []string `mapstructure:"claims"`
	IAMServerID string   `mapstructure:"iam-server-id"`
	// KubernetesTokenFile switches to the Kubernetes login.
	KubernetesTokenFile string    `mapstructure:"kubernetes-token-file"`
	TLS                 TLSConfig `mapstructure:",squash"`
}

// loadConfig reads the configuration from the command line arguments and the environment.
func loadConfig(args []string) (*Config, error) {
	fs := pflag.NewFlagSet("client", pflag.ContinueOnError)
	fs.String("addr", "http://localhost:8081", "aws-auth-jwt server address")
	fs.String("role", sdk.DefaultAudience, "Requested audience of the token")
	fs.StringSlice("claims", []string{}, "Requested claims as name=value")
	fs.String("iam-server-id", "", "Value of the signed X-Vault-AWS-IAM-Server-ID header, must match the server's IAM_SERVER_ID (env AWS_AUTH_JWT_IAM_SERVER_ID)")
	fs.String("kubernetes-token-file", "", "Log in with the projected Kubernetes service account token in this file instead of the AWS identity, e.g. "+sdk.DefaultKubernetesTokenFile+" (env AWS_AUTH_JWT_KUBERNETES_TOKEN_FILE)")
	fs.String("ca-cert", "", "PEM encoded CA certificate to verify the server (env AWS_AUTH_JWT_CA_CERT or VAULT_CACERT)")
	fs.String("ca-path", "", "Directory of PEM encoded CA certificates to verify the server (env AWS_AUTH_JWT_CA_PATH or VAULT_CAPATH)")
	fs.String("client-cert", "", "PEM encoded client certificate for mutual TLS (env AWS_AUTH_JWT_CLIENT_CERT or VAULT_CLIENT_CERT)")
	fs.String("client-key", "", "PEM encoded private key of the client certificate (env AWS_AUTH_JWT_CLIENT_KEY or VAULT_CLIENT_KEY)")
	fs.String("tls-server-name", "", "Host name to verify the server certificate against (env AWS_AUTH_JWT_TLS_SERVER_NAME or VAULT_TLS_SERVER_NAME)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	v := viper.New()
	if err := v.BindPFlags(fs); err != nil {
		return nil, err
	}
	envs := map[string][]string{
		"iam-server-id":         {"AWS_AUTH_JWT_IAM_SERVER_ID"},
		"kubernetes-token-file": {"AWS_AUTH_JWT_KUBERNETES_TOKEN_FILE"},
		// VAULT_* names are still honored, as the client used to be based on the Vault client
		"ca-cert":         {"AWS_AUTH_JWT_CA_CERT", "VAULT_CACERT"},
		"ca-path":         {"AWS_AUTH_JWT_CA_PATH", "VAULT_CAPATH"},
		"client-cert":     {"AWS_AUTH_JWT_CLIENT_CERT", "VAULT_CLIENT_CERT"},
		"client-key":      {"AWS_AUTH_JWT_CLIENT_KEY", "VAULT_CLIENT_KEY"},
		"tls-server-name": {"AWS_AUTH_JWT_TLS_SERVER_NAME", "VAULT_TLS_SERVER_NAME"},
	}
	for key, names := range envs {
		if err := v.BindEnv(append([]string{key}, names...)...); err != nil {
			return nil, err
		}
	}

	config := &Config{}
	if err := v.Unmarshal(config); err != nil {
		return nil, err
	}
	return config, nil
}

func main() {
	// logs go to stderr so that stdout only contains the token
	log.SetOutput(os.Stderr)
	logging.RedirectAll()

	config, err := loadConfig(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}

	token, err := doLogin(context.Background(), config)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(token)
}

// doLogin logs in with the configured TLS settings, retrying temporary failures. The
// options are appended to those derived from config (used by tests).
func doLogin(ctx context.Context, config *Config, extra ...sdk.Option) (string, error) {
	client, err := newHTTPClient(config.TLS)
	if err != nil {
		return "", err
	}
	opts, err := loginOptions(config)
	if err != nil {
		return "", err
	}
	opts = append(append(opts, sdk.WithHTTPClient(client)), extra...)

	token, err := loginWithRetry(ctx, config.Addr, loginRetries, time.Sleep, opts...)
	if err != nil {
		return "", err
	}
	return token.Value, nil
}

func loginOptions(config *Config) ([]sdk.Option, error) {
	claims := make(map[string]string, len(config.Claims))
	for _, claim := range config.Claims {
		name, value, ok := strings.Cut(claim, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("invalid claim %q, want name=value", claim)
		}
		claims[name] = value
	}
	opts := []sdk.Option{
		sdk.WithAudience(config.Role),
		sdk.WithClaims(claims),
		sdk.WithIAMServerID(config.IAMServerID),
	}
	if config.KubernetesTokenFile != "" {
		opts = append(opts, sdk.WithKubernetesTokenFile(config.KubernetesTokenFile))
	}
	return opts, nil
}

// loginWithRetry logs in, retrying up to retries times on network errors and
// temporary server errors (429, 5xx) with a backoff of 1s, 2s, ...
func loginWithRetry(ctx context.Context, addr string, retries int, sleep func(time.Duration), opts ...sdk.Option) (*sdk.Token, error) {
	for attempt := 0; ; attempt++ {
		token, err := sdk.Login(ctx, addr, opts...)
		if err == nil || attempt >= retries || !retryable(err) {
			return token, err
		}
		backoff := time.Duration(attempt+1) * time.Second
		log.Warnf("Login failed, retrying in %s: %s", backoff, err)
		sleep(backoff)
	}
}

func retryable(err error) bool {
	if errors.Is(err, sdk.ErrCredentials) {
		return false
	}
	var loginErr *sdk.LoginError
	if errors.As(err, &loginErr) {
		return loginErr.Temporary()
	}
	// connection failures and timeouts; not a refused redirect or a failed TLS
	// verification, which won't change on retry
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
