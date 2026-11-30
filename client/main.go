package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/woehrl01/aws-auth-jwt/internal/awslogin"
	"github.com/woehrl01/aws-auth-jwt/internal/logging"
)

// see: awslogin.GenerateLoginData (port of https://github.com/hashicorp/go-secure-stdlib/blob/main/awsutil/generate_credentials.go GenerateLoginData to AWS SDK v2)
// In case of not using golang you have to implement the following logic:
// - get the credentials from the environment (using the AWS SDK)
// - generate the payload for the login request
//   - Create an STS session by using the provided credentials and region, and specifies an endpoint resolver function that resolves the STS endpoint.
//   - Call the GetCallerIdentity method to obtain information about the caller's identity.
//   - Call the GetSessionToken method to obtain a session token.
//   - Generate a GetCallerIdentity request using the session token. Add any additional headers that are required by the target service.
//     If the server is configured with IAM_SERVER_ID, add the header "X-Vault-AWS-IAM-Server-ID" with that value (it must be signed).
//   - Sign the request using the session token. (Don't execute the request)
//   - Extract the HTTP Method, URL, Body and Headers from the signed request.
//   - Create a JSON object with the following fields:
//   - "iam_http_request_method": The HTTP method of the request.
//   - "iam_request_url": The URL of the request. (Base64 encoded)
//   - "iam_request_body": The body of the request. (Base64 encoded)
//   - "iam_request_headers": The headers of the request. (Base64 encoded)
//
// - To specify the role to use, set the role parameter to the name of the role.
//
//   - The field "role" is optional. But it must be configured on the server side.
//
//   - The field "role" is used as the audience claim in the JWT token.
//
//   - Send the JSON object with a PUT request to the server: /v1/auth/aws/login
//     The token is returned in the "auth.client_token" field of the response.
func doLogin(ctx context.Context, config *Config) (string, error) {
	loginData, err := awsLoginPrep(ctx, config.IAMServerID)
	if err != nil {
		return "", err
	}

	loginData["role"] = config.Role

	for _, claim := range config.Claims {
		splited := strings.Split(claim, "=")
		if len(splited) != 2 {
			return "", fmt.Errorf("invalid claim: %s", claim)
		}
		loginData[splited[0]] = splited[1]
	}

	client, err := newHTTPClient(config.TLS)
	if err != nil {
		return "", err
	}

	return sendLogin(ctx, client, config.Addr, loginData)
}

func sendLogin(ctx context.Context, client *http.Client, addr string, loginData map[string]interface{}) (string, error) {
	payload, err := json.Marshal(loginData)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(addr, "/")+"/v1/auth/aws/login", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("login failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var loginResponse struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&loginResponse); err != nil {
		return "", fmt.Errorf("failed to decode login response: %w", err)
	}
	if loginResponse.Auth.ClientToken == "" {
		return "", fmt.Errorf("login response did not contain a token")
	}

	return loginResponse.Auth.ClientToken, nil
}

type Config struct {
	Addr        string    `mapstructure:"addr"`
	Role        string    `mapstructure:"role"`
	Claims      []string  `mapstructure:"claims"`
	IAMServerID string    `mapstructure:"iam-server-id"`
	TLS         TLSConfig `mapstructure:",squash"`
}

// loadConfig reads the configuration from the command line arguments and the environment.
func loadConfig(args []string) (*Config, error) {
	fs := pflag.NewFlagSet("client", pflag.ContinueOnError)
	fs.String("addr", "http://localhost:8081", "Server address")
	fs.String("role", "generic", "Role, used as the audience of the token")
	fs.StringSlice("claims", []string{}, "JWT claims")
	fs.String("iam-server-id", "", "Value of the signed X-Vault-AWS-IAM-Server-ID header, must match the server's IAM_SERVER_ID (env AWS_AUTH_JWT_IAM_SERVER_ID)")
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
		"iam-server-id": {"AWS_AUTH_JWT_IAM_SERVER_ID"},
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

func awsLoginPrep(ctx context.Context, iamServerID string) (map[string]interface{}, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(awslogin.STSRegion))
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve credentials from credential chain: %w", err)
	}

	return awslogin.GenerateLoginData(ctx, creds, time.Now(), iamServerID)
}
