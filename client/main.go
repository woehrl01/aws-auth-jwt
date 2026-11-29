package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	vault "github.com/hashicorp/vault/api"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"woehrl01/aws_auth_jwt/internal/logging"
)

// see: generateLoginData below (port of https://github.com/hashicorp/go-secure-stdlib/blob/main/awsutil/generate_credentials.go GenerateLoginData to AWS SDK v2)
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
//   - The field "role" is optional. But it must be configured on the server side.
//   - The field "role" is used as the audience claim in the JWT token.
//
// - Send the request to the vault server to Login: /v1/auth/aws/login
func doLogin(ctx context.Context, config *Config) (string, error) {
	vaultConfig := vault.DefaultConfig()
	vaultConfig.Address = config.Addr
	client, err := vault.NewClient(vaultConfig)
	if err != nil {
		return "", err
	}
	// NewClient picks up VAULT_TOKEN from the environment; never send it to this server
	client.ClearToken()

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

	authInfo, err := client.Logical().WriteWithContext(context.Background(), "auth/aws/login", loginData)
	if err != nil {
		return "", err
	}

	return authInfo.Auth.ClientToken, nil
}

type Config struct {
	Addr        string   `mapstructure:"addr"`
	Role        string   `mapstructure:"role"`
	Claims      []string `mapstructure:"claims"`
	IAMServerID string   `mapstructure:"iam-server-id"`
}

func main() {
	pflag.String("addr", "http://localhost:8081", "Vault server address")
	pflag.String("role", "generic", "Vault role")
	pflag.StringSlice("claims", []string{}, "JWT claims")
	pflag.String("iam-server-id", "", "Value of the signed X-Vault-AWS-IAM-Server-ID header, must match the server's IAM_SERVER_ID (env AWS_AUTH_JWT_IAM_SERVER_ID)")
	pflag.Parse()
	viper.BindPFlags(pflag.CommandLine)
	viper.BindEnv("iam-server-id", "AWS_AUTH_JWT_IAM_SERVER_ID")

	// logs go to stderr so that stdout only contains the token
	log.SetOutput(os.Stderr)
	logging.RedirectAll()

	config := &Config{}
	if err := viper.Unmarshal(&config); err != nil {
		log.Fatal(err)
	}

	token, err := doLogin(context.Background(), config)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(token)
}

// stsEndpoint is the global STS endpoint. The server's vault aws auth backend forwards the
// signed request there by default, so the request must be signed for this host.
const (
	stsEndpoint  = "https://sts.amazonaws.com/"
	stsRegion    = "us-east-1"
	stsLoginBody = "Action=GetCallerIdentity&Version=2011-06-15"
)

func awsLoginPrep(ctx context.Context, iamServerID string) (map[string]interface{}, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(stsRegion))
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve credentials from credential chain: %w", err)
	}

	return generateLoginData(ctx, creds, time.Now(), iamServerID)
}

// iamServerIDHeader binds a signed login request to a server (see IAM_SERVER_ID).
const iamServerIDHeader = "X-Vault-AWS-IAM-Server-ID"

// generateLoginData builds a signed (but not executed) STS GetCallerIdentity request and
// returns its parts in the format expected by the vault aws auth login endpoint.
// If iamServerID is not empty, it is added as signed X-Vault-AWS-IAM-Server-ID header.
func generateLoginData(ctx context.Context, creds aws.Credentials, signingTime time.Time, iamServerID string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stsEndpoint, strings.NewReader(stsLoginBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if iamServerID != "" {
		// set before signing, so the header is part of the signature
		req.Header.Set(iamServerIDHeader, iamServerID)
	}

	payloadHash := sha256.Sum256([]byte(stsLoginBody))
	signer := v4.NewSigner()
	if err := signer.SignHTTP(ctx, creds, req, hex.EncodeToString(payloadHash[:]), "sts", stsRegion, signingTime); err != nil {
		return nil, fmt.Errorf("failed to sign STS request: %w", err)
	}

	headersJson, err := json.Marshal(req.Header)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"iam_http_request_method": req.Method,
		"iam_request_url":         base64.StdEncoding.EncodeToString([]byte(req.URL.String())),
		"iam_request_headers":     base64.StdEncoding.EncodeToString(headersJson),
		"iam_request_body":        base64.StdEncoding.EncodeToString([]byte(stsLoginBody)),
	}, nil
}
