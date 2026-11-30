package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	loginPath           = "/v1/auth/aws/login"
	kubernetesLoginPath = "/v1/auth/kubernetes/login"
	// maxResponseBytes caps how much of a response is read.
	maxResponseBytes = 1 << 20
	// maxErrorMessage caps the response body kept in a LoginError.
	maxErrorMessage = 512
)

// Login logs in to the aws-auth-jwt server at addr (for example "https://auth.example.com")
// with the caller's AWS identity, or with its Kubernetes service account if
// [WithKubernetesTokenFile] is given, and returns the issued token. It does not retry; see
// [LoginError.Temporary] and [TokenSource].
func Login(ctx context.Context, addr string, opts ...Option) (*Token, error) {
	return newSettings(opts).login(ctx, addr)
}

func (s *settings) login(ctx context.Context, addr string) (*Token, error) {
	path := loginPath
	if s.kubernetesTokenFile != "" {
		path = kubernetesLoginPath
	}
	endpoint, err := loginURL(addr, path)
	if err != nil {
		return nil, err
	}
	if err := validateClaims(s.claims); err != nil {
		return nil, err
	}

	data, err := s.loginData(ctx)
	if err != nil {
		return nil, err
	}
	for k, v := range s.claims {
		data[k] = v
	}
	// the server derives aud from audience, falling back to role, and rejects
	// differing values; old servers and policies only know role
	data["audience"] = s.audience
	data["role"] = s.audience

	body, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("aws-auth-jwt: login: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// the status decides whether to retry, even if the body was cut off
		return nil, &LoginError{StatusCode: resp.StatusCode, Message: errorMessage(respBody)}
	}
	if err != nil {
		return nil, fmt.Errorf("aws-auth-jwt: read login response: %w", err)
	}
	if len(respBody) > maxResponseBytes {
		return nil, errors.New("aws-auth-jwt: login response too large")
	}

	var secret struct {
		Auth *struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(respBody, &secret); err != nil {
		return nil, fmt.Errorf("aws-auth-jwt: decode login response: %w", err)
	}
	if secret.Auth == nil || secret.Auth.ClientToken == "" {
		return nil, errors.New("aws-auth-jwt: login response contains no token")
	}
	token := secret.Auth.ClientToken
	return &Token{Value: token, Expiry: parseExpiry(token)}, nil
}

// loginData returns the credential part of the login request.
func (s *settings) loginData(ctx context.Context) (map[string]any, error) {
	if s.kubernetesTokenFile != "" {
		// read on every login: the kubelet replaces the token before it expires
		raw, err := os.ReadFile(s.kubernetesTokenFile)
		if err != nil {
			return nil, fmt.Errorf("%w: read Kubernetes service account token: %w", ErrCredentials, err)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return nil, fmt.Errorf("%w: Kubernetes service account token file %s is empty", ErrCredentials, s.kubernetesTokenFile)
		}
		return map[string]any{"jwt": token}, nil
	}

	creds, err := s.credentials(ctx)
	if err != nil {
		return nil, err
	}
	return signedLoginData(ctx, creds, s.now(), s.iamServerID)
}

// loginURL appends the login path to addr, keeping a path prefix such as a reverse
// proxy's.
func loginURL(addr, path string) (string, error) {
	u, err := url.Parse(addr)
	if err != nil {
		return "", fmt.Errorf("aws-auth-jwt: invalid server address: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("aws-auth-jwt: invalid server address %q: want http(s)://host", addr)
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func validateClaims(claims map[string]string) error {
	for k := range claims {
		switch {
		case k == "":
			return errors.New("aws-auth-jwt: empty claim name")
		case k == "audience" || k == "role" || k == "jwt" || strings.HasPrefix(k, "iam_"):
			return fmt.Errorf("aws-auth-jwt: claim name %q is reserved", k)
		}
	}
	return nil
}

func errorMessage(body []byte) string {
	msg := strings.TrimSpace(string(body))
	if len(msg) > maxErrorMessage {
		msg = msg[:maxErrorMessage]
		for !utf8.ValidString(msg) {
			msg = msg[:len(msg)-1]
		}
		msg += "…"
	}
	return msg
}
