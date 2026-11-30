package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// TLSConfig configures how the client connects to the server. The settings can also be
// provided with the environment variables of the Vault client (VAULT_CACERT, VAULT_CAPATH,
// VAULT_CLIENT_CERT, VAULT_CLIENT_KEY, VAULT_TLS_SERVER_NAME), which the client honored while it
// was based on it.
type TLSConfig struct {
	CACert     string `mapstructure:"ca-cert"`
	CAPath     string `mapstructure:"ca-path"`
	ClientCert string `mapstructure:"client-cert"`
	ClientKey  string `mapstructure:"client-key"`
	// ServerName overrides the host name the server certificate is verified against, e.g. when
	// connecting via an IP address or a tunnel.
	ServerName string `mapstructure:"tls-server-name"`
}

const maxRedirects = 10

// newHTTPClient returns the HTTP client used for the login request.
func newHTTPClient(cfg TLSConfig) (*http.Client, error) {
	tlsConfig, err := cfg.build()
	if err != nil {
		return nil, err
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig

	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     transport,
		CheckRedirect: checkRedirect,
	}, nil
}

// checkRedirect keeps the default redirect limit, but refuses HTTPS to HTTP redirects. For
// 307/308 redirects the login body (a replayable signed STS request) would otherwise be sent
// again in plain text.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("refusing to follow redirect from https to " + req.URL.Scheme)
	}
	return nil
}

func (cfg TLSConfig) build() (*tls.Config, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}

	if cfg.CACert != "" || cfg.CAPath != "" {
		pool := x509.NewCertPool()
		files := []string{}
		if cfg.CACert != "" {
			files = append(files, cfg.CACert)
		}
		if cfg.CAPath != "" {
			entries, err := os.ReadDir(cfg.CAPath)
			if err != nil {
				return nil, fmt.Errorf("failed to read CA path: %w", err)
			}
			for _, entry := range entries {
				if !entry.IsDir() {
					files = append(files, filepath.Join(cfg.CAPath, entry.Name()))
				}
			}
		}
		for _, file := range files {
			pem, err := os.ReadFile(file)
			if err != nil {
				return nil, fmt.Errorf("failed to read CA certificate: %w", err)
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("no PEM certificates found in %s", file)
			}
		}
		tlsConfig.RootCAs = pool
	}

	if (cfg.ClientCert == "") != (cfg.ClientKey == "") {
		return nil, errors.New("client certificate and client key must be set together")
	}
	if cfg.ClientCert != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("failed to load client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	return tlsConfig, nil
}
