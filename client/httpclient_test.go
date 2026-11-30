package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writePEM(t *testing.T, dir, name, blockType string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// serverCAFile writes the certificate of a httptest TLS server to a PEM file.
func serverCAFile(t *testing.T, server *httptest.Server) string {
	t.Helper()
	return writePEM(t, t.TempDir(), "ca.pem", "CERTIFICATE", server.Certificate().Raw)
}

// newClientCert creates a self-signed client certificate and returns its PEM files.
func newClientCert(t *testing.T) (cert *x509.Certificate, certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "client"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ = x509.ParseCertificate(der)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return cert, writePEM(t, dir, "client.pem", "CERTIFICATE", der), writePEM(t, dir, "client-key.pem", "PRIVATE KEY", keyDER)
}

func tokenHandler(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte(`{"auth":{"client_token":"the-token"}}`))
}

func TestLoadConfig(t *testing.T) {
	t.Setenv("VAULT_CACERT", "/vault/ca.pem")
	t.Setenv("VAULT_CAPATH", "/vault/ca")
	t.Setenv("AWS_AUTH_JWT_CA_PATH", "/own/ca")
	t.Setenv("VAULT_CLIENT_CERT", "/vault/client.pem")
	t.Setenv("VAULT_CLIENT_KEY", "/vault/client-key.pem")
	t.Setenv("AWS_AUTH_JWT_IAM_SERVER_ID", "my-server")
	t.Setenv("VAULT_TLS_SERVER_NAME", "auth.example.com")

	config, err := loadConfig([]string{"--addr", "https://example.com", "--role", "app", "--client-key", "/flag/key.pem"})
	if err != nil {
		t.Fatalf("loadConfig failed: %v", err)
	}

	want := TLSConfig{
		CACert:     "/vault/ca.pem",     // VAULT_* env is honored
		CAPath:     "/own/ca",           // own env name wins over VAULT_*
		ClientCert: "/vault/client.pem", // VAULT_* env is honored
		ClientKey:  "/flag/key.pem",     // flag wins over env
		ServerName: "auth.example.com",
	}
	if config.TLS != want {
		t.Errorf("unexpected TLS config: %+v", config.TLS)
	}
	if config.Addr != "https://example.com" || config.Role != "app" || config.IAMServerID != "my-server" {
		t.Errorf("unexpected config: %+v", config)
	}
}

func TestNewHTTPClientVerifiesServerWithCA(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(tokenHandler))
	defer server.Close()

	client, err := newHTTPClient(TLSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendLogin(context.Background(), client, server.URL, map[string]interface{}{}); err == nil {
		t.Errorf("expected certificate verification to fail without CA")
	}

	for name, cfg := range map[string]TLSConfig{
		"ca-cert": {CACert: serverCAFile(t, server)},
		"ca-path": {CAPath: filepath.Dir(serverCAFile(t, server))},
	} {
		t.Run(name, func(t *testing.T) {
			client, err := newHTTPClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			token, err := sendLogin(context.Background(), client, server.URL, map[string]interface{}{})
			if err != nil || token != "the-token" {
				t.Errorf("login failed: %v", err)
			}
		})
	}
}

func TestNewHTTPClientSendsClientCertificate(t *testing.T) {
	cert, certFile, keyFile := newClientCert(t)
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(cert)

	server := httptest.NewUnstartedServer(http.HandlerFunc(tokenHandler))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	server.StartTLS()
	defer server.Close()
	caFile := serverCAFile(t, server)

	client, err := newHTTPClient(TLSConfig{CACert: caFile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendLogin(context.Background(), client, server.URL, map[string]interface{}{}); err == nil {
		t.Errorf("expected login without client certificate to fail")
	}

	client, err = newHTTPClient(TLSConfig{CACert: caFile, ClientCert: certFile, ClientKey: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	if token, err := sendLogin(context.Background(), client, server.URL, map[string]interface{}{}); err != nil || token != "the-token" {
		t.Errorf("login with client certificate failed: %v", err)
	}
}

func TestNewHTTPClientRejectsInvalidTLSConfig(t *testing.T) {
	_, certFile, keyFile := newClientCert(t)
	notPEM := filepath.Join(t.TempDir(), "not.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, cfg := range map[string]TLSConfig{
		"missing CA file":         {CACert: "/does/not/exist.pem"},
		"CA file without PEM":     {CACert: notPEM},
		"missing CA path":         {CAPath: "/does/not/exist"},
		"client cert without key": {ClientCert: certFile},
		"client key without cert": {ClientKey: keyFile},
		"mismatched key pair":     {ClientCert: certFile, ClientKey: notPEM},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newHTTPClient(cfg); err == nil {
				t.Errorf("expected an error")
			}
		})
	}
}

func TestSendLoginRefusesHTTPSToHTTPRedirect(t *testing.T) {
	var plaintextRequests atomic.Int32
	var leakedBody atomic.Value
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plaintextRequests.Add(1)
		body, _ := io.ReadAll(r.Body)
		leakedBody.Store(string(body))
		tokenHandler(w, r)
	}))
	defer plaintext.Close()

	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plaintext.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer secure.Close()

	client, err := newHTTPClient(TLSConfig{CACert: serverCAFile(t, secure)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sendLogin(context.Background(), client, secure.URL, map[string]interface{}{"iam_request_headers": "signed"})
	if err == nil || !strings.Contains(err.Error(), "refusing to follow redirect") {
		t.Errorf("expected redirect to be refused, got: %v", err)
	}
	if plaintextRequests.Load() != 0 {
		t.Errorf("signed login request was sent in plain text: %v", leakedBody.Load())
	}
}

func TestCheckRedirect(t *testing.T) {
	req := func(raw string) *http.Request {
		r, _ := http.NewRequest(http.MethodPut, raw, nil)
		return r
	}

	if err := checkRedirect(req("https://b.example/"), []*http.Request{req("https://a.example/")}); err != nil {
		t.Errorf("https to https must be allowed: %v", err)
	}
	if err := checkRedirect(req("http://b.example/"), []*http.Request{req("http://a.example/")}); err != nil {
		t.Errorf("http to http must be allowed: %v", err)
	}
	if err := checkRedirect(req("http://b.example/"), []*http.Request{req("https://a.example/")}); err == nil {
		t.Errorf("https to http must be refused")
	}

	via := make([]*http.Request, maxRedirects)
	for i := range via {
		via[i] = req("https://a.example/")
	}
	if err := checkRedirect(req("https://b.example/"), via); err == nil {
		t.Errorf("expected redirect limit to be enforced")
	}
}

func TestNewHTTPClientTLSServerName(t *testing.T) {
	// The httptest certificate is valid for 127.0.0.1 and example.com, but not for localhost.
	server := httptest.NewTLSServer(http.HandlerFunc(tokenHandler))
	defer server.Close()
	addr := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	caFile := serverCAFile(t, server)

	client, err := newHTTPClient(TLSConfig{CACert: caFile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendLogin(context.Background(), client, addr, map[string]interface{}{}); err == nil {
		t.Errorf("expected host name verification to fail for localhost")
	}

	client, err = newHTTPClient(TLSConfig{CACert: caFile, ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if token, err := sendLogin(context.Background(), client, addr, map[string]interface{}{}); err != nil || token != "the-token" {
		t.Errorf("login with server name override failed: %v", err)
	}
}
