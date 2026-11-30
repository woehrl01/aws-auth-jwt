package sdk

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials"
)

const (
	testSecretKey    = "test-secret-key-do-not-leak"
	testSessionToken = "test-session-token-do-not-leak"
)

var testCreds = WithCredentials(credentials.NewStaticCredentialsProvider("AKIDTEST", testSecretKey, testSessionToken))

// fakeJWT returns an unsigned JWT with the given exp (omitted if zero) and a marker
// claim, so tokens of consecutive logins differ.
func fakeJWT(exp time.Time, n int64) string {
	claims := map[string]any{"n": n}
	if !exp.IsZero() {
		claims["exp"] = exp.Unix()
	}
	payload, _ := json.Marshal(claims)
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

// fakeServer is a login endpoint that counts requests.
type fakeServer struct {
	*httptest.Server
	logins atomic.Int64

	mu       sync.Mutex
	handler  func(w http.ResponseWriter, r *http.Request, n int64)
	requests []map[string]any
	paths    []string
}

func newFakeServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, n int64)) *fakeServer {
	t.Helper()
	fs := &fakeServer{handler: handler}
	fs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fs.logins.Add(1)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		fs.mu.Lock()
		fs.requests = append(fs.requests, body)
		fs.paths = append(fs.paths, r.URL.Path)
		h := fs.handler
		fs.mu.Unlock()
		h(w, r, n)
	}))
	t.Cleanup(fs.Close)
	return fs
}

func (fs *fakeServer) setHandler(h func(w http.ResponseWriter, r *http.Request, n int64)) {
	fs.mu.Lock()
	fs.handler = h
	fs.mu.Unlock()
}

func (fs *fakeServer) lastRequest() map[string]any {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.requests[len(fs.requests)-1]
}

func writeToken(w http.ResponseWriter, token string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"auth":{"client_token":%q}}`, token)
}

// issue returns a handler that issues tokens living for lifetime from now(), or without
// exp if lifetime is zero.
func issue(now func() time.Time, lifetime time.Duration) func(http.ResponseWriter, *http.Request, int64) {
	return func(w http.ResponseWriter, _ *http.Request, n int64) {
		var exp time.Time
		if lifetime != 0 {
			exp = now().Add(lifetime)
		}
		writeToken(w, fakeJWT(exp, n))
	}
}

// issueSkewed returns a handler that issues tokens like a server whose clock is skew ahead
// of now(): iat is the server's time, exp lifetime after it.
func issueSkewed(now func() time.Time, skew, lifetime time.Duration) func(http.ResponseWriter, *http.Request, int64) {
	return func(w http.ResponseWriter, _ *http.Request, n int64) {
		iat := now().Add(skew)
		payload, _ := json.Marshal(map[string]any{"n": n, "iat": iat.Unix(), "exp": iat.Add(lifetime).Unix()})
		writeToken(w, "eyJhbGciOiJub25lIn0."+base64.RawURLEncoding.EncodeToString(payload)+".c2ln")
	}
}

func fail(status int, body string) func(http.ResponseWriter, *http.Request, int64) {
	return func(w http.ResponseWriter, _ *http.Request, _ int64) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}
}

// clock is a manually advanced clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func withClock(c *clock) Option { return func(s *settings) { s.now = c.now } }
