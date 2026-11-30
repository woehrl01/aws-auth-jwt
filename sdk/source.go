package sdk

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

const (
	// noExpiryLifetime is how long a token without exp is used.
	noExpiryLifetime = 5 * time.Minute
	// maxRefreshBefore caps the default refresh margin.
	maxRefreshBefore = time.Minute
	// retryWhileValid is the minimum time between refresh attempts while the cached
	// token is still valid.
	retryWhileValid = 5 * time.Second
	// retryWithoutToken is how long a failed login is returned as-is when there is no
	// valid token, so a busy caller does not hammer the server.
	retryWithoutToken = time.Second
)

var errExpiredToken = errors.New("aws-auth-jwt: server issued an already expired token")

// TokenSource returns a cached token and gets a new one shortly before it expires.
// It is safe for concurrent use; concurrent callers share a single login. While the
// cached token is still valid, only the caller that started a refresh waits for it; the
// others get the cached token.
//
// If getting a new token fails while the cached one is still valid, the cached token is
// returned and the login is retried at most every 5 seconds. Without a valid token, the
// error is returned, and for one second without contacting the server again.
//
// The server sets a token's iat to its own time. If the local clock is behind the
// server's, the token is treated as expiring that much earlier; [Token.Expiry] stays exp.
type TokenSource struct {
	addr string
	s    *settings

	mu          sync.Mutex
	token       *Token
	refreshAt   time.Time // when to get a new token
	expiresAt   time.Time // when the cached token can no longer be used
	nextAttempt time.Time // no login before this time
	lastErr     error
	inflight    *loginCall
}

type loginCall struct {
	done chan struct{}
}

// NewTokenSource returns a TokenSource for the aws-auth-jwt server at addr. Options are
// the same as for [Login]. No login happens until the first token is requested.
func NewTokenSource(addr string, opts ...Option) *TokenSource {
	return &TokenSource{addr: addr, s: newSettings(opts)}
}

// Token returns a valid token, logging in if there is none or it expires soon.
func (ts *TokenSource) Token(ctx context.Context) (*Token, error) {
	for {
		ts.mu.Lock()
		now := ts.s.now()
		valid := ts.token != nil && now.Before(ts.expiresAt)
		if valid && now.Before(ts.refreshAt) {
			tok := ts.token
			ts.mu.Unlock()
			return tok, nil
		}
		if now.Before(ts.nextAttempt) {
			tok, err := ts.token, ts.lastErr
			ts.mu.Unlock()
			if valid {
				return tok, nil
			}
			return nil, err
		}

		if call := ts.inflight; call != nil {
			tok := ts.token
			ts.mu.Unlock()
			if valid {
				// only the caller that started the refresh waits for it
				return tok, nil
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-call.done:
				// the outcome is in the cache; if the login was cancelled by
				// its caller, this caller starts a new one
				continue
			}
		}

		call := &loginCall{done: make(chan struct{})}
		ts.inflight = call
		ts.mu.Unlock()

		if err := ts.refresh(ctx, call); err != nil && ctx.Err() != nil {
			return nil, err
		}
	}
}

// refresh logs in and stores the outcome. A failure caused by ctx is not stored.
func (ts *TokenSource) refresh(ctx context.Context, call *loginCall) error {
	tok, err := ts.s.login(ctx, ts.addr)

	ts.mu.Lock()
	defer ts.mu.Unlock()
	defer close(call.done)
	ts.inflight = nil

	now := ts.s.now()
	if err == nil {
		expiresAt := tok.Expiry
		if expiresAt.IsZero() {
			expiresAt = now.Add(noExpiryLifetime)
		} else if iat := parseIssuedAt(tok.Value); !iat.IsZero() && iat.After(now) {
			// the server sets iat to its own time: if the local clock is behind, the
			// token expires earlier on it than exp says. A local clock ahead only
			// refreshes early, which is safe.
			expiresAt = expiresAt.Add(-iat.Sub(now))
		}
		if !now.Before(expiresAt) {
			err = errExpiredToken
		} else {
			ts.token = tok
			ts.expiresAt = expiresAt
			ts.refreshAt = expiresAt.Add(-ts.refreshMargin(expiresAt.Sub(now), !tok.Expiry.IsZero()))
			ts.nextAttempt = time.Time{}
			ts.lastErr = nil
			return nil
		}
	}
	if ctx.Err() != nil {
		return err
	}

	ts.lastErr = err
	if ts.token != nil && now.Before(ts.expiresAt) {
		ts.nextAttempt = now.Add(retryWhileValid)
	} else {
		ts.nextAttempt = now.Add(retryWithoutToken)
	}
	return err
}

// refreshMargin is how long before its expiry a token with the given remaining lifetime
// is replaced. A token without exp is used for its whole (assumed) lifetime.
func (ts *TokenSource) refreshMargin(lifetime time.Duration, hasExpiry bool) time.Duration {
	if !hasExpiry {
		return 0
	}
	margin := ts.s.refreshBefore
	if margin <= 0 {
		margin = min(maxRefreshBefore, lifetime/5)
	}
	return min(margin, lifetime/2)
}

// OAuth2 adapts the TokenSource to [oauth2.TokenSource], for example for
// [oauth2.NewClient]. The returned tokens expire when the TokenSource would replace
// them, so caches such as [oauth2.ReuseTokenSource] keep to its refresh policy. Its
// logins are not bound to a request context; the HTTP client's timeout still applies.
func (ts *TokenSource) OAuth2() oauth2.TokenSource {
	return oauth2Source{ts}
}

type oauth2Source struct{ ts *TokenSource }

func (o oauth2Source) Token() (*oauth2.Token, error) {
	tok, err := o.ts.Token(context.Background())
	if err != nil {
		return nil, err
	}
	return &oauth2.Token{AccessToken: tok.Value, TokenType: "Bearer", Expiry: o.ts.replaceAt(tok)}, nil
}

// replaceAt returns when tok is replaced: its refresh time while it is the cached token.
func (ts *TokenSource) replaceAt(tok *Token) time.Time {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.token == tok {
		return ts.refreshAt
	}
	return tok.Expiry
}

// Transport returns an [http.RoundTripper] that sets "Authorization: Bearer <token>" on
// every request and then calls base (http.DefaultTransport if nil). Logins use the
// request's context.
//
// The token is sent to every host the client is used for, so use it only for the APIs
// that should receive the token. Redirects are followed with the token only to the same
// scheme and host as the original request.
func (ts *TokenSource) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{ts: ts, base: base}
}

type transport struct {
	ts   *TokenSource
	base http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !sameOrigin(req, initialRequest(req)) {
		// a redirect elsewhere: net/http dropped the caller's credentials, so do we
		return t.base.RoundTrip(req)
	}
	tok, err := t.ts.Token(req.Context())
	if err != nil {
		// a RoundTripper must close the body, even on errors
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+tok.Value)
	return t.base.RoundTrip(r)
}

// initialRequest returns the first request of a redirect chain.
func initialRequest(req *http.Request) *http.Request {
	for req.Response != nil && req.Response.Request != nil {
		req = req.Response.Request
	}
	return req
}

func sameOrigin(a, b *http.Request) bool {
	return strings.EqualFold(a.URL.Scheme, b.URL.Scheme) && strings.EqualFold(a.URL.Host, b.URL.Host)
}
