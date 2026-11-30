package sdk

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func mustToken(t *testing.T, ts *TokenSource) *Token {
	t.Helper()
	tok, err := ts.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func wantLogins(t *testing.T, srv *fakeServer, want int64) {
	t.Helper()
	if got := srv.logins.Load(); got != want {
		t.Fatalf("%d logins, want %d", got, want)
	}
}

func TestTokenSourceCaches(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, time.Hour))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	first := mustToken(t, ts)
	c.advance(30 * time.Minute)
	if second := mustToken(t, ts); second != first {
		t.Error("expected the cached token")
	}
	wantLogins(t, srv, 1)
}

func TestTokenSourceRefreshesEarly(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, 10*time.Minute))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	first := mustToken(t, ts)
	c.advance(8*time.Minute + 59*time.Second)
	mustToken(t, ts)
	wantLogins(t, srv, 1)

	c.advance(2 * time.Second) // 9m01s: less than 1m left
	if second := mustToken(t, ts); second == first {
		t.Error("expected a new token")
	}
	wantLogins(t, srv, 2)
}

func TestTokenSourceShortLifetime(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, time.Minute))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	mustToken(t, ts)
	c.advance(47 * time.Second)
	mustToken(t, ts)
	wantLogins(t, srv, 1)

	c.advance(2 * time.Second) // 49s: less than 20% (12s) left
	mustToken(t, ts)
	wantLogins(t, srv, 2)
}

func TestTokenSourceRefreshBeforeOption(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, time.Hour))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c), WithRefreshBefore(10*time.Minute))

	mustToken(t, ts)
	c.advance(49 * time.Minute)
	mustToken(t, ts)
	wantLogins(t, srv, 1)
	c.advance(2 * time.Minute)
	mustToken(t, ts)
	wantLogins(t, srv, 2)

	// a margin longer than the lifetime is capped at half of it
	ts = NewTokenSource(srv.URL, testCreds, withClock(c), WithRefreshBefore(2*time.Hour))
	mustToken(t, ts)
	mustToken(t, ts)
	wantLogins(t, srv, 3)
}

func TestTokenSourceNoExp(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, 0))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	mustToken(t, ts)
	c.advance(4*time.Minute + 59*time.Second)
	mustToken(t, ts)
	wantLogins(t, srv, 1)

	c.advance(2 * time.Second)
	mustToken(t, ts)
	wantLogins(t, srv, 2)
}

func TestTokenSourceFallbackOnRefreshFailure(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, 10*time.Minute))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	first := mustToken(t, ts)
	srv.setHandler(fail(http.StatusServiceUnavailable, "down"))
	c.advance(9*time.Minute + 30*time.Second) // in the refresh window

	if tok := mustToken(t, ts); tok != first {
		t.Error("expected the cached token while it is valid")
	}
	wantLogins(t, srv, 2)

	c.advance(4 * time.Second) // within 5s of the failed attempt
	mustToken(t, ts)
	wantLogins(t, srv, 2)

	c.advance(time.Second) // 5s after it
	mustToken(t, ts)
	wantLogins(t, srv, 3)

	c.advance(30 * time.Second) // the cached token has expired
	_, err := ts.Token(context.Background())
	var le *LoginError
	if !errors.As(err, &le) || le.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("want the login error once the token has expired, got %v", err)
	}
}

func TestTokenSourceFailureWindow(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, fail(http.StatusServiceUnavailable, "down"))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	_, err1 := ts.Token(context.Background())
	if err1 == nil {
		t.Fatal("expected an error")
	}
	c.advance(500 * time.Millisecond)
	if _, err := ts.Token(context.Background()); err != err1 {
		t.Errorf("want the same error within the window, got %v", err)
	}
	wantLogins(t, srv, 1)

	srv.setHandler(issue(c.now, time.Hour))
	c.advance(600 * time.Millisecond)
	mustToken(t, ts)
	wantLogins(t, srv, 2)
}

func TestTokenSourceSingleFlight(t *testing.T) {
	c := newClock()
	release := make(chan struct{})
	srv := newFakeServer(t, func(w http.ResponseWriter, r *http.Request, n int64) {
		<-release
		issue(c.now, time.Hour)(w, r, n)
	})
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	const callers = 20
	tokens := make([]*Token, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tokens[i], errs[i] = ts.Token(context.Background())
		}()
	}
	time.Sleep(100 * time.Millisecond) // let all callers queue up
	close(release)
	wg.Wait()

	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}

	wantLogins(t, srv, 1)
	for _, tok := range tokens {
		if tok != tokens[0] {
			t.Fatal("callers got different tokens")
		}
	}
}

func TestTokenSourceWaiterCancel(t *testing.T) {
	c := newClock()
	release := make(chan struct{})
	srv := newFakeServer(t, func(w http.ResponseWriter, r *http.Request, n int64) {
		<-release
		issue(c.now, time.Hour)(w, r, n)
	})
	defer close(release)
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	go ts.Token(context.Background()) // the leader, blocked in the server
	for srv.logins.Load() == 0 {
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := ts.Token(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("want DeadlineExceeded, got %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("waiter returned after %v", d)
	}
}

func TestTokenSourceLeaderCancelled(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, func(w http.ResponseWriter, r *http.Request, n int64) {
		if n == 1 {
			<-r.Context().Done() // the first login hangs until its caller gives up
			return
		}
		issue(c.now, time.Hour)(w, r, n)
	})
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	ctx, cancel := context.WithCancel(context.Background())
	leaderDone := make(chan error)
	go func() {
		_, err := ts.Token(ctx)
		leaderDone <- err
	}()
	for srv.logins.Load() == 0 {
		time.Sleep(time.Millisecond)
	}

	waiter := make(chan error)
	go func() {
		_, err := ts.Token(context.Background())
		waiter <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()

	if err := <-leaderDone; !errors.Is(err, context.Canceled) {
		t.Errorf("leader: want Canceled, got %v", err)
	}
	// the cancellation is not cached: the waiter logs in itself
	if err := <-waiter; err != nil {
		t.Errorf("waiter: %v", err)
	}
	wantLogins(t, srv, 2)
}

func TestTokenSourceExpiredToken(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, -time.Minute))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	if _, err := ts.Token(context.Background()); !errors.Is(err, errExpiredToken) {
		t.Errorf("want errExpiredToken, got %v", err)
	}
	if _, err := ts.Token(context.Background()); !errors.Is(err, errExpiredToken) {
		t.Errorf("want errExpiredToken, got %v", err)
	}
	wantLogins(t, srv, 1)

	c.advance(1100 * time.Millisecond)
	ts.Token(context.Background())
	wantLogins(t, srv, 2)
}

func TestTokenSourceClockBehindServer(t *testing.T) {
	c := newClock()
	// the server is 10 minutes ahead: exp is 20 minutes away on the client's clock, but
	// the token expires 10 minutes from now
	srv := newFakeServer(t, issueSkewed(c.now, 10*time.Minute, 10*time.Minute))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	first := mustToken(t, ts)
	if want := c.now().Add(20 * time.Minute); !first.Expiry.Equal(want) {
		t.Errorf("Expiry = %v, want exp %v", first.Expiry, want)
	}
	c.advance(8*time.Minute + 59*time.Second)
	if tok := mustToken(t, ts); tok != first {
		t.Error("expected the cached token")
	}
	wantLogins(t, srv, 1)

	c.advance(2 * time.Second) // 9m01s: less than 1m left on the server's clock
	if tok := mustToken(t, ts); tok == first {
		t.Error("expected a new token before the server-side expiry")
	}
	wantLogins(t, srv, 2)
}

func TestTokenSourceSkewCorrectedMargin(t *testing.T) {
	c := newClock()
	// 1 minute left on the server's clock: refresh at 80% of it (48s), not of 11 minutes
	srv := newFakeServer(t, issueSkewed(c.now, 10*time.Minute, time.Minute))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	mustToken(t, ts)
	c.advance(47 * time.Second)
	mustToken(t, ts)
	wantLogins(t, srv, 1)
	c.advance(2 * time.Second)
	mustToken(t, ts)
	wantLogins(t, srv, 2)
}

func TestTokenSourceExpiredOnServerClock(t *testing.T) {
	c := newClock()
	// exp is 5 minutes away locally, but the server is 10 minutes ahead
	srv := newFakeServer(t, issueSkewed(c.now, 10*time.Minute, -5*time.Minute))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	if _, err := ts.Token(context.Background()); !errors.Is(err, errExpiredToken) {
		t.Errorf("want errExpiredToken, got %v", err)
	}
}

func TestTokenSourceNoOrNegativeSkew(t *testing.T) {
	for _, skew := range []time.Duration{0, -10 * time.Minute} {
		c := newClock()
		srv := newFakeServer(t, issueSkewed(c.now, skew, time.Hour))
		ts := NewTokenSource(srv.URL, testCreds, withClock(c))
		lifetime := time.Hour + skew // on the client's clock

		first := mustToken(t, ts)
		if want := c.now().Add(lifetime); !first.Expiry.Equal(want) {
			t.Errorf("skew %v: Expiry = %v, want %v", skew, first.Expiry, want)
		}
		c.advance(lifetime - time.Minute - time.Second)
		if tok := mustToken(t, ts); tok != first {
			t.Errorf("skew %v: expected the cached token", skew)
		}
		wantLogins(t, srv, 1)
		c.advance(2 * time.Second)
		if tok := mustToken(t, ts); tok == first {
			t.Errorf("skew %v: expected a new token", skew)
		}
		wantLogins(t, srv, 2)
	}
}

func TestTransport(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, time.Hour))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	var gotAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer api.Close()

	client := &http.Client{Transport: ts.Transport(nil)}
	req, _ := http.NewRequest(http.MethodGet, api.URL, nil)
	req.Header.Set("X-Original", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if want := "Bearer " + mustToken(t, ts).Value; gotAuth != want {
		t.Errorf("Authorization = %q, want %q", gotAuth, want)
	}
	if req.Header.Get("Authorization") != "" {
		t.Error("the caller's request was modified")
	}
}

type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }

func TestTransportError(t *testing.T) {
	srv := newFakeServer(t, fail(http.StatusUnauthorized, ""))
	ts := NewTokenSource(srv.URL, testCreds)

	body := &closeTracker{Reader: strings.NewReader("payload")}
	req, _ := http.NewRequest(http.MethodPost, "http://api.invalid", body)
	_, err := ts.Transport(nil).RoundTrip(req)
	var le *LoginError
	if !errors.As(err, &le) || le.StatusCode != http.StatusUnauthorized {
		t.Errorf("want the login error, got %v", err)
	}
	if !body.closed {
		t.Error("request body not closed")
	}
}

func TestOAuth2(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(time.Now, time.Hour))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	var gotAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer api.Close()

	resp, err := oauth2.NewClient(context.Background(), ts.OAuth2()).Get(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(gotAuth, "Bearer ey") {
		t.Errorf("Authorization = %q", gotAuth)
	}
}

func TestTransportRedirect(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, time.Hour))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))

	var otherAuth string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherAuth = r.Header.Get("Authorization")
	}))
	defer other.Close()
	// the same server under another host name: a different origin
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)

	var sameAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/elsewhere":
			http.Redirect(w, r, otherURL+"/", http.StatusFound)
		case "/moved":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			sameAuth = r.Header.Get("Authorization")
		}
	}))
	defer api.Close()

	client := &http.Client{Transport: ts.Transport(nil)}
	for _, path := range []string{"/elsewhere", "/moved"} {
		resp, err := client.Get(api.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if otherAuth != "" {
		t.Errorf("token sent to another origin after a redirect: %q", otherAuth)
	}
	if !strings.HasPrefix(sameAuth, "Bearer ") {
		t.Errorf("token missing after a same-origin redirect: %q", sameAuth)
	}
}

func TestOAuth2ExpiryFollowsRefresh(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, time.Hour))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c), WithRefreshBefore(10*time.Minute))

	tok, err := ts.OAuth2().Token()
	if err != nil {
		t.Fatal(err)
	}
	if want := c.now().Add(50 * time.Minute); !tok.Expiry.Equal(want) {
		t.Errorf("Expiry = %v, want the refresh time %v", tok.Expiry, want)
	}

	// without exp, the token is replaced after 5 minutes, not cached forever
	srv.setHandler(issue(c.now, 0))
	noExp := NewTokenSource(srv.URL, testCreds, withClock(c))
	tok, err = noExp.OAuth2().Token()
	if err != nil {
		t.Fatal(err)
	}
	if want := c.now().Add(noExpiryLifetime); !tok.Expiry.Equal(want) {
		t.Errorf("Expiry = %v, want %v", tok.Expiry, want)
	}
}

func TestTokenSourceWaitersServeCachedDuringRefresh(t *testing.T) {
	c := newClock()
	srv := newFakeServer(t, issue(c.now, 10*time.Minute))
	ts := NewTokenSource(srv.URL, testCreds, withClock(c))
	first := mustToken(t, ts)

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock) // runs before the server is closed
	srv.setHandler(func(w http.ResponseWriter, r *http.Request, n int64) {
		<-release
		issue(c.now, 10*time.Minute)(w, r, n)
	})
	c.advance(9*time.Minute + 30*time.Second) // inside the refresh window, still valid

	leader := make(chan *Token)
	go func() {
		tok, _ := ts.Token(context.Background())
		leader <- tok
	}()
	for srv.logins.Load() < 2 {
		time.Sleep(time.Millisecond)
	}

	// the refresh hangs; other callers get the still valid token without waiting
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tok, err := ts.Token(ctx)
	if err != nil {
		t.Fatalf("waiter: %v", err)
	}
	if tok != first {
		t.Error("waiter: expected the cached token")
	}

	unblock()
	if tok := <-leader; tok == nil || tok == first {
		t.Error("leader: expected the new token")
	}
	wantLogins(t, srv, 2)
}
