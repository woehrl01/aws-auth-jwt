package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/etherlabsio/healthcheck/v2"
)

// TestMain runs the tests with the default settings, as the server does, so that
// tests don't depend on each other's settings changes.
func TestMain(m *testing.M) {
	initSettings()
	os.Exit(m.Run())
}

func TestNewHTTPServerTimeouts(t *testing.T) {
	s := newHTTPServer(":0", http.NotFoundHandler())
	if s.ReadHeaderTimeout != 5*time.Second || s.ReadTimeout != 15*time.Second || s.WriteTimeout != 30*time.Second || s.IdleTimeout != 60*time.Second {
		t.Errorf("unexpected timeouts: %+v", s)
	}
}

func TestServeGracefulShutdown(t *testing.T) {
	captureLogs(t)

	var draining atomic.Bool
	mux := http.NewServeMux()
	mux.Handle("/readyz", healthcheck.Handler(healthcheck.WithChecker("shutdown", drainingChecker(&draining))))
	mux.HandleFunc("/work", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + listener.Addr().String()
	server := newHTTPServer(":0", mux)

	ctx, cancel := context.WithCancel(context.Background())
	const delay = 500 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- serve(ctx, server, listener, delay, &draining) }()

	// without keep-alive the transport does not leave unused new connections behind,
	// which Shutdown would only close after 5s
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	status := func(path string) int {
		resp, err := client.Get(base + path)
		if err != nil {
			return -1
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := status("/readyz"); got != http.StatusOK {
		t.Fatalf("readyz before shutdown: %d", got)
	}

	cancel()
	deadline := time.Now().Add(delay / 2)
	for !draining.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// during the delay the server reports not ready but keeps serving
	if got := status("/readyz"); got != http.StatusServiceUnavailable {
		t.Errorf("readyz during shutdown delay: %d", got)
	}
	if got := status("/work"); got != http.StatusOK {
		t.Errorf("request during shutdown delay: %d", got)
	}
	select {
	case err := <-done:
		t.Fatalf("serve returned before the shutdown delay: %v", err)
	default:
	}

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after the shutdown delay")
	}
	if got := status("/work"); got != -1 {
		t.Errorf("server still serving after shutdown: %d", got)
	}
}
