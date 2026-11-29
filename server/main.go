package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/etherlabsio/healthcheck/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	log "github.com/sirupsen/logrus"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"woehrl01/aws_auth_jwt/internal/logging"
)

var (
	loginRequestsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "aws_auth_jwt_login_requests_total",
		Help: "The total number of login requests",
	})
	successfulLoginsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "aws_auth_jwt_successful_login_total",
		Help: "The total number of successful login requests",
	}, []string{"role"})
	failedLoginsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "aws_auth_jwt_failed_login_total",
		Help: "The total number of failed login requests",
	})
	jwksTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "aws_auth_jwt_jwks_total",
		Help: "The total number of jwks requests",
	})
	policyEvaluationDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "aws_auth_jwt_policy_evaluation_duration_seconds",
		Help:    "The duration of policy evaluation",
		Buckets: []float64{0.0, 0.1, 1.0, 5.0},
	})
	stsBackendDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "aws_auth_jwt_sts_backend_duration_seconds",
		Help:    "The duration of the STS backend call",
		Buckets: []float64{0.0, 0.1, 1.0, 5.0},
	})
)

// setupKeyProvider returns the key provider and a readiness check for it.
func setupKeyProvider(ctx context.Context) (keyProvider, healthcheck.CheckerFunc) {
	if !settings.keyRotation.enabled {
		keyMaterial, err := getKeyMaterial()
		if err != nil {
			log.Fatalf("Could not get key material: %s", err)
		}
		log.Warn("Key rotation is disabled, using a static signing key")
		return &staticKeyProvider{keys: keyMaterial}, func(context.Context) error { return nil }
	}

	if err := settings.keyRotation.validate(); err != nil {
		log.Fatalf("Invalid key rotation settings: %s", err)
	}
	config, err := rest.InClusterConfig()
	if err != nil {
		log.Fatalf("Key rotation requires running inside Kubernetes: %s", err)
	}
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Fatalf("Could not create Kubernetes client: %s", err)
	}

	provider := newKubernetesKeyProvider(client, settings.keyRotation, settings.tokenExpirationDuration)
	go func() {
		if err := provider.Run(ctx); err != nil && ctx.Err() == nil {
			log.Fatalf("Signing key management failed: %s", err)
		}
	}()
	return provider, func(context.Context) error { return provider.ready() }
}

func startServer(ctx context.Context) {
	keys, keysReady := setupKeyProvider(ctx)

	loginHandler := &loginHandler{
		keys:      keys,
		upstream:  NewVaultUpstream(),
		validator: NewAccessValidator(),
	}

	wellKnownHandler := &wellKnownHandler{
		keys: keys,
	}

	mux := http.NewServeMux()
	mux.Handle("/v1/auth/aws/login", loginHandler)
	mux.Handle("/.well-known/jwks.json", wellKnownHandler)
	mux.Handle("/metrics", promhttp.Handler())
	mux.Handle("/healthz", healthcheck.Handler(healthcheck.WithTimeout(5*time.Second)))
	mux.Handle("/readyz", healthcheck.Handler(
		healthcheck.WithTimeout(5*time.Second),
		healthcheck.WithChecker("signing-key", keysReady),
	))

	server := &http.Server{Addr: ":8081", Handler: mux}
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Warnf("Graceful shutdown did not complete: %s", err)
		}
	}()

	log.Info("Starting server on port 8081")
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server failed: %s", err)
	}
	// ListenAndServe returns as soon as the listener is closed; wait for in-flight
	// requests to drain
	<-shutdownDone
}

func initLogging() {
	log.SetFormatter(&log.TextFormatter{})
	log.SetOutput(os.Stdout)
	log.SetLevel(settings.getLogLevel())
	logging.RedirectAll()
}

func main() {
	initSettings()
	initLogging()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startServer(ctx)
}
