package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/etherlabsio/healthcheck/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	log "github.com/sirupsen/logrus"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/woehrl01/aws-auth-jwt/internal/logging"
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
	precheckDeniedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "aws_auth_jwt_precheck_denied_total",
		Help: "The total number of logins denied by the policy's precheck, before the credential was verified",
	}, []string{"method"})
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

// setupKeyProvider returns the key provider, a readiness check for it and a channel
// that is closed once the provider stopped (i.e. released its lease) after ctx is done.
func setupKeyProvider(ctx context.Context) (keyProvider, healthcheck.CheckerFunc, <-chan struct{}) {
	stopped := make(chan struct{})
	if !settings.keyRotation.enabled {
		keyMaterial, err := getKeyMaterial()
		if err != nil {
			log.Fatalf("Could not get key material: %s", err)
		}
		log.Warn("Key rotation is disabled, using a static signing key")
		if settings.hasCustomKeys() {
			warnIfWeakKey(keyMaterial, settings.privateKeyFile)
		}
		close(stopped)
		return &staticKeyProvider{keys: keyMaterial}, func(context.Context) error { return nil }, stopped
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
		defer close(stopped)
		if err := provider.Run(ctx); err != nil && ctx.Err() == nil {
			log.Fatalf("Signing key management failed: %s", err)
		}
	}()
	return provider, func(context.Context) error { return provider.ready() }, stopped
}

const (
	// shutdownTimeout bounds draining in-flight requests after the shutdown delay.
	shutdownTimeout = 10 * time.Second
	// providerStopTimeout bounds waiting for the key provider to release its lease.
	providerStopTimeout = 10 * time.Second
)

func startServer(ctx context.Context) {
	// The key provider outlives ctx: it keeps the key cache fresh while requests are
	// drained and is only stopped (releasing the lease) once the server is shut down.
	providerCtx, stopProvider := context.WithCancel(context.Background())
	defer stopProvider()
	keys, keysReady, providerStopped := setupKeyProvider(providerCtx)

	validator := NewAccessValidator()
	checkPolicyNotPermissive(validator)
	loginHandler := &loginHandler{
		keys:      keys,
		upstream:  NewSTSUpstream(settings.iamServerID),
		validator: validator,
	}

	var kubernetesLogin http.Handler
	if settings.kubernetesAuth.enabled {
		kubernetesLogin = newKubernetesLoginHandler(settings.kubernetesAuth, keys, loginHandler.validator)
	}

	wellKnownHandler := &wellKnownHandler{
		keys: keys,
	}

	var draining atomic.Bool

	mux := http.NewServeMux()
	mux.Handle("/v1/auth/aws/login", loginHandler)
	if kubernetesLogin != nil {
		mux.Handle("/v1/auth/kubernetes/login", kubernetesLogin)
	}
	mux.Handle("/.well-known/jwks.json", wellKnownHandler)
	mux.Handle("/.well-known/openid-configuration", newDiscoveryHandler(settings.issuer, advertisedAlgorithms(settings.signingAlgorithm)))
	mux.Handle("/healthz", healthcheck.Handler(healthcheck.WithTimeout(5*time.Second)))
	mux.Handle("/readyz", healthcheck.Handler(
		healthcheck.WithTimeout(5*time.Second),
		healthcheck.WithChecker("shutdown", drainingChecker(&draining)),
		healthcheck.WithChecker("signing-key", keysReady),
	))

	server := newHTTPServer(fmt.Sprintf(":%d", serverPort), mux)
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatalf("Server failed: %s", err)
	}

	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())
	metricsServer := newHTTPServer(fmt.Sprintf(":%d", settings.metricsPort), metricsMux)
	metricsListener, err := net.Listen("tcp", metricsServer.Addr)
	if err != nil {
		log.Fatalf("Metrics server failed: %s", err)
	}
	go func() {
		if err := metricsServer.Serve(metricsListener); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Metrics server failed: %s", err)
		}
	}()

	log.Infof("Starting server on port %d, metrics on port %d", serverPort, settings.metricsPort)
	if err := serve(ctx, server, listener, settings.shutdownDelay, &draining); err != nil {
		log.Fatalf("Server failed: %s", err)
	}
	// metrics stay available until the server stopped, then there's nothing left to report
	_ = metricsServer.Close()

	stopProvider()
	select {
	case <-providerStopped:
	case <-time.After(providerStopTimeout):
		log.Warn("Signing key management did not stop in time")
	}
}

// checkPolicyNotPermissive refuses to start with a policy that issues tokens to
// any AWS account or any cluster, unless that is explicitly allowed.
func checkPolicyNotPermissive(v *AccessValidatior) {
	methods := []string{authMethodAWS}
	if settings.kubernetesAuth.enabled {
		methods = append(methods, authMethodKubernetes)
	}
	permissive := v.permissiveFor(methods)
	if len(permissive) == 0 {
		return
	}
	if settings.allowPermissivePolicy {
		log.Warnf("The policy allows %v logins of any AWS account / cluster (ALLOW_PERMISSIVE_POLICY=true)", permissive)
		return
	}
	log.Fatalf("The policy allows %v logins of any AWS account / cluster, e.g. it contains \"allow := true\" or only checks the audience. Restrict it to your AWS accounts / clusters, or set ALLOW_PERMISSIVE_POLICY=true for testing", permissive)
}

// newKubernetesLoginHandler sets up the Kubernetes login.
func newKubernetesLoginHandler(cfg kubernetesAuthSettings, keys keyProvider, v validator) http.Handler {
	verifier, err := newKubernetesVerifier(cfg)
	if err != nil {
		log.Fatalf("Invalid Kubernetes login settings: %s", err)
	}
	log.WithFields(log.Fields{"audience": cfg.audience, "max_token_ttl": cfg.maxTokenTTL}).Info("Kubernetes login enabled, the policy's precheck decides which issuers are trusted")
	log.Warn("Make sure the policy checks input.auth_method, the same policy decides about AWS and Kubernetes logins")
	return &kubernetesLoginHandler{keys: keys, verifier: verifier, validator: v}
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// drainingChecker fails the readiness check once the server is shutting down.
func drainingChecker(draining *atomic.Bool) healthcheck.CheckerFunc {
	return func(context.Context) error {
		if draining.Load() {
			return errors.New("shutting down")
		}
		return nil
	}
}

// serve runs server on listener until ctx is done. It then reports not ready (via
// draining), keeps serving for shutdownDelay so that load balancers stop sending
// traffic, and finally shuts the server down, waiting for in-flight requests.
func serve(ctx context.Context, server *http.Server, listener net.Listener, shutdownDelay time.Duration, draining *atomic.Bool) error {
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}

	draining.Store(true)
	log.Infof("Shutting down, waiting %s before closing the server", shutdownDelay)
	time.Sleep(shutdownDelay)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Warnf("Graceful shutdown did not complete: %s", err)
	}
	if err := <-serveErr; err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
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
