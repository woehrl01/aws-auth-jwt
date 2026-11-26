package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/etherlabsio/healthcheck/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	log "github.com/sirupsen/logrus"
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
		Buckets: prometheus.LinearBuckets(0.1, 0.1, 10),
	})
	k8sLoginRequestsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "aws_auth_jwt_k8s_login_requests_total",
		Help: "The total number of kubernetes service account login requests",
	})
	k8sSuccessfulLoginsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "aws_auth_jwt_k8s_successful_login_total",
		Help: "The total number of successful kubernetes service account login requests",
	})
	k8sFailedLoginsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "aws_auth_jwt_k8s_failed_login_total",
		Help: "The total number of failed kubernetes service account login requests",
	}, []string{"reason"})
	stsBackendDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "aws_auth_jwt_sts_backend_duration_seconds",
		Help:    "The duration of the STS backend call",
		Buckets: prometheus.LinearBuckets(0.1, 0.1, 10),
	})
)

func newSigner() (signer, error) {
	switch settings.signer {
	case signerFile:
		keyMaterial, err := getKeyMaterial()
		if err != nil {
			return nil, err
		}
		return newLocalSigner(keyMaterial), nil
	case signerKMS:
		api, err := newKMSClient(settings.kmsRegion)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return newKMSSigner(ctx, api, settings.kmsKeyID)
	default:
		return nil, fmt.Errorf("unknown SIGNER %q, expected %s or %s", settings.signer, signerFile, signerKMS)
	}
}

func startServer() {
	signer, err := newSigner()
	if err != nil {
		log.Fatalf("Could not create signer: %s", err)
		return
	}

	loginHandler := &loginHandler{
		signer:    signer,
		upstream:  NewVaultUpstream(),
		validator: NewAccessValidator(),
	}

	wellKnownHandler := &wellKnownHandler{
		signer: signer,
	}

	http.Handle("/v1/auth/aws/login", loginHandler)
	http.Handle("/.well-known/jwks.json", wellKnownHandler)

	if settings.hasK8sLogin() {
		cfg, err := newK8sLoginConfig(settings)
		if err != nil {
			log.Fatalf("Invalid kubernetes login settings: %s", err)
			return
		}
		http.Handle("/v1/auth/k8s/login", newK8sLoginHandler(cfg, signer, nil))
		log.Infof("Kubernetes service account login enabled for issuer %s", cfg.oidcIssuer)
	}
	http.Handle("/metrics", promhttp.Handler())
	http.Handle("/healthz", healthcheck.Handler(healthcheck.WithTimeout(5*time.Second)))

	log.Info("Starting server on port 8081")
	http.ListenAndServe(":8081", nil)
}

func initLogging() {
	log.SetFormatter(&log.TextFormatter{})
	log.SetOutput(os.Stdout)
	log.SetLevel(settings.getLogLevel())
}

func main() {
	initSettings()
	initLogging()
	startServer()
}
