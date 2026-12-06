package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

type Settings struct {
	logLevel                string
	policyFolder            string
	privateKeyFile          string
	publicKeyFile           string
	issuer                  string
	tokenExpirationDuration time.Duration
	// signingAlgorithm is the algorithm of newly generated signing keys (RS256 or
	// ES256). Existing keys keep the algorithm of their key type.
	signingAlgorithm string
	// iamServerID, if set, must be sent by clients as signed X-Vault-AWS-IAM-Server-ID
	// header, binding the signed STS request to this server.
	iamServerID string
	// shutdownDelay is how long the server keeps serving after SIGTERM while reporting
	// not ready, so that load balancers stop routing to it before it closes.
	shutdownDelay  time.Duration
	keyRotation    keyRotationSettings
	kubernetesAuth kubernetesAuthSettings
	// allowPermissivePolicy lets the server start with a policy that allows any
	// identity, see checkPolicyNotPermissive.
	allowPermissivePolicy bool
	// metricsPort is the port of the separate listener serving /metrics, so that
	// metrics aren't reachable where the login and discovery endpoints are exposed.
	metricsPort int
}

const (
	serverPort         = 8081
	defaultMetricsPort = 9090
)

// keyRotationSettings configures the Kubernetes based signing key rotation.
type keyRotationSettings struct {
	// enabled switches from a static key (file / generated) to keys stored as Kubernetes secrets.
	enabled bool
	// namespace in which the key secrets and the leader election lease live.
	namespace string
	// secretPrefix is used as name prefix for the key secrets and to label them,
	// so multiple installations can share a namespace.
	secretPrefix string
	// interval is how long a key is used for signing before it is replaced.
	interval time.Duration
	// prePublish is how long a new key is published in the JWKS before it is used for signing,
	// so that consumers caching the JWKS learn about it in time.
	prePublish time.Duration
	// retentionGrace is how long a retired key stays published after the last token signed with it expired.
	retentionGrace time.Duration
	// leaseName is the name of the lease used to elect the instance that creates and deletes keys.
	leaseName string
	// identity of this instance for the leader election.
	identity string
	// importSecret is the name of a pre-existing secret (e.g. the former mounted
	// cert-manager secret) whose key pair is imported as the first managed key.
	// This keeps the key id stable when migrating from mounted keys.
	importSecret string
	// importPrivateKey / importPublicKey are the data keys inside importSecret.
	importPrivateKey string
	importPublicKey  string
	// importPrivateKeyFile / importPublicKeyFile are imported if no import secret is
	// configured (PRIVATE_KEY_FILE / PUBLIC_KEY_FILE of the former setup).
	importPrivateKeyFile string
	importPublicKeyFile  string
	// algorithm of newly generated keys, see Settings.signingAlgorithm. Empty means RS256.
	algorithm string
}

var settings Settings

// minPrePublish is the shortest allowed time between publishing a new key and signing with it.
const minPrePublish = 1 * time.Hour

const serviceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

func initSettings() {
	settings = Settings{
		logLevel:                "info",
		policyFolder:            "",
		privateKeyFile:          "",
		publicKeyFile:           "",
		issuer:                  "aws-auth-jwt",
		tokenExpirationDuration: 1 * time.Hour,
		shutdownDelay:           5 * time.Second,
		keyRotation: keyRotationSettings{
			secretPrefix:     "aws-auth-jwt",
			interval:         30 * 24 * time.Hour,
			prePublish:       24 * time.Hour,
			retentionGrace:   1 * time.Hour,
			importPrivateKey: "tls.key",
			importPublicKey:  "tls.crt",
		},
	}

	if os.Getenv("LOG_LEVEL") != "" {
		settings.logLevel = os.Getenv("LOG_LEVEL")
	}

	if os.Getenv("OPA_POLICY_FILE") != "" {
		settings.policyFolder = os.Getenv("OPA_POLICY_FILE")
	}

	if os.Getenv("OPA_POLICY_FOLDER") != "" {
		settings.policyFolder = os.Getenv("OPA_POLICY_FOLDER")
	}

	if os.Getenv("PRIVATE_KEY_FILE") != "" {
		settings.privateKeyFile = os.Getenv("PRIVATE_KEY_FILE")
	}

	if os.Getenv("PUBLIC_KEY_FILE") != "" {
		settings.publicKeyFile = os.Getenv("PUBLIC_KEY_FILE")
	}

	if os.Getenv("ISSUER") != "" {
		settings.issuer = os.Getenv("ISSUER")
	}

	tokenExpiration, err := parseTokenExpiration(os.Getenv("TOKEN_EXPIRATION_DURATION"), os.Getenv("TOKEN_EXPIRATION_HOURS"))
	if err != nil {
		log.Fatal(err)
	}
	if tokenExpiration > 0 {
		settings.tokenExpirationDuration = tokenExpiration
	}

	settings.signingAlgorithm, err = parseSigningAlgorithm(os.Getenv("SIGNING_ALGORITHM"))
	if err != nil {
		log.Fatal(err)
	}

	settings.iamServerID = os.Getenv("IAM_SERVER_ID")
	settings.allowPermissivePolicy = os.Getenv("ALLOW_PERMISSIVE_POLICY") == "true"
	settings.kubernetesAuth = kubernetesAuthSettings{
		enabled:     os.Getenv("KUBERNETES_AUTH_ENABLED") == "true",
		audience:    defaultKubernetesAudience,
		maxTokenTTL: defaultMaxTokenTTL,
		caFile:      os.Getenv("KUBERNETES_AUTH_CA_FILE"),
	}
	if a := os.Getenv("KUBERNETES_AUTH_AUDIENCE"); a != "" {
		settings.kubernetesAuth.audience = a
	}
	parseDurationEnv("KUBERNETES_AUTH_MAX_TOKEN_TTL", &settings.kubernetesAuth.maxTokenTTL)

	settings.metricsPort = defaultMetricsPort
	if v := os.Getenv("METRICS_PORT"); v != "" {
		port, err := strconv.Atoi(v)
		if err != nil || port < 1 || port > 65535 || port == serverPort {
			log.Fatalf("METRICS_PORT must be a port number other than %d, got %q", serverPort, v)
		}
		settings.metricsPort = port
	}

	parseDurationEnv("SHUTDOWN_DELAY", &settings.shutdownDelay)
	if settings.shutdownDelay < 0 {
		log.Fatal("SHUTDOWN_DELAY must be >= 0")
	}

	settings.keyRotation.importPrivateKeyFile = settings.privateKeyFile
	settings.keyRotation.importPublicKeyFile = settings.publicKeyFile
	settings.keyRotation.algorithm = settings.signingAlgorithm
	initKeyRotationSettings(&settings.keyRotation)
}

// parseTokenExpiration parses TOKEN_EXPIRATION_DURATION (a Go duration) or, if that is
// empty, the legacy TOKEN_EXPIRATION_HOURS (a number of hours). It returns 0 if neither
// is set and an error if the set value is invalid or not positive.
func parseTokenExpiration(duration, hours string) (time.Duration, error) {
	name, value := "TOKEN_EXPIRATION_DURATION", duration
	if value == "" {
		if hours == "" {
			return 0, nil
		}
		name, value = "TOKEN_EXPIRATION_HOURS", hours+"h"
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid value for %s: %s", name, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return d, nil
}

func initKeyRotationSettings(s *keyRotationSettings) {
	s.enabled, _ = strconv.ParseBool(os.Getenv("KEY_ROTATION_ENABLED"))

	if v := os.Getenv("KEY_ROTATION_SECRET_PREFIX"); v != "" {
		s.secretPrefix = v
	}
	parseDurationEnv("KEY_ROTATION_INTERVAL", &s.interval)
	parseDurationEnv("KEY_ROTATION_PREPUBLISH", &s.prePublish)
	parseDurationEnv("KEY_ROTATION_RETENTION_GRACE", &s.retentionGrace)

	s.leaseName = s.secretPrefix + "-key-rotation"
	if v := os.Getenv("KEY_ROTATION_LEASE_NAME"); v != "" {
		s.leaseName = v
	}

	s.importSecret = os.Getenv("KEY_ROTATION_IMPORT_SECRET")
	if v := os.Getenv("KEY_ROTATION_IMPORT_PRIVATE_KEY"); v != "" {
		s.importPrivateKey = v
	}
	if v := os.Getenv("KEY_ROTATION_IMPORT_PUBLIC_KEY"); v != "" {
		s.importPublicKey = v
	}

	s.namespace = os.Getenv("POD_NAMESPACE")
	if s.namespace == "" {
		if data, err := os.ReadFile(serviceAccountNamespaceFile); err == nil {
			s.namespace = strings.TrimSpace(string(data))
		}
	}

	s.identity = os.Getenv("POD_NAME")
	if s.identity == "" {
		s.identity, _ = os.Hostname()
	}
}

func parseDurationEnv(name string, target *time.Duration) {
	v := os.Getenv(name)
	if v == "" {
		return
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		log.Fatalf("invalid duration for %s: %s", name, err)
	}
	*target = d
}

func (s *keyRotationSettings) validate() error {
	if s.namespace == "" {
		return fmt.Errorf("namespace could not be determined, set POD_NAMESPACE")
	}
	if s.identity == "" {
		return fmt.Errorf("instance identity could not be determined, set POD_NAME")
	}
	if s.interval <= 0 {
		return fmt.Errorf("KEY_ROTATION_INTERVAL must be positive")
	}
	// A too short pre-publish window would let instances sign with a key that other
	// instances (or JWKS caches of consumers) do not know yet.
	if s.prePublish < minPrePublish {
		return fmt.Errorf("KEY_ROTATION_PREPUBLISH must be at least %s", minPrePublish)
	}
	if s.prePublish >= s.interval {
		return fmt.Errorf("KEY_ROTATION_PREPUBLISH must be smaller than KEY_ROTATION_INTERVAL")
	}
	if s.retentionGrace < 0 {
		return fmt.Errorf("KEY_ROTATION_RETENTION_GRACE must be >= 0")
	}
	return nil
}

func (s *Settings) hasCustomPolicy() bool {
	return s.policyFolder != ""
}

func (s *Settings) hasCustomKeys() bool {
	if (s.privateKeyFile == "") != (s.publicKeyFile == "") {
		log.Warn("Only one of PRIVATE_KEY_FILE and PUBLIC_KEY_FILE is set, both are needed to use static keys, ignoring it")
	}
	return s.privateKeyFile != "" && s.publicKeyFile != ""
}

func (s *Settings) getLogLevel() log.Level {
	switch os.Getenv("LOG_LEVEL") {
	case "debug":
		return log.DebugLevel
	case "info":
		return log.InfoLevel
	case "warn":
		return log.WarnLevel
	case "error":
		return log.ErrorLevel
	case "fatal":
		return log.FatalLevel
	case "panic":
		return log.PanicLevel
	default:
		return log.InfoLevel
	}
}

// parseSigningAlgorithm validates SIGNING_ALGORITHM; empty means RS256.
func parseSigningAlgorithm(v string) (string, error) {
	switch v {
	case "":
		return algRS256, nil
	case algRS256, algES256:
		return v, nil
	default:
		return "", fmt.Errorf("SIGNING_ALGORITHM must be RS256 or ES256, got %q", v)
	}
}
