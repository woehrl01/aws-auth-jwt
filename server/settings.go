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
	keyRotation             keyRotationSettings
}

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

	if os.Getenv("TOKEN_EXPIRATION_DURATION") != "" {
		settings.tokenExpirationDuration, _ = time.ParseDuration(os.Getenv("TOKEN_EXPIRATION_DURATION"))
	} else if os.Getenv("TOKEN_EXPIRATION_HOURS") != "" {
		settings.tokenExpirationDuration, _ = time.ParseDuration(os.Getenv("TOKEN_EXPIRATION_HOURS") + "h")
	}

	settings.keyRotation.importPrivateKeyFile = settings.privateKeyFile
	settings.keyRotation.importPublicKeyFile = settings.publicKeyFile
	initKeyRotationSettings(&settings.keyRotation)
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
