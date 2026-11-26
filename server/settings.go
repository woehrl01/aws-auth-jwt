package main

import (
	"os"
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
	signer                  string
	kmsKeyID                string
	kmsRegion               string
	k8sOIDCIssuer           string
	k8sTokenAudience        string
	k8sJWTAudience          string
	k8sNamespaceRegex       string
	k8sTenantClaim          string
	k8sRoles                string
	k8sTokenTTL             time.Duration
}

var settings Settings

const (
	signerFile = "file"
	signerKMS  = "kms"
)

func initSettings() {
	settings = Settings{
		logLevel:                "info",
		policyFolder:            "",
		privateKeyFile:          "",
		publicKeyFile:           "",
		issuer:                  "aws-auth-jwt",
		tokenExpirationDuration: 1 * time.Hour,
		signer:                  signerFile,
		kmsKeyID:                "",
		kmsRegion:               os.Getenv("AWS_REGION"),
		k8sOIDCIssuer:           "",
		k8sTokenAudience:        "plenty-token-svc",
		k8sJWTAudience:          "generic",
		k8sNamespaceRegex:       `^p([0-9]{1,12})$`,
		k8sTenantClaim:          "plenty_id",
		k8sRoles:                "",
		k8sTokenTTL:             0,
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

	if os.Getenv("SIGNER") != "" {
		settings.signer = os.Getenv("SIGNER")
	}

	if os.Getenv("KMS_KEY_ID") != "" {
		settings.kmsKeyID = os.Getenv("KMS_KEY_ID")
	}

	if os.Getenv("KMS_REGION") != "" {
		settings.kmsRegion = os.Getenv("KMS_REGION")
	}

	if os.Getenv("K8S_OIDC_ISSUER") != "" {
		settings.k8sOIDCIssuer = os.Getenv("K8S_OIDC_ISSUER")
	}

	if os.Getenv("K8S_TOKEN_AUDIENCE") != "" {
		settings.k8sTokenAudience = os.Getenv("K8S_TOKEN_AUDIENCE")
	}

	if os.Getenv("K8S_JWT_AUDIENCE") != "" {
		settings.k8sJWTAudience = os.Getenv("K8S_JWT_AUDIENCE")
	}

	if os.Getenv("K8S_NAMESPACE_REGEX") != "" {
		settings.k8sNamespaceRegex = os.Getenv("K8S_NAMESPACE_REGEX")
	}

	if os.Getenv("K8S_TENANT_CLAIM") != "" {
		settings.k8sTenantClaim = os.Getenv("K8S_TENANT_CLAIM")
	}

	if os.Getenv("K8S_ROLES") != "" {
		settings.k8sRoles = os.Getenv("K8S_ROLES")
	}

	if os.Getenv("K8S_TOKEN_TTL") != "" {
		settings.k8sTokenTTL, _ = time.ParseDuration(os.Getenv("K8S_TOKEN_TTL"))
	}

}

func (s *Settings) hasCustomPolicy() bool {
	return s.policyFolder != ""
}

func (s *Settings) hasK8sLogin() bool {
	return s.k8sOIDCIssuer != ""
}

// getK8sTokenTTL returns the lifetime of tokens issued by the Kubernetes login.
func (s *Settings) getK8sTokenTTL() time.Duration {
	if s.k8sTokenTTL > 0 {
		return s.k8sTokenTTL
	}
	return s.tokenExpirationDuration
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
