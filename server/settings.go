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
