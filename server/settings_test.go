package main

import (
	"testing"
	"time"
)

func TestParseTokenExpiration(t *testing.T) {
	cases := []struct {
		name, duration, hours string
		want                  time.Duration
		wantErr               bool
	}{
		{name: "unset"},
		{name: "duration", duration: "90m", want: 90 * time.Minute},
		{name: "hours", hours: "2", want: 2 * time.Hour},
		{name: "duration wins over hours", duration: "30m", hours: "2", want: 30 * time.Minute},
		{name: "invalid duration", duration: "1 hour", wantErr: true},
		{name: "zero duration", duration: "0s", wantErr: true},
		{name: "negative duration", duration: "-1h", wantErr: true},
		{name: "invalid hours", hours: "1h", wantErr: true},
		{name: "zero hours", hours: "0", wantErr: true},
		{name: "negative hours", hours: "-2", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseTokenExpiration(tc.duration, tc.hours)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestInitSettingsServerOptions(t *testing.T) {
	t.Setenv("IAM_SERVER_ID", "my-server")
	t.Setenv("SHUTDOWN_DELAY", "7s")
	t.Setenv("TOKEN_EXPIRATION_HOURS", "3")
	t.Setenv("METRICS_PORT", "9102")
	t.Cleanup(func() { initSettings() })
	initSettings()

	if settings.iamServerID != "my-server" {
		t.Errorf("unexpected iamServerID: %q", settings.iamServerID)
	}
	if settings.shutdownDelay != 7*time.Second {
		t.Errorf("unexpected shutdownDelay: %s", settings.shutdownDelay)
	}
	if settings.tokenExpirationDuration != 3*time.Hour {
		t.Errorf("unexpected tokenExpirationDuration: %s", settings.tokenExpirationDuration)
	}
	if settings.metricsPort != 9102 {
		t.Errorf("unexpected metricsPort: %d", settings.metricsPort)
	}
}

func TestInitSettingsDefaults(t *testing.T) {
	for _, env := range []string{"IAM_SERVER_ID", "SHUTDOWN_DELAY", "TOKEN_EXPIRATION_HOURS", "TOKEN_EXPIRATION_DURATION", "METRICS_PORT"} {
		t.Setenv(env, "")
	}
	initSettings()
	if settings.metricsPort != defaultMetricsPort {
		t.Errorf("unexpected default metricsPort: %d", settings.metricsPort)
	}
	if settings.iamServerID != "" || settings.shutdownDelay != 5*time.Second || settings.tokenExpirationDuration != time.Hour {
		t.Errorf("unexpected defaults: %q %s %s", settings.iamServerID, settings.shutdownDelay, settings.tokenExpirationDuration)
	}
}
