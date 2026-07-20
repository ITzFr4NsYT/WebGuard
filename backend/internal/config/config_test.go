package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadUsesDefaults(t *testing.T) {
	cfg, err := load(func(string) string { return "" })
	if err != nil {
		t.Fatalf("load defaults: %v", err)
	}

	if cfg.HTTPAddress != defaultHTTPAddress {
		t.Errorf("HTTPAddress = %q, want %q", cfg.HTTPAddress, defaultHTTPAddress)
	}
	if cfg.DatabasePingTimeout != defaultDatabasePing {
		t.Errorf("DatabasePingTimeout = %s, want %s", cfg.DatabasePingTimeout, defaultDatabasePing)
	}
}

func TestLoadAcceptsValidOverrides(t *testing.T) {
	values := map[string]string{
		"WEBGUARD_HTTP_ADDRESS":          "127.0.0.1:9090",
		"WEBGUARD_DATABASE_URL":          "postgresql://user:password@db:5432/app?sslmode=require",
		"WEBGUARD_DATABASE_PING_TIMEOUT": "3s",
		"WEBGUARD_SHUTDOWN_TIMEOUT":      "12s",
	}

	cfg, err := load(func(key string) string { return values[key] })
	if err != nil {
		t.Fatalf("load overrides: %v", err)
	}

	if cfg.DatabasePingTimeout != 3*time.Second || cfg.ShutdownTimeout != 12*time.Second {
		t.Fatalf("unexpected durations: ping=%s shutdown=%s", cfg.DatabasePingTimeout, cfg.ShutdownTimeout)
	}
}

func TestLoadRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		key    string
		value  string
		phrase string
	}{
		{name: "listen address", key: "WEBGUARD_HTTP_ADDRESS", value: "not an address", phrase: "valid TCP"},
		{name: "listen hostname", key: "WEBGUARD_HTTP_ADDRESS", value: "example.com:8080", phrase: "empty or an IP"},
		{name: "listen port", key: "WEBGUARD_HTTP_ADDRESS", value: ":70000", phrase: "between 1 and 65535"},
		{name: "database scheme", key: "WEBGUARD_DATABASE_URL", value: "mysql://db/app", phrase: "postgres"},
		{name: "database URL", key: "WEBGUARD_DATABASE_URL", value: "postgres://", phrase: "valid PostgreSQL"},
		{name: "ping duration", key: "WEBGUARD_DATABASE_PING_TIMEOUT", value: "forever", phrase: "valid duration"},
		{name: "zero timeout", key: "WEBGUARD_SHUTDOWN_TIMEOUT", value: "0s", phrase: "greater than zero"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]string{tt.key: tt.value}
			_, err := load(func(key string) string { return values[key] })
			if err == nil || !strings.Contains(err.Error(), tt.phrase) {
				t.Fatalf("load error = %v, want phrase %q", err, tt.phrase)
			}
		})
	}
}
