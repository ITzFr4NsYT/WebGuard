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
	if cfg.ScannerHTTP.ConnectTimeout != defaultScannerConnect ||
		cfg.ScannerHTTP.MaxResponseHeaderBytes != defaultScannerHeaderBytes ||
		cfg.ScannerHTTP.MaxResponseBodyBytes != defaultScannerBodyBytes {
		t.Errorf("unexpected scanner defaults: %#v", cfg.ScannerHTTP)
	}
}

func TestLoadAcceptsValidOverrides(t *testing.T) {
	values := map[string]string{
		"WEBGUARD_HTTP_ADDRESS":                      "127.0.0.1:9090",
		"WEBGUARD_DATABASE_URL":                      "postgresql://user:password@db:5432/app?sslmode=require",
		"WEBGUARD_DATABASE_PING_TIMEOUT":             "3s",
		"WEBGUARD_SHUTDOWN_TIMEOUT":                  "12s",
		"WEBGUARD_SCANNER_CONNECT_TIMEOUT":           "4s",
		"WEBGUARD_SCANNER_TLS_HANDSHAKE_TIMEOUT":     "6s",
		"WEBGUARD_SCANNER_RESPONSE_HEADER_TIMEOUT":   "8s",
		"WEBGUARD_SCANNER_REQUEST_TIMEOUT":           "45s",
		"WEBGUARD_SCANNER_MAX_RESPONSE_HEADER_BYTES": "32768",
		"WEBGUARD_SCANNER_MAX_RESPONSE_BODY_BYTES":   "524288",
	}

	cfg, err := load(func(key string) string { return values[key] })
	if err != nil {
		t.Fatalf("load overrides: %v", err)
	}

	if cfg.DatabasePingTimeout != 3*time.Second || cfg.ShutdownTimeout != 12*time.Second {
		t.Fatalf("unexpected durations: ping=%s shutdown=%s", cfg.DatabasePingTimeout, cfg.ShutdownTimeout)
	}
	if cfg.ScannerHTTP.ConnectTimeout != 4*time.Second ||
		cfg.ScannerHTTP.TLSHandshakeTimeout != 6*time.Second ||
		cfg.ScannerHTTP.ResponseHeaderTimeout != 8*time.Second ||
		cfg.ScannerHTTP.RequestTimeout != 45*time.Second ||
		cfg.ScannerHTTP.MaxResponseHeaderBytes != 32768 ||
		cfg.ScannerHTTP.MaxResponseBodyBytes != 524288 {
		t.Fatalf("unexpected scanner options: %#v", cfg.ScannerHTTP)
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
		{name: "scanner connect maximum", key: "WEBGUARD_SCANNER_CONNECT_TIMEOUT", value: "31s", phrase: "at most"},
		{name: "scanner TLS duration", key: "WEBGUARD_SCANNER_TLS_HANDSHAKE_TIMEOUT", value: "never", phrase: "valid duration"},
		{name: "scanner header timeout", key: "WEBGUARD_SCANNER_RESPONSE_HEADER_TIMEOUT", value: "0s", phrase: "greater than zero"},
		{name: "scanner request maximum", key: "WEBGUARD_SCANNER_REQUEST_TIMEOUT", value: "3m", phrase: "at most"},
		{name: "scanner header bytes", key: "WEBGUARD_SCANNER_MAX_RESPONSE_HEADER_BYTES", value: "lots", phrase: "whole number"},
		{name: "scanner body bytes", key: "WEBGUARD_SCANNER_MAX_RESPONSE_BODY_BYTES", value: "0", phrase: "greater than zero"},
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
