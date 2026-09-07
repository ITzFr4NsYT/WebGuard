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
	if cfg.ScannerDNS != defaultScannerDNS ||
		cfg.ScannerScanTimeout != defaultScannerScan ||
		cfg.ScannerRedirects.MaxRedirects != defaultScannerRedirects ||
		cfg.ScannerConcurrent != defaultScannerConcurrent {
		t.Errorf(
			"unexpected scanner orchestration defaults: DNS=%s scan=%s redirects=%d concurrent=%d",
			cfg.ScannerDNS,
			cfg.ScannerScanTimeout,
			cfg.ScannerRedirects.MaxRedirects,
			cfg.ScannerConcurrent,
		)
	}
	if cfg.BootstrapEnabled ||
		cfg.SessionDuration != defaultSessionDuration ||
		cfg.SessionCookieName != defaultSessionCookieName ||
		!cfg.SessionCookieSecure ||
		cfg.SessionCookieSameSite != defaultSessionCookieSameSite {
		t.Errorf("unexpected authentication defaults: %#v", cfg)
	}
	if cfg.LoginRateAttempts != defaultLoginRateAttempts ||
		cfg.LoginRateWindow != defaultLoginRateWindow ||
		cfg.ScanRateAttempts != defaultScanRateAttempts ||
		cfg.ScanRateWindow != defaultScanRateWindow ||
		cfg.ScanTargetCooldown != defaultScanTargetCooldown ||
		cfg.RateLimitMaxEntries != defaultRateLimitMaxEntries {
		t.Errorf("unexpected rate-limit defaults: %#v", cfg)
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
		"WEBGUARD_SCANNER_DNS_TIMEOUT":               "7s",
		"WEBGUARD_SCANNER_SCAN_TIMEOUT":              "4m",
		"WEBGUARD_SCANNER_MAX_REDIRECTS":             "3",
		"WEBGUARD_SCANNER_MAX_CONCURRENT_SCANS":      "12",
		"WEBGUARD_SCANNER_DEMO_HOST":                 "demo-target",
		"WEBGUARD_SCANNER_DEMO_CA_FILE":              "/demo-ca/ca.pem",
		"WEBGUARD_BOOTSTRAP_ORGANISATION":            "Example Organisation",
		"WEBGUARD_BOOTSTRAP_EMAIL":                   "ADMIN@EXAMPLE.COM",
		"WEBGUARD_BOOTSTRAP_DISPLAY_NAME":            "Administrator",
		"WEBGUARD_BOOTSTRAP_PASSWORD":                "correct horse battery staple",
		"WEBGUARD_SESSION_DURATION":                  "24h",
		"WEBGUARD_SESSION_COOKIE_NAME":               "__Host-webguard",
		"WEBGUARD_SESSION_COOKIE_SECURE":             "true",
		"WEBGUARD_SESSION_COOKIE_SAME_SITE":          "lax",
		"WEBGUARD_LOGIN_RATE_LIMIT_ATTEMPTS":         "7",
		"WEBGUARD_LOGIN_RATE_LIMIT_WINDOW":           "3m",
		"WEBGUARD_SCAN_RATE_LIMIT_ATTEMPTS":          "8",
		"WEBGUARD_SCAN_RATE_LIMIT_WINDOW":            "2h",
		"WEBGUARD_SCAN_TARGET_COOLDOWN":              "2s",
		"WEBGUARD_RATE_LIMIT_MAX_ENTRIES":            "5000",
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
	if cfg.ScannerDNS != 7*time.Second ||
		cfg.ScannerScanTimeout != 4*time.Minute ||
		cfg.ScannerRedirects.MaxRedirects != 3 ||
		cfg.ScannerConcurrent != 12 {
		t.Fatalf(
			"unexpected scanner orchestration options: DNS=%s scan=%s redirects=%d concurrent=%d",
			cfg.ScannerDNS,
			cfg.ScannerScanTimeout,
			cfg.ScannerRedirects.MaxRedirects,
			cfg.ScannerConcurrent,
		)
	}
	if cfg.ScannerDemoHost != "demo-target" || cfg.ScannerDemoCAFile != "/demo-ca/ca.pem" {
		t.Fatalf("unexpected demo configuration: host=%q ca=%q", cfg.ScannerDemoHost, cfg.ScannerDemoCAFile)
	}
	if !cfg.BootstrapEnabled ||
		cfg.BootstrapEmail != "admin@example.com" ||
		cfg.SessionDuration != 24*time.Hour ||
		cfg.SessionCookieName != "__Host-webguard" ||
		cfg.SessionCookieSameSite != "lax" {
		t.Fatalf("unexpected authentication configuration: %#v", cfg)
	}
	if cfg.LoginRateAttempts != 7 || cfg.LoginRateWindow != 3*time.Minute ||
		cfg.ScanRateAttempts != 8 || cfg.ScanRateWindow != 2*time.Hour ||
		cfg.ScanTargetCooldown != 2*time.Second || cfg.RateLimitMaxEntries != 5000 {
		t.Fatalf("unexpected rate-limit configuration: %#v", cfg)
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
		{name: "scanner DNS timeout", key: "WEBGUARD_SCANNER_DNS_TIMEOUT", value: "31s", phrase: "at most"},
		{name: "scanner scan timeout", key: "WEBGUARD_SCANNER_SCAN_TIMEOUT", value: "0s", phrase: "greater than zero"},
		{name: "scanner redirects malformed", key: "WEBGUARD_SCANNER_MAX_REDIRECTS", value: "many", phrase: "whole number"},
		{name: "scanner redirects negative", key: "WEBGUARD_SCANNER_MAX_REDIRECTS", value: "-1", phrase: "at least zero"},
		{name: "scanner redirects maximum", key: "WEBGUARD_SCANNER_MAX_REDIRECTS", value: "6", phrase: "at most 5"},
		{name: "scanner concurrency zero", key: "WEBGUARD_SCANNER_MAX_CONCURRENT_SCANS", value: "0", phrase: "greater than zero"},
		{name: "scanner concurrency maximum", key: "WEBGUARD_SCANNER_MAX_CONCURRENT_SCANS", value: "33", phrase: "at most 32"},
		{name: "login attempts zero", key: "WEBGUARD_LOGIN_RATE_LIMIT_ATTEMPTS", value: "0", phrase: "greater than zero"},
		{name: "login window excessive", key: "WEBGUARD_LOGIN_RATE_LIMIT_WINDOW", value: "25h", phrase: "at most"},
		{name: "scan attempts malformed", key: "WEBGUARD_SCAN_RATE_LIMIT_ATTEMPTS", value: "many", phrase: "greater than zero"},
		{name: "scan window zero", key: "WEBGUARD_SCAN_RATE_LIMIT_WINDOW", value: "0s", phrase: "greater than zero"},
		{name: "scan cooldown excessive", key: "WEBGUARD_SCAN_TARGET_COOLDOWN", value: "25h", phrase: "at most"},
		{name: "rate-limit entries zero", key: "WEBGUARD_RATE_LIMIT_MAX_ENTRIES", value: "0", phrase: "greater than zero"},
		{name: "short session", key: "WEBGUARD_SESSION_DURATION", value: "4m", phrase: "between 5m"},
		{name: "long session", key: "WEBGUARD_SESSION_DURATION", value: "721h", phrase: "between 5m"},
		{name: "cookie name", key: "WEBGUARD_SESSION_COOKIE_NAME", value: "bad cookie", phrase: "cookie name"},
		{name: "cookie secure", key: "WEBGUARD_SESSION_COOKIE_SECURE", value: "sometimes", phrase: "true or false"},
		{name: "cookie same site", key: "WEBGUARD_SESSION_COOKIE_SAME_SITE", value: "invalid", phrase: "strict, lax, or none"},
		{name: "cookie domain", key: "WEBGUARD_SESSION_COOKIE_DOMAIN", value: "https://example.com", phrase: "DNS hostname"},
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

func TestLoadRejectsInvalidBootstrapConfiguration(t *testing.T) {
	valid := map[string]string{
		"WEBGUARD_BOOTSTRAP_ORGANISATION": "Example",
		"WEBGUARD_BOOTSTRAP_EMAIL":        "admin@example.com",
		"WEBGUARD_BOOTSTRAP_DISPLAY_NAME": "Administrator",
		"WEBGUARD_BOOTSTRAP_PASSWORD":     "correct horse battery staple",
	}
	tests := []struct {
		name   string
		change func(map[string]string)
		phrase string
	}{
		{
			name: "partial",
			change: func(values map[string]string) {
				delete(values, "WEBGUARD_BOOTSTRAP_PASSWORD")
			},
			phrase: "configured together",
		},
		{
			name: "email",
			change: func(values map[string]string) {
				values["WEBGUARD_BOOTSTRAP_EMAIL"] = "not-an-email"
			},
			phrase: "valid email",
		},
		{
			name: "password",
			change: func(values map[string]string) {
				values["WEBGUARD_BOOTSTRAP_PASSWORD"] = "short"
			},
			phrase: "12 to 1024",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := make(map[string]string, len(valid))
			for key, value := range valid {
				values[key] = value
			}
			tt.change(values)
			_, err := load(func(key string) string { return values[key] })
			if err == nil || !strings.Contains(err.Error(), tt.phrase) {
				t.Fatalf("load error = %v, want phrase %q", err, tt.phrase)
			}
		})
	}
}

func TestLoadAllowsExplicitLocalHTTPCookies(t *testing.T) {
	values := map[string]string{
		"WEBGUARD_SESSION_COOKIE_SECURE":    "false",
		"WEBGUARD_SESSION_COOKIE_SAME_SITE": "strict",
	}
	cfg, err := load(func(key string) string { return values[key] })
	if err != nil {
		t.Fatalf("load local cookie settings: %v", err)
	}
	if cfg.SessionCookieSecure {
		t.Fatal("explicit local HTTP cookie setting was not retained")
	}
}

func TestLoadRequiresSecureSameSiteNoneCookies(t *testing.T) {
	values := map[string]string{
		"WEBGUARD_SESSION_COOKIE_SECURE":    "false",
		"WEBGUARD_SESSION_COOKIE_SAME_SITE": "none",
	}
	_, err := load(func(key string) string { return values[key] })
	if err == nil || !strings.Contains(err.Error(), "must be true") {
		t.Fatalf("load error = %v, want secure-cookie requirement", err)
	}
}

func TestLoadAcceptsScannerConfigurationBounds(t *testing.T) {
	values := map[string]string{
		"WEBGUARD_SCANNER_DNS_TIMEOUT":          "30s",
		"WEBGUARD_SCANNER_SCAN_TIMEOUT":         "10m",
		"WEBGUARD_SCANNER_MAX_REDIRECTS":        "0",
		"WEBGUARD_SCANNER_MAX_CONCURRENT_SCANS": "32",
	}

	cfg, err := load(func(key string) string { return values[key] })
	if err != nil {
		t.Fatalf("load boundary values: %v", err)
	}
	if cfg.ScannerDNS != 30*time.Second ||
		cfg.ScannerScanTimeout != 10*time.Minute ||
		cfg.ScannerRedirects.MaxRedirects != 0 ||
		cfg.ScannerConcurrent != 32 {
		t.Fatalf("boundary configuration not retained: %#v", cfg)
	}
}

func TestLoadRejectsPartialOrInvalidDemoConfiguration(t *testing.T) {
	tests := []map[string]string{
		{"WEBGUARD_SCANNER_DEMO_HOST": "demo-target"},
		{"WEBGUARD_SCANNER_DEMO_CA_FILE": "/demo-ca/ca.pem"},
		{
			"WEBGUARD_SCANNER_DEMO_HOST":    "localhost",
			"WEBGUARD_SCANNER_DEMO_CA_FILE": "/demo-ca/ca.pem",
		},
		{
			"WEBGUARD_SCANNER_DEMO_HOST":    "Demo-Target",
			"WEBGUARD_SCANNER_DEMO_CA_FILE": "/demo-ca/ca.pem",
		},
	}
	for _, values := range tests {
		if _, err := load(func(key string) string { return values[key] }); err == nil {
			t.Fatalf("load accepted invalid demo configuration %#v", values)
		}
	}
}
