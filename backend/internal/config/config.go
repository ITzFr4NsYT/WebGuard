package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"time"

	scannerdns "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/dns"
	scannerhttp "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/httpclient"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/redirects"
)

const (
	defaultHTTPAddress        = ":8080"
	defaultDatabaseURL        = "postgres://webguard:webguard-local-only@localhost:5432/webguard?sslmode=disable"
	defaultDatabasePing       = 2 * time.Second
	defaultShutdownTimeout    = 10 * time.Second
	defaultScannerConnect     = 5 * time.Second
	defaultScannerTLS         = 5 * time.Second
	defaultScannerHeaders     = 10 * time.Second
	defaultScannerRequest     = 30 * time.Second
	defaultScannerHeaderBytes = 64 << 10
	defaultScannerBodyBytes   = 1 << 20
	defaultScannerDNS         = 5 * time.Second
	defaultScannerScan        = 2 * time.Minute
	defaultScannerRedirects   = redirects.MaximumRedirects
	defaultScannerConcurrent  = 4
	maxDatabasePingTimeout    = 30 * time.Second
	maxGracefulShutdownPeriod = time.Minute
	maxScannerScanTimeout     = 10 * time.Minute
	maxScannerConcurrent      = 32
)

// Config contains validated process and scanner settings.
type Config struct {
	HTTPAddress         string
	DatabaseURL         string
	DatabasePingTimeout time.Duration
	ShutdownTimeout     time.Duration
	ScannerHTTP         scannerhttp.Options
	ScannerDNS          time.Duration
	ScannerScanTimeout  time.Duration
	ScannerRedirects    redirects.Options
	ScannerConcurrent   int
}

// Load reads and validates configuration from the environment.
func Load() (Config, error) {
	return load(os.Getenv)
}

func load(getenv func(string) string) (Config, error) {
	cfg := Config{
		HTTPAddress:         valueOrDefault(getenv("WEBGUARD_HTTP_ADDRESS"), defaultHTTPAddress),
		DatabaseURL:         valueOrDefault(getenv("WEBGUARD_DATABASE_URL"), defaultDatabaseURL),
		DatabasePingTimeout: defaultDatabasePing,
		ShutdownTimeout:     defaultShutdownTimeout,
		ScannerDNS:          defaultScannerDNS,
		ScannerScanTimeout:  defaultScannerScan,
		ScannerRedirects:    redirects.Options{MaxRedirects: defaultScannerRedirects},
		ScannerConcurrent:   defaultScannerConcurrent,
		ScannerHTTP: scannerhttp.Options{
			ConnectTimeout:         defaultScannerConnect,
			TLSHandshakeTimeout:    defaultScannerTLS,
			ResponseHeaderTimeout:  defaultScannerHeaders,
			RequestTimeout:         defaultScannerRequest,
			MaxResponseHeaderBytes: defaultScannerHeaderBytes,
			MaxResponseBodyBytes:   defaultScannerBodyBytes,
		},
	}

	var err error
	if raw := getenv("WEBGUARD_DATABASE_PING_TIMEOUT"); raw != "" {
		cfg.DatabasePingTimeout, err = parseDuration(raw, maxDatabasePingTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_DATABASE_PING_TIMEOUT: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SHUTDOWN_TIMEOUT"); raw != "" {
		cfg.ShutdownTimeout, err = parseDuration(raw, maxGracefulShutdownPeriod)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SHUTDOWN_TIMEOUT: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_CONNECT_TIMEOUT"); raw != "" {
		cfg.ScannerHTTP.ConnectTimeout, err = parseDuration(raw, scannerhttp.MaximumConnectTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_CONNECT_TIMEOUT: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_TLS_HANDSHAKE_TIMEOUT"); raw != "" {
		cfg.ScannerHTTP.TLSHandshakeTimeout, err = parseDuration(raw, scannerhttp.MaximumTLSHandshakeTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_TLS_HANDSHAKE_TIMEOUT: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_RESPONSE_HEADER_TIMEOUT"); raw != "" {
		cfg.ScannerHTTP.ResponseHeaderTimeout, err = parseDuration(raw, scannerhttp.MaximumResponseHeaderTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_RESPONSE_HEADER_TIMEOUT: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_REQUEST_TIMEOUT"); raw != "" {
		cfg.ScannerHTTP.RequestTimeout, err = parseDuration(raw, scannerhttp.MaximumRequestTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_REQUEST_TIMEOUT: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_MAX_RESPONSE_HEADER_BYTES"); raw != "" {
		cfg.ScannerHTTP.MaxResponseHeaderBytes, err = parseByteLimit(raw, scannerhttp.MaximumResponseHeaderBytes)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_MAX_RESPONSE_HEADER_BYTES: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_MAX_RESPONSE_BODY_BYTES"); raw != "" {
		cfg.ScannerHTTP.MaxResponseBodyBytes, err = parseByteLimit(raw, scannerhttp.MaximumResponseBodyBytes)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_MAX_RESPONSE_BODY_BYTES: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_DNS_TIMEOUT"); raw != "" {
		cfg.ScannerDNS, err = parseDuration(raw, scannerdns.MaximumTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_DNS_TIMEOUT: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_SCAN_TIMEOUT"); raw != "" {
		cfg.ScannerScanTimeout, err = parseDuration(raw, maxScannerScanTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_SCAN_TIMEOUT: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_MAX_REDIRECTS"); raw != "" {
		cfg.ScannerRedirects.MaxRedirects, err = parseNonNegativeLimit(raw, redirects.MaximumRedirects)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_MAX_REDIRECTS: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCANNER_MAX_CONCURRENT_SCANS"); raw != "" {
		cfg.ScannerConcurrent, err = parsePositiveLimit(raw, maxScannerConcurrent)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCANNER_MAX_CONCURRENT_SCANS: %w", err)
		}
	}

	if err := validateAddress(cfg.HTTPAddress); err != nil {
		return Config{}, fmt.Errorf("WEBGUARD_HTTP_ADDRESS: %w", err)
	}
	if err := validateDatabaseURL(cfg.DatabaseURL); err != nil {
		return Config{}, fmt.Errorf("WEBGUARD_DATABASE_URL: %w", err)
	}

	return cfg, nil
}

func parseDuration(raw string, maximum time.Duration) (time.Duration, error) {
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, errors.New("must be a valid duration")
	}
	if value <= 0 || value > maximum {
		return 0, fmt.Errorf("must be greater than zero and at most %s", maximum)
	}
	return value, nil
}

func parseByteLimit(raw string, maximum int64) (int64, error) {
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, errors.New("must be a whole number of bytes")
	}
	if value <= 0 || value > maximum {
		return 0, fmt.Errorf("must be greater than zero and at most %d bytes", maximum)
	}
	return value, nil
}

func parseNonNegativeLimit(raw string, maximum int) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, errors.New("must be a whole number")
	}
	if value < 0 || value > maximum {
		return 0, fmt.Errorf("must be at least zero and at most %d", maximum)
	}
	return value, nil
}

func parsePositiveLimit(raw string, maximum int) (int, error) {
	value, err := parseNonNegativeLimit(raw, maximum)
	if err != nil || value == 0 {
		return 0, fmt.Errorf("must be greater than zero and at most %d", maximum)
	}
	return value, nil
}

func validateAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("must be a valid TCP listen address")
	}
	if host != "" && net.ParseIP(host) == nil {
		return errors.New("listen host must be empty or an IP address")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return errors.New("listen port must be between 1 and 65535")
	}
	return nil
}

func validateDatabaseURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return errors.New("must be a valid PostgreSQL URL")
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return errors.New("must use the postgres or postgresql scheme")
	}
	return nil
}

func valueOrDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
