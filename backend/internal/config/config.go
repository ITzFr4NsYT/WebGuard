package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	scannerdns "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/dns"
	scannerhttp "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/httpclient"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/redirects"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

const (
	defaultHTTPAddress           = ":8080"
	defaultDatabaseURL           = "postgres://webguard:webguard-local-only@localhost:5432/webguard?sslmode=disable"
	defaultDatabasePing          = 2 * time.Second
	defaultShutdownTimeout       = 10 * time.Second
	defaultScannerConnect        = 5 * time.Second
	defaultScannerTLS            = 5 * time.Second
	defaultScannerHeaders        = 10 * time.Second
	defaultScannerRequest        = 30 * time.Second
	defaultScannerHeaderBytes    = 64 << 10
	defaultScannerBodyBytes      = 1 << 20
	defaultScannerDNS            = 5 * time.Second
	defaultScannerScan           = 2 * time.Minute
	defaultScannerRedirects      = redirects.MaximumRedirects
	defaultScannerConcurrent     = 4
	defaultSessionDuration       = 12 * time.Hour
	defaultSessionCookieName     = "webguard_session"
	defaultSessionCookieSecure   = true
	defaultSessionCookieSameSite = "strict"
	defaultLoginRateAttempts     = 10
	defaultLoginRateWindow       = 5 * time.Minute
	defaultScanRateAttempts      = 10
	defaultScanRateWindow        = time.Hour
	defaultScanTargetCooldown    = time.Second
	defaultRateLimitMaxEntries   = 10_000
	maxDatabasePingTimeout       = 30 * time.Second
	maxGracefulShutdownPeriod    = time.Minute
	maxScannerScanTimeout        = 10 * time.Minute
	maxScannerConcurrent         = 32
	maxSessionDuration           = 30 * 24 * time.Hour
	maxRateLimitWindow           = 24 * time.Hour
	maxRateLimitAttempts         = 10_000
	maxRateLimitEntries          = 1_000_000
)

// Config contains validated process and scanner settings.
type Config struct {
	HTTPAddress           string
	DatabaseURL           string
	DatabasePingTimeout   time.Duration
	ShutdownTimeout       time.Duration
	ScannerHTTP           scannerhttp.Options
	ScannerDNS            time.Duration
	ScannerScanTimeout    time.Duration
	ScannerRedirects      redirects.Options
	ScannerConcurrent     int
	ScannerDemoHost       string
	ScannerDemoCAFile     string
	BootstrapEnabled      bool
	BootstrapOrganisation string
	BootstrapEmail        string
	BootstrapDisplayName  string
	BootstrapPassword     string
	SessionDuration       time.Duration
	SessionCookieName     string
	SessionCookieSecure   bool
	SessionCookieSameSite string
	SessionCookieDomain   string
	LoginRateAttempts     int
	LoginRateWindow       time.Duration
	ScanRateAttempts      int
	ScanRateWindow        time.Duration
	ScanTargetCooldown    time.Duration
	RateLimitMaxEntries   int
}

// Load reads and validates configuration from the environment.
func Load() (Config, error) {
	return load(os.Getenv)
}

func load(getenv func(string) string) (Config, error) {
	cfg := Config{
		HTTPAddress:           valueOrDefault(getenv("WEBGUARD_HTTP_ADDRESS"), defaultHTTPAddress),
		DatabaseURL:           valueOrDefault(getenv("WEBGUARD_DATABASE_URL"), defaultDatabaseURL),
		DatabasePingTimeout:   defaultDatabasePing,
		ShutdownTimeout:       defaultShutdownTimeout,
		ScannerDNS:            defaultScannerDNS,
		ScannerScanTimeout:    defaultScannerScan,
		ScannerRedirects:      redirects.Options{MaxRedirects: defaultScannerRedirects},
		ScannerConcurrent:     defaultScannerConcurrent,
		SessionDuration:       defaultSessionDuration,
		SessionCookieName:     defaultSessionCookieName,
		SessionCookieSecure:   defaultSessionCookieSecure,
		SessionCookieSameSite: defaultSessionCookieSameSite,
		LoginRateAttempts:     defaultLoginRateAttempts,
		LoginRateWindow:       defaultLoginRateWindow,
		ScanRateAttempts:      defaultScanRateAttempts,
		ScanRateWindow:        defaultScanRateWindow,
		ScanTargetCooldown:    defaultScanTargetCooldown,
		RateLimitMaxEntries:   defaultRateLimitMaxEntries,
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
	if raw := getenv("WEBGUARD_LOGIN_RATE_LIMIT_ATTEMPTS"); raw != "" {
		cfg.LoginRateAttempts, err = parsePositiveLimit(raw, maxRateLimitAttempts)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_LOGIN_RATE_LIMIT_ATTEMPTS: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_LOGIN_RATE_LIMIT_WINDOW"); raw != "" {
		cfg.LoginRateWindow, err = parseDuration(raw, maxRateLimitWindow)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_LOGIN_RATE_LIMIT_WINDOW: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCAN_RATE_LIMIT_ATTEMPTS"); raw != "" {
		cfg.ScanRateAttempts, err = parsePositiveLimit(raw, maxRateLimitAttempts)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCAN_RATE_LIMIT_ATTEMPTS: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCAN_RATE_LIMIT_WINDOW"); raw != "" {
		cfg.ScanRateWindow, err = parseDuration(raw, maxRateLimitWindow)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCAN_RATE_LIMIT_WINDOW: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SCAN_TARGET_COOLDOWN"); raw != "" {
		cfg.ScanTargetCooldown, err = parseDuration(raw, maxRateLimitWindow)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_SCAN_TARGET_COOLDOWN: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_RATE_LIMIT_MAX_ENTRIES"); raw != "" {
		cfg.RateLimitMaxEntries, err = parsePositiveLimit(raw, maxRateLimitEntries)
		if err != nil {
			return Config{}, fmt.Errorf("WEBGUARD_RATE_LIMIT_MAX_ENTRIES: %w", err)
		}
	}
	if raw := getenv("WEBGUARD_SESSION_DURATION"); raw != "" {
		cfg.SessionDuration, err = parseDuration(raw, maxSessionDuration)
		if err != nil || cfg.SessionDuration < 5*time.Minute {
			return Config{}, errors.New("WEBGUARD_SESSION_DURATION: must be between 5m and 720h")
		}
	}
	cfg.SessionCookieName = valueOrDefault(
		strings.TrimSpace(getenv("WEBGUARD_SESSION_COOKIE_NAME")),
		defaultSessionCookieName,
	)
	if !validCookieName(cfg.SessionCookieName) {
		return Config{}, errors.New("WEBGUARD_SESSION_COOKIE_NAME must be a valid HTTP cookie name")
	}
	if raw := strings.TrimSpace(getenv("WEBGUARD_SESSION_COOKIE_SECURE")); raw != "" {
		cfg.SessionCookieSecure, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, errors.New("WEBGUARD_SESSION_COOKIE_SECURE must be true or false")
		}
	}
	cfg.SessionCookieSameSite = strings.ToLower(valueOrDefault(
		strings.TrimSpace(getenv("WEBGUARD_SESSION_COOKIE_SAME_SITE")),
		defaultSessionCookieSameSite,
	))
	if cfg.SessionCookieSameSite != "strict" &&
		cfg.SessionCookieSameSite != "lax" &&
		cfg.SessionCookieSameSite != "none" {
		return Config{}, errors.New("WEBGUARD_SESSION_COOKIE_SAME_SITE must be strict, lax, or none")
	}
	if cfg.SessionCookieSameSite == "none" && !cfg.SessionCookieSecure {
		return Config{}, errors.New("WEBGUARD_SESSION_COOKIE_SECURE must be true when SameSite is none")
	}
	cfg.SessionCookieDomain = strings.TrimSpace(getenv("WEBGUARD_SESSION_COOKIE_DOMAIN"))
	if cfg.SessionCookieDomain != "" && !validCookieDomain(cfg.SessionCookieDomain) {
		return Config{}, errors.New("WEBGUARD_SESSION_COOKIE_DOMAIN must be a DNS hostname")
	}
	if strings.HasPrefix(cfg.SessionCookieName, "__Host-") &&
		(!cfg.SessionCookieSecure || cfg.SessionCookieDomain != "") {
		return Config{}, errors.New("__Host- session cookies require secure mode and no cookie domain")
	}

	cfg.BootstrapOrganisation = strings.TrimSpace(getenv("WEBGUARD_BOOTSTRAP_ORGANISATION"))
	cfg.BootstrapEmail = strings.ToLower(strings.TrimSpace(getenv("WEBGUARD_BOOTSTRAP_EMAIL")))
	cfg.BootstrapDisplayName = strings.TrimSpace(getenv("WEBGUARD_BOOTSTRAP_DISPLAY_NAME"))
	cfg.BootstrapPassword = getenv("WEBGUARD_BOOTSTRAP_PASSWORD")
	bootstrapValues := []string{
		cfg.BootstrapOrganisation,
		cfg.BootstrapEmail,
		cfg.BootstrapDisplayName,
		cfg.BootstrapPassword,
	}
	configured := 0
	for _, value := range bootstrapValues {
		if value != "" {
			configured++
		}
	}
	if configured != 0 && configured != len(bootstrapValues) {
		return Config{}, errors.New("all WEBGUARD_BOOTSTRAP_* settings must be configured together")
	}
	cfg.BootstrapEnabled = configured == len(bootstrapValues)
	if cfg.BootstrapEnabled {
		if len(cfg.BootstrapOrganisation) > 200 {
			return Config{}, errors.New("WEBGUARD_BOOTSTRAP_ORGANISATION must contain at most 200 characters")
		}
		if !validEmail(cfg.BootstrapEmail) {
			return Config{}, errors.New("WEBGUARD_BOOTSTRAP_EMAIL must be a valid email address")
		}
		if len(cfg.BootstrapDisplayName) > 200 {
			return Config{}, errors.New("WEBGUARD_BOOTSTRAP_DISPLAY_NAME must contain at most 200 characters")
		}
		if len(cfg.BootstrapPassword) < 12 || len(cfg.BootstrapPassword) > 1024 {
			return Config{}, errors.New("WEBGUARD_BOOTSTRAP_PASSWORD must contain 12 to 1024 bytes")
		}
	}
	cfg.ScannerDemoHost = strings.TrimSpace(getenv("WEBGUARD_SCANNER_DEMO_HOST"))
	cfg.ScannerDemoCAFile = strings.TrimSpace(getenv("WEBGUARD_SCANNER_DEMO_CA_FILE"))
	if (cfg.ScannerDemoHost == "") != (cfg.ScannerDemoCAFile == "") {
		return Config{}, errors.New(
			"WEBGUARD_SCANNER_DEMO_HOST and WEBGUARD_SCANNER_DEMO_CA_FILE must be configured together",
		)
	}
	if cfg.ScannerDemoHost != "" {
		normalised, err := target.NormaliseURL("https://" + cfg.ScannerDemoHost)
		if err != nil || normalised.Hostname != cfg.ScannerDemoHost ||
			cfg.ScannerDemoHost == "localhost" || strings.HasSuffix(cfg.ScannerDemoHost, ".localhost") {
			return Config{}, errors.New("WEBGUARD_SCANNER_DEMO_HOST must be one normalised non-localhost DNS name")
		}
		if strings.ContainsAny(cfg.ScannerDemoCAFile, "\r\n\x00") {
			return Config{}, errors.New("WEBGUARD_SCANNER_DEMO_CA_FILE contains invalid characters")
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

func validEmail(value string) bool {
	if value == "" || len(value) > 254 || strings.ContainsAny(value, "\r\n") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && strings.Contains(value, "@")
}

func validCookieName(value string) bool {
	if value == "" {
		return false
	}
	const separators = "()<>@,;:\\\"/[]?={} \t"
	for _, character := range value {
		if character < 0x21 || character > 0x7e || strings.ContainsRune(separators, character) {
			return false
		}
	}
	return true
}

func validCookieDomain(value string) bool {
	if strings.ContainsAny(value, "/:@ \t\r\n") || strings.HasPrefix(value, ".") {
		return false
	}
	normalised, err := target.NormaliseURL("https://" + value)
	return err == nil && normalised.Hostname == strings.ToLower(value)
}
