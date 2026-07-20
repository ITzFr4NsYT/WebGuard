package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"time"
)

const (
	defaultHTTPAddress        = ":8080"
	defaultDatabaseURL        = "postgres://webguard:webguard-local-only@localhost:5432/webguard?sslmode=disable"
	defaultDatabasePing       = 2 * time.Second
	defaultShutdownTimeout    = 10 * time.Second
	maxDatabasePingTimeout    = 30 * time.Second
	maxGracefulShutdownPeriod = time.Minute
)

// Config contains the process settings required by the foundation API.
type Config struct {
	HTTPAddress         string
	DatabaseURL         string
	DatabasePingTimeout time.Duration
	ShutdownTimeout     time.Duration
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
