package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/api"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/config"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/database"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/ratelimit"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/rules"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/cors"
	scannerdns "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/dns"
	scannerhttp "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/httpclient"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/redirects"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/validation"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/webui"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("configuration rejected", "error", err.Error())
		os.Exit(1)
	}

	startupCtx, cancelStartup := context.WithTimeout(context.Background(), cfg.DatabasePingTimeout)
	defer cancelStartup()

	pool, err := database.Open(startupCtx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("database configuration rejected")
		os.Exit(1)
	}
	defer pool.Close()

	authStore, err := auth.NewPostgresStore(pool)
	if err != nil {
		logger.Error("authentication store could not be created")
		os.Exit(1)
	}
	authService, err := auth.NewService(authStore, cfg.SessionDuration)
	if err != nil {
		logger.Error("authentication service configuration rejected")
		os.Exit(1)
	}
	if !cfg.BootstrapEnabled {
		logger.Error("bootstrap administrator configuration is required")
		os.Exit(1)
	}
	if _, err := authService.BootstrapAdmin(startupCtx, auth.Credentials{
		OrganisationName: cfg.BootstrapOrganisation,
		Email:            cfg.BootstrapEmail,
		DisplayName:      cfg.BootstrapDisplayName,
		Password:         cfg.BootstrapPassword,
	}); err != nil {
		logger.Error("bootstrap administrator provisioning failed")
		os.Exit(1)
	}

	targetRepository := target.NewAuthenticatedRepository(pool)
	scanRepository := scan.NewAuthenticatedRepository(pool)
	resolver, err := scannerdns.NewNetResolver(cfg.ScannerDNS)
	if err != nil {
		logger.Error("scanner DNS configuration rejected")
		os.Exit(1)
	}
	destinationValidator, err := validation.NewDestinationValidatorWithDemoHost(
		resolver,
		cfg.ScannerDemoHost,
	)
	if err != nil {
		logger.Error("scanner destination validator could not be created")
		os.Exit(1)
	}
	var httpClient *scannerhttp.Client
	if cfg.ScannerDemoHost == "" {
		httpClient, err = scannerhttp.New(cfg.ScannerHTTP)
	} else {
		var rootPEM []byte
		rootPEM, err = os.ReadFile(cfg.ScannerDemoCAFile)
		if err == nil {
			httpClient, err = scannerhttp.NewWithDemoRootCAPEM(
				cfg.ScannerHTTP,
				cfg.ScannerDemoHost,
				rootPEM,
			)
		}
	}
	if err != nil {
		logger.Error("scanner HTTP configuration rejected")
		os.Exit(1)
	}
	redirectFollower, err := redirects.New(destinationValidator, httpClient, cfg.ScannerRedirects)
	if err != nil {
		logger.Error("scanner redirect configuration rejected")
		os.Exit(1)
	}
	corsProber, err := cors.New(destinationValidator, httpClient)
	if err != nil {
		logger.Error("scanner CORS prober could not be created")
		os.Exit(1)
	}
	ruleRegistry, err := rules.NewRegistry(rules.ProductionRules()...)
	if err != nil {
		logger.Error("rule registry configuration rejected")
		os.Exit(1)
	}
	ruleExecutor, err := rules.NewExecutor(ruleRegistry)
	if err != nil {
		logger.Error("rule executor configuration rejected")
		os.Exit(1)
	}
	scanService, err := scan.NewService(
		targetRepository,
		scanRepository,
		redirectFollower,
		corsProber,
		ruleExecutor,
		cfg.ScannerScanTimeout,
		cfg.ScannerConcurrent,
	)
	if err != nil {
		logger.Error("scan service configuration rejected")
		os.Exit(1)
	}

	handler := api.NewAuthenticatedRouterWithRateLimits(
		pool,
		targetRepository,
		scanRepository,
		scanService,
		authService,
		api.CookieSettings{
			Name:     cfg.SessionCookieName,
			Domain:   cfg.SessionCookieDomain,
			Secure:   cfg.SessionCookieSecure,
			SameSite: sameSite(cfg.SessionCookieSameSite),
			MaxAge:   cfg.SessionDuration,
		},
		api.RateLimits{
			Limiter:            ratelimit.New(cfg.RateLimitMaxEntries),
			LoginAttempts:      cfg.LoginRateAttempts,
			LoginWindow:        cfg.LoginRateWindow,
			ScanAttempts:       cfg.ScanRateAttempts,
			ScanWindow:         cfg.ScanRateWindow,
			ScanTargetCooldown: cfg.ScanTargetCooldown,
		},
		cfg.DatabasePingTimeout,
		logger,
	)
	if staticDir := os.Getenv("WEBGUARD_STATIC_DIR"); staticDir != "" {
		handler = webui.New(staticDir, handler)
	}

	server := &http.Server{
		Addr:              cfg.HTTPAddress,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	shutdownSignal, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-shutdownSignal.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err.Error())
		}
	}()

	logger.Info("API listening", "address", cfg.HTTPAddress)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("API server failed", "error", err.Error())
		os.Exit(1)
	}
}

func sameSite(value string) http.SameSite {
	switch value {
	case "lax":
		return http.SameSiteLaxMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteStrictMode
	}
}
