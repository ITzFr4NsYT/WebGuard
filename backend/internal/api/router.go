package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/reports"
)

func NewAuthenticatedRouter(
	database databasePinger,
	targets targetStore,
	scans scanStore,
	runner scanRunner,
	authService *auth.Service,
	cookie CookieSettings,
	pingTimeout time.Duration,
	logger *slog.Logger,
) http.Handler {
	return NewAuthenticatedRouterWithRateLimits(
		database,
		targets,
		scans,
		runner,
		authService,
		cookie,
		RateLimits{},
		pingTimeout,
		logger,
	)
}

func NewAuthenticatedRouterWithRateLimits(
	database databasePinger,
	targets targetStore,
	scans scanStore,
	runner scanRunner,
	authService *auth.Service,
	cookie CookieSettings,
	limits RateLimits,
	pingTimeout time.Duration,
	logger *slog.Logger,
) http.Handler {
	health := NewHealthHandler(database, pingTimeout)
	targetHandler := NewTargetHandler(targets, logger)
	scanHandler := NewScanHandlerWithRateLimits(scans, runner, limits, logger)
	exportHandler := NewExportHandler(reports.NewService(scans, targets), logger)
	authHandler := NewAuthHandlerWithRateLimits(authService, cookie, limits, logger)

	root := http.NewServeMux()
	root.HandleFunc("GET /health/live", health.Live)
	root.HandleFunc("GET /health/ready", health.Ready)
	root.HandleFunc("POST /api/v1/auth/login", authHandler.Login)

	protected := http.NewServeMux()
	protected.HandleFunc("GET /api/v1/auth/session", authHandler.Session)
	protected.Handle("POST /api/v1/auth/logout", authHandler.RequireCSRF(http.HandlerFunc(authHandler.Logout)))
	protected.Handle("GET /api/v1/admin/users", authHandler.RequireAdmin(http.HandlerFunc(authHandler.ListUsers)))
	protected.Handle("POST /api/v1/admin/users", authHandler.RequireAdmin(
		authHandler.RequireCSRF(http.HandlerFunc(authHandler.CreateUser)),
	))
	protected.Handle("POST /api/v1/targets", authHandler.RequireCSRF(http.HandlerFunc(targetHandler.Create)))
	protected.HandleFunc("GET /api/v1/targets", targetHandler.List)
	protected.HandleFunc("GET /api/v1/targets/{targetId}", targetHandler.Get)
	protected.Handle("DELETE /api/v1/targets/{targetId}", authHandler.RequireCSRF(http.HandlerFunc(targetHandler.Delete)))
	protected.Handle("POST /api/v1/targets/{targetId}/scans", authHandler.RequireCSRF(http.HandlerFunc(scanHandler.Create)))
	protected.HandleFunc("GET /api/v1/targets/{targetId}/scans", scanHandler.ListForTarget)
	protected.HandleFunc("GET /api/v1/scans/compare", scanHandler.Compare)
	protected.HandleFunc("GET /api/v1/scans/{scanId}", scanHandler.Get)
	protected.HandleFunc("GET /api/v1/scans/{scanId}/transactions", scanHandler.Transactions)
	protected.HandleFunc("GET /api/v1/scans/{scanId}/findings", scanHandler.Findings)
	protected.HandleFunc("GET /api/v1/scans/{scanId}/score", scanHandler.Score)
	protected.HandleFunc("GET /api/v1/scans/{scanId}/cookies", scanHandler.Cookies)
	protected.HandleFunc("GET /api/v1/scans/{scanId}/certificates", scanHandler.Certificates)
	protected.HandleFunc("GET /api/v1/scans/{scanId}/export.json", exportHandler.JSON)
	protected.HandleFunc("GET /api/v1/scans/{scanId}/export.csv", exportHandler.CSV)
	protected.HandleFunc("GET /api/v1/scans/{scanId}/export.html", exportHandler.HTML)
	root.Handle("/api/", authHandler.Authenticate(protected))
	return withRequestID(root)
}
