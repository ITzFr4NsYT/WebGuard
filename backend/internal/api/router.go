package api

import (
	"log/slog"
	"net/http"
	"time"
)

func NewRouter(database databasePinger, targets targetStore, pingTimeout time.Duration, logger *slog.Logger) http.Handler {
	return newRouter(database, targets, nil, nil, pingTimeout, logger)
}

func NewRouterWithScans(
	database databasePinger,
	targets targetStore,
	scans scanStore,
	runner scanRunner,
	pingTimeout time.Duration,
	logger *slog.Logger,
) http.Handler {
	return newRouter(database, targets, scans, runner, pingTimeout, logger)
}

func newRouter(
	database databasePinger,
	targets targetStore,
	scans scanStore,
	runner scanRunner,
	pingTimeout time.Duration,
	logger *slog.Logger,
) http.Handler {
	health := NewHealthHandler(database, pingTimeout)
	targetHandler := NewTargetHandler(targets, logger)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", health.Live)
	mux.HandleFunc("GET /health/ready", health.Ready)
	mux.HandleFunc("POST /api/v1/targets", targetHandler.Create)
	mux.HandleFunc("GET /api/v1/targets", targetHandler.List)
	mux.HandleFunc("GET /api/v1/targets/{targetId}", targetHandler.Get)
	mux.HandleFunc("DELETE /api/v1/targets/{targetId}", targetHandler.Delete)
	if scans != nil && runner != nil {
		scanHandler := NewScanHandler(scans, runner, logger)
		mux.HandleFunc("POST /api/v1/targets/{targetId}/scans", scanHandler.Create)
		mux.HandleFunc("GET /api/v1/targets/{targetId}/scans", scanHandler.ListForTarget)
		mux.HandleFunc("GET /api/v1/scans/compare", scanHandler.Compare)
		mux.HandleFunc("GET /api/v1/scans/{scanId}", scanHandler.Get)
		mux.HandleFunc("GET /api/v1/scans/{scanId}/transactions", scanHandler.Transactions)
		mux.HandleFunc("GET /api/v1/scans/{scanId}/findings", scanHandler.Findings)
		mux.HandleFunc("GET /api/v1/scans/{scanId}/score", scanHandler.Score)
		mux.HandleFunc("GET /api/v1/scans/{scanId}/cookies", scanHandler.Cookies)
		mux.HandleFunc("GET /api/v1/scans/{scanId}/certificates", scanHandler.Certificates)
	}
	return withRequestID(mux)
}
