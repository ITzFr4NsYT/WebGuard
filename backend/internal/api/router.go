package api

import (
	"log/slog"
	"net/http"
	"time"
)

func NewRouter(database databasePinger, targets targetStore, pingTimeout time.Duration, logger *slog.Logger) http.Handler {
	health := NewHealthHandler(database, pingTimeout)
	targetHandler := NewTargetHandler(targets, logger)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", health.Live)
	mux.HandleFunc("GET /health/ready", health.Ready)
	mux.HandleFunc("POST /api/v1/targets", targetHandler.Create)
	mux.HandleFunc("GET /api/v1/targets", targetHandler.List)
	mux.HandleFunc("GET /api/v1/targets/{targetId}", targetHandler.Get)
	mux.HandleFunc("DELETE /api/v1/targets/{targetId}", targetHandler.Delete)
	return withRequestID(mux)
}
