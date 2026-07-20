package api

import (
	"context"
	"net/http"
	"time"
)

type databasePinger interface {
	Ping(context.Context) error
}

type healthResponse struct {
	Status string `json:"status"`
}

// HealthHandler serves process and database health checks.
type HealthHandler struct {
	database    databasePinger
	pingTimeout time.Duration
}

func NewHealthHandler(database databasePinger, pingTimeout time.Duration) *HealthHandler {
	return &HealthHandler{database: database, pingTimeout: pingTimeout}
}

func (h *HealthHandler) Live(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok"})
}

func (h *HealthHandler) Ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), h.pingTimeout)
	defer cancel()

	if h.database == nil || h.database.Ping(ctx) != nil {
		writeJSON(w, http.StatusServiceUnavailable, healthResponse{Status: "unavailable"})
		return
	}

	writeJSON(w, http.StatusOK, healthResponse{Status: "ok"})
}
