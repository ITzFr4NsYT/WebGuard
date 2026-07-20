package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type pingerFunc func(context.Context) error

func (f pingerFunc) Ping(ctx context.Context) error {
	return f(ctx)
}

func TestLivenessDoesNotDependOnDatabase(t *testing.T) {
	handler := NewHealthHandler(pingerFunc(func(context.Context) error {
		return errors.New("database unavailable")
	}), time.Second)
	response := httptest.NewRecorder()

	handler.Live(response, httptest.NewRequest(http.MethodGet, "/health/live", nil))

	assertHealthResponse(t, response, http.StatusOK, `"ok"`)
}

func TestReadinessReportsDatabaseState(t *testing.T) {
	tests := []struct {
		name       string
		ping       pingerFunc
		wantStatus int
		wantBody   string
	}{
		{
			name: "available",
			ping: func(context.Context) error {
				return nil
			},
			wantStatus: http.StatusOK,
			wantBody:   `"ok"`,
		},
		{
			name: "unavailable",
			ping: func(context.Context) error {
				return errors.New("sensitive database error")
			},
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   `"unavailable"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := NewHealthHandler(tt.ping, time.Second)
			response := httptest.NewRecorder()

			handler.Ready(response, httptest.NewRequest(http.MethodGet, "/health/ready", nil))

			assertHealthResponse(t, response, tt.wantStatus, tt.wantBody)
			if strings.Contains(response.Body.String(), "sensitive") {
				t.Fatal("response disclosed the database error")
			}
		})
	}
}

func TestReadinessAppliesPingTimeout(t *testing.T) {
	handler := NewHealthHandler(pingerFunc(func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}), 10*time.Millisecond)
	response := httptest.NewRecorder()

	handler.Ready(response, httptest.NewRequest(http.MethodGet, "/health/ready", nil))

	assertHealthResponse(t, response, http.StatusServiceUnavailable, `"unavailable"`)
}

func assertHealthResponse(t *testing.T, response *httptest.ResponseRecorder, status int, bodyPart string) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("status = %d, want %d", response.Code, status)
	}
	if response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("Content-Type = %q", response.Header().Get("Content-Type"))
	}
	if !strings.Contains(response.Body.String(), bodyPart) {
		t.Fatalf("body = %q, want to contain %q", response.Body.String(), bodyPart)
	}
}
