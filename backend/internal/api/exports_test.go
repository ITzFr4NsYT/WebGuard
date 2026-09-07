package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/reports"
)

type reportGeneratorStub struct {
	content []byte
	err     error
}

func (stub reportGeneratorStub) JSON(context.Context, uuid.UUID) ([]byte, error) {
	return stub.content, stub.err
}
func (stub reportGeneratorStub) CSV(context.Context, uuid.UUID) ([]byte, error) {
	return stub.content, stub.err
}
func (stub reportGeneratorStub) HTML(context.Context, uuid.UUID) ([]byte, error) {
	return stub.content, stub.err
}

func TestExportHandlerWritesSafeHeaders(t *testing.T) {
	handler := NewExportHandler(
		reportGeneratorStub{content: []byte("<!doctype html><p>report</p>")},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/scans/71dfd0d0-aec9-4aa5-82a7-a5cc522cad72/export.html?view=print",
		nil,
	)
	request.SetPathValue("scanId", "71dfd0d0-aec9-4aa5-82a7-a5cc522cad72")
	response := httptest.NewRecorder()

	handler.HTML(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	if got := response.Header().Get("Content-Disposition"); got[:6] != "inline" {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if got := response.Header().Get("Content-Security-Policy"); got == "" {
		t.Fatal("Content-Security-Policy was not set")
	}
	if got := response.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
}

func TestExportHandlerSanitisesErrors(t *testing.T) {
	handler := NewExportHandler(
		reportGeneratorStub{err: errors.New("database password=secret")},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/scans/71dfd0d0-aec9-4aa5-82a7-a5cc522cad72/export.json",
		nil,
	)
	request.SetPathValue("scanId", "71dfd0d0-aec9-4aa5-82a7-a5cc522cad72")
	response := httptest.NewRecorder()

	handler.JSON(response, request)

	if response.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", response.Code)
	}
	if body := response.Body.String(); body == "" || containsAny(body, "password", "secret") {
		t.Fatalf("unsafe error body = %q", body)
	}
}

func TestExportHandlerMapsIncompleteScan(t *testing.T) {
	handler := NewExportHandler(
		reportGeneratorStub{err: reports.ErrIncomplete},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/scans/71dfd0d0-aec9-4aa5-82a7-a5cc522cad72/export.csv",
		nil,
	)
	request.SetPathValue("scanId", "71dfd0d0-aec9-4aa5-82a7-a5cc522cad72")
	response := httptest.NewRecorder()

	handler.CSV(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", response.Code)
	}
}

func containsAny(value string, fragments ...string) bool {
	for _, fragment := range fragments {
		if strings.Contains(value, fragment) {
			return true
		}
	}
	return false
}
