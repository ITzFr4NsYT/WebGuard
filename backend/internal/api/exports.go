package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/reports"
)

type reportGenerator interface {
	JSON(context.Context, uuid.UUID) ([]byte, error)
	CSV(context.Context, uuid.UUID) ([]byte, error)
	HTML(context.Context, uuid.UUID) ([]byte, error)
}

type ExportHandler struct {
	reports reportGenerator
	logger  *slog.Logger
}

func NewExportHandler(generator reportGenerator, logger *slog.Logger) *ExportHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ExportHandler{reports: generator, logger: logger}
}

func (handler *ExportHandler) JSON(w http.ResponseWriter, request *http.Request) {
	handler.write(w, request, "json")
}

func (handler *ExportHandler) CSV(w http.ResponseWriter, request *http.Request) {
	handler.write(w, request, "csv")
}

func (handler *ExportHandler) HTML(w http.ResponseWriter, request *http.Request) {
	handler.write(w, request, "html")
}

func (handler *ExportHandler) write(w http.ResponseWriter, request *http.Request, format string) {
	scanID, ok := parseUUIDPath(w, request, "scanId", "INVALID_SCAN_ID", "Scan identifier is invalid")
	if !ok {
		return
	}
	var (
		content     []byte
		err         error
		contentType string
	)
	switch format {
	case "json":
		content, err = handler.reports.JSON(request.Context(), scanID)
		contentType = "application/json; charset=utf-8"
	case "csv":
		content, err = handler.reports.CSV(request.Context(), scanID)
		contentType = "text/csv; charset=utf-8"
	case "html":
		content, err = handler.reports.HTML(request.Context(), scanID)
		contentType = "text/html; charset=utf-8"
	default:
		err = reports.ErrInvalid
	}
	if err != nil {
		handler.writeError(w, request, err)
		return
	}
	filename := fmt.Sprintf("webguard-%s.%s", strings.ToLower(scanID.String()), format)
	w.Header().Set("Content-Type", contentType)
	disposition := "attachment"
	if format == "html" && request.URL.Query().Get("view") == "print" {
		disposition = "inline"
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disposition, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if format == "html" {
		w.Header().Set(
			"Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
		)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func (handler *ExportHandler) writeError(w http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, reports.ErrInvalid):
		writeError(w, request, http.StatusBadRequest, "INVALID_EXPORT", "Export request is invalid")
	case errors.Is(err, reports.ErrIncomplete):
		writeError(w, request, http.StatusBadRequest, "EXPORT_SCAN_INCOMPLETE", "Only completed scans can be exported")
	case errors.Is(err, reports.ErrNotFound):
		writeError(w, request, http.StatusNotFound, "SCAN_NOT_FOUND", "Scan was not found")
	default:
		handler.logger.Error(
			"scan export failed",
			"request_id", requestIDFromContext(request.Context()),
			"error_type", "internal",
		)
		writeError(w, request, http.StatusInternalServerError, "INTERNAL_ERROR", "The request could not be completed")
	}
}
