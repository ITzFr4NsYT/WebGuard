package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

type scanStore interface {
	GetByPublicID(context.Context, uuid.UUID) (scan.Scan, error)
	ListByTargetPublicID(context.Context, uuid.UUID) ([]scan.Scan, error)
	ListTransactions(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error)
	ListFindings(context.Context, uuid.UUID) ([]findings.Finding, error)
}

type scanRunner interface {
	Run(context.Context, uuid.UUID) (scan.Scan, error)
}

type ScanHandler struct {
	store  scanStore
	runner scanRunner
	logger *slog.Logger
}

type scanResponse struct {
	PublicID        string      `json:"publicId"`
	TargetPublicID  string      `json:"targetPublicId"`
	Status          scan.Status `json:"status"`
	InitialURL      string      `json:"initialUrl"`
	FinalURL        *string     `json:"finalUrl"`
	FinalHTTPStatus *int        `json:"finalHttpStatus"`
	ResolvedIP      *string     `json:"resolvedIp"`
	ErrorCode       *string     `json:"errorCode"`
	ErrorMessage    *string     `json:"errorMessage"`
	ScannerVersion  string      `json:"scannerVersion"`
	StartedAt       time.Time   `json:"startedAt"`
	CompletedAt     *time.Time  `json:"completedAt"`
	CreatedAt       time.Time   `json:"createdAt"`
}

type scanListResponse struct {
	Scans []scanResponse `json:"scans"`
}

type transactionResponse struct {
	Sequence          int                 `json:"sequence"`
	RequestURL        string              `json:"requestUrl"`
	Method            string              `json:"method"`
	ResolvedIP        *string             `json:"resolvedIp"`
	ResponseStatus    int                 `json:"responseStatus"`
	ResponseHeaders   map[string][]string `json:"responseHeaders"`
	ResponseTimestamp time.Time           `json:"responseTimestamp"`
	RedirectLocation  string              `json:"redirectLocation,omitempty"`
	DurationMS        int64               `json:"durationMs"`
	TLSUsed           bool                `json:"tlsUsed"`
	CrossHost         bool                `json:"crossHost"`
	HTTPSDowngrade    bool                `json:"httpsDowngrade"`
}

type transactionListResponse struct {
	Transactions []transactionResponse `json:"transactions"`
}

type findingResponse struct {
	PublicID    string              `json:"publicId"`
	Sequence    int                 `json:"sequence"`
	RuleID      string              `json:"ruleId"`
	RuleVersion string              `json:"ruleVersion"`
	Title       string              `json:"title"`
	Category    string              `json:"category"`
	Severity    findings.Severity   `json:"severity"`
	Confidence  findings.Confidence `json:"confidence"`
	AffectedURL string              `json:"affectedUrl"`
	Evidence    map[string]string   `json:"evidence"`
	Explanation string              `json:"explanation"`
	Impact      string              `json:"impact"`
	Remediation string              `json:"remediation"`
	References  []string            `json:"references"`
	CreatedAt   time.Time           `json:"createdAt"`
}

type findingListResponse struct {
	Findings []findingResponse `json:"findings"`
}

func NewScanHandler(store scanStore, runner scanRunner, logger *slog.Logger) *ScanHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ScanHandler{store: store, runner: runner, logger: logger}
}

func (handler *ScanHandler) Create(w http.ResponseWriter, request *http.Request) {
	targetID, ok := parseUUIDPath(w, request, "targetId", "INVALID_TARGET_ID", "Target identifier is invalid")
	if !ok {
		return
	}
	startedAt := time.Now()
	result, err := handler.runner.Run(request.Context(), targetID)
	if err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	handler.logger.Info(
		"scan completed",
		"request_id", requestIDFromContext(request.Context()),
		"scan_id", result.PublicID.String(),
		"status", result.Status,
		"duration_ms", time.Since(startedAt).Milliseconds(),
	)
	writeJSON(w, http.StatusCreated, toScanResponse(result))
}

func (handler *ScanHandler) ListForTarget(w http.ResponseWriter, request *http.Request) {
	targetID, ok := parseUUIDPath(w, request, "targetId", "INVALID_TARGET_ID", "Target identifier is invalid")
	if !ok {
		return
	}
	results, err := handler.store.ListByTargetPublicID(request.Context(), targetID)
	if err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	response := make([]scanResponse, 0, len(results))
	for _, result := range results {
		response = append(response, toScanResponse(result))
	}
	writeJSON(w, http.StatusOK, scanListResponse{Scans: response})
}

func (handler *ScanHandler) Get(w http.ResponseWriter, request *http.Request) {
	scanID, ok := parseUUIDPath(w, request, "scanId", "INVALID_SCAN_ID", "Scan identifier is invalid")
	if !ok {
		return
	}
	result, err := handler.store.GetByPublicID(request.Context(), scanID)
	if err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	writeJSON(w, http.StatusOK, toScanResponse(result))
}

func (handler *ScanHandler) Transactions(w http.ResponseWriter, request *http.Request) {
	scanID, ok := parseUUIDPath(w, request, "scanId", "INVALID_SCAN_ID", "Scan identifier is invalid")
	if !ok {
		return
	}
	if _, err := handler.store.GetByPublicID(request.Context(), scanID); err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	results, err := handler.store.ListTransactions(request.Context(), scanID)
	if err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	response := make([]transactionResponse, 0, len(results))
	for _, result := range results {
		var resolvedIP *string
		if result.ResolvedIP.IsValid() {
			value := result.ResolvedIP.String()
			resolvedIP = &value
		}
		response = append(response, transactionResponse{
			Sequence:          result.Sequence,
			RequestURL:        result.RequestURL,
			Method:            result.Method,
			ResolvedIP:        resolvedIP,
			ResponseStatus:    result.ResponseStatus,
			ResponseHeaders:   result.ResponseHeaders,
			ResponseTimestamp: result.ResponseTimestamp,
			RedirectLocation:  result.RedirectLocation,
			DurationMS:        result.Duration.Milliseconds(),
			TLSUsed:           result.TLSUsed,
			CrossHost:         result.CrossHost,
			HTTPSDowngrade:    result.HTTPSDowngrade,
		})
	}
	writeJSON(w, http.StatusOK, transactionListResponse{Transactions: response})
}

func (handler *ScanHandler) Findings(w http.ResponseWriter, request *http.Request) {
	scanID, ok := parseUUIDPath(w, request, "scanId", "INVALID_SCAN_ID", "Scan identifier is invalid")
	if !ok {
		return
	}
	results, err := handler.store.ListFindings(request.Context(), scanID)
	if err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	response := make([]findingResponse, 0, len(results))
	for _, result := range results {
		response = append(response, findingResponse{
			PublicID: result.PublicID.String(), Sequence: result.Sequence,
			RuleID: result.RuleID, RuleVersion: result.RuleVersion, Title: result.Title,
			Category: result.Category, Severity: result.Severity, Confidence: result.Confidence,
			AffectedURL: result.AffectedURL, Evidence: result.Evidence,
			Explanation: result.Explanation, Impact: result.Impact, Remediation: result.Remediation,
			References: result.References, CreatedAt: result.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, findingListResponse{Findings: response})
}

func (handler *ScanHandler) writeScanError(w http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, scan.ErrInvalid):
		writeError(w, request, http.StatusBadRequest, "INVALID_SCAN", "Scan request is invalid")
	case errors.Is(err, scan.ErrNotAuthorised):
		writeError(w, request, http.StatusForbidden, "SCAN_NOT_AUTHORISED", "Target is not authorised for scanning")
	case errors.Is(err, scan.ErrUnavailable):
		writeError(w, request, http.StatusServiceUnavailable, "SCAN_UNAVAILABLE", "Scan capacity is currently unavailable")
	case errors.Is(err, scan.ErrNotFound):
		writeError(w, request, http.StatusNotFound, "SCAN_NOT_FOUND", "Scan was not found")
	case errors.Is(err, target.ErrNotFound):
		writeError(w, request, http.StatusNotFound, "TARGET_NOT_FOUND", "Target was not found")
	default:
		handler.logger.Error(
			"scan operation failed",
			"request_id", requestIDFromContext(request.Context()),
			"error_type", "internal",
		)
		writeError(w, request, http.StatusInternalServerError, "INTERNAL_ERROR", "The request could not be completed")
	}
}

func parseUUIDPath(
	w http.ResponseWriter,
	request *http.Request,
	name, code, message string,
) (uuid.UUID, bool) {
	value, err := uuid.Parse(request.PathValue(name))
	if err != nil || value == uuid.Nil {
		writeError(w, request, http.StatusBadRequest, code, message)
		return uuid.Nil, false
	}
	return value, true
}

func toScanResponse(result scan.Scan) scanResponse {
	var resolvedIP *string
	if result.ResolvedIP.IsValid() {
		value := result.ResolvedIP.String()
		resolvedIP = &value
	}
	return scanResponse{
		PublicID:        result.PublicID.String(),
		TargetPublicID:  result.TargetPublicID.String(),
		Status:          result.Status,
		InitialURL:      result.InitialURL,
		FinalURL:        result.FinalURL,
		FinalHTTPStatus: result.FinalHTTPStatus,
		ResolvedIP:      resolvedIP,
		ErrorCode:       result.ErrorCode,
		ErrorMessage:    result.ErrorMessage,
		ScannerVersion:  result.ScannerVersion,
		StartedAt:       result.StartedAt,
		CompletedAt:     result.CompletedAt,
		CreatedAt:       result.CreatedAt,
	}
}
