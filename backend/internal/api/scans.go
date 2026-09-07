package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/compare"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

type scanStore interface {
	GetByPublicID(context.Context, uuid.UUID) (scan.Scan, error)
	ListByTargetPublicID(context.Context, uuid.UUID) ([]scan.Scan, error)
	ListTransactions(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error)
	ListFindings(context.Context, uuid.UUID) ([]findings.Finding, error)
	GetScoreSnapshot(context.Context, uuid.UUID) (scoring.Result, error)
	ListCookieObservations(context.Context, uuid.UUID) ([]scan.CookieObservation, error)
	ListCertificateObservations(context.Context, uuid.UUID) ([]certificate.Observation, error)
}

type scanRunner interface {
	Run(context.Context, uuid.UUID) (scan.Scan, error)
}

type ScanHandler struct {
	store      scanStore
	runner     scanRunner
	comparison *compare.Service
	logger     *slog.Logger
	limits     RateLimits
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

type scoreCategoryResponse struct {
	Category scoring.Category `json:"category"`
	Score    int              `json:"score"`
}

type scoreDeductionResponse struct {
	RootIssue    string            `json:"root_issue"`
	Category     scoring.Category  `json:"category"`
	Points       int               `json:"points"`
	Severity     findings.Severity `json:"severity"`
	RuleIDs      []string          `json:"rule_ids"`
	AffectedURLs []string          `json:"affected_urls"`
}

type scoreResponse struct {
	ModelVersion   int                      `json:"model_version"`
	OverallScore   int                      `json:"overall_score"`
	CategoryScores []scoreCategoryResponse  `json:"category_scores"`
	Deductions     []scoreDeductionResponse `json:"deductions"`
}

type cookieResponse struct {
	Sequence    int    `json:"sequence"`
	HopSequence int    `json:"hop_sequence"`
	Name        string `json:"name"`
	Domain      string `json:"domain"`
	Path        string `json:"path"`
	Secure      bool   `json:"secure"`
	HTTPOnly    bool   `json:"http_only"`
	SameSite    string `json:"same_site"`
	Partitioned bool   `json:"partitioned"`
	HostOnly    bool   `json:"host_only"`
	Prefix      string `json:"prefix"`
}

type cookieListResponse struct {
	Cookies []cookieResponse `json:"cookies"`
}

type certificateResponse struct {
	Sequence                  int                            `json:"sequence"`
	SourceURL                 string                         `json:"source_url"`
	Subject                   string                         `json:"subject"`
	Issuer                    string                         `json:"issuer"`
	SerialNumber              string                         `json:"serial_number"`
	NotBefore                 *time.Time                     `json:"not_before"`
	NotAfter                  *time.Time                     `json:"not_after"`
	DNSNames                  []string                       `json:"dns_names"`
	SignatureAlgorithm        string                         `json:"signature_algorithm"`
	PublicKeyAlgorithm        string                         `json:"public_key_algorithm"`
	PublicKeyBits             int                            `json:"public_key_bits"`
	HostnameVerified          bool                           `json:"hostname_verified"`
	ChainVerified             bool                           `json:"chain_verified"`
	SelfSigned                bool                           `json:"self_signed"`
	VerificationStatus        certificate.VerificationStatus `json:"verification_status"`
	VerificationErrorCategory certificate.ErrorCategory      `json:"verification_error_category"`
	ObservedAt                time.Time                      `json:"observed_at"`
}

type certificateListResponse struct {
	Certificates []certificateResponse `json:"certificates"`
}

func NewScanHandler(store scanStore, runner scanRunner, logger *slog.Logger) *ScanHandler {
	return NewScanHandlerWithRateLimits(store, runner, RateLimits{}, logger)
}

func NewScanHandlerWithRateLimits(
	store scanStore,
	runner scanRunner,
	limits RateLimits,
	logger *slog.Logger,
) *ScanHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ScanHandler{
		store: store, runner: runner, comparison: compare.NewService(store), logger: logger, limits: limits,
	}
}

func (handler *ScanHandler) Create(w http.ResponseWriter, request *http.Request) {
	targetID, ok := parseUUIDPath(w, request, "targetId", "INVALID_TARGET_ID", "Target identifier is invalid")
	if !ok {
		return
	}
	if allowed, retryAfter := handler.limits.allowScan(request, userFromRequest(request), targetID); !allowed {
		writeRateLimit(
			w,
			request,
			retryAfter,
			"SCAN_RATE_LIMITED",
			"Scan rate limit reached; try again later",
		)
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

func (handler *ScanHandler) Score(w http.ResponseWriter, request *http.Request) {
	scanID, ok := parseUUIDPath(w, request, "scanId", "INVALID_SCAN_ID", "Scan identifier is invalid")
	if !ok {
		return
	}
	result, err := handler.store.GetScoreSnapshot(request.Context(), scanID)
	if err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	response := scoreResponse{
		ModelVersion: result.ModelVersion, OverallScore: result.OverallScore,
		CategoryScores: make([]scoreCategoryResponse, 0, len(result.CategoryScores)),
		Deductions:     make([]scoreDeductionResponse, 0, len(result.Deductions)),
	}
	for _, category := range result.CategoryScores {
		response.CategoryScores = append(response.CategoryScores, scoreCategoryResponse(category))
	}
	for _, deduction := range result.Deductions {
		ruleIDs := append([]string(nil), deduction.RuleIDs...)
		if ruleIDs == nil {
			ruleIDs = []string{}
		}
		affectedURLs := append([]string(nil), deduction.AffectedURLs...)
		if affectedURLs == nil {
			affectedURLs = []string{}
		}
		response.Deductions = append(response.Deductions, scoreDeductionResponse{
			RootIssue: deduction.RootIssue, Category: deduction.Category,
			Points: deduction.Points, Severity: deduction.Severity,
			RuleIDs: ruleIDs, AffectedURLs: affectedURLs,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

func (handler *ScanHandler) Cookies(w http.ResponseWriter, request *http.Request) {
	scanID, ok := parseUUIDPath(w, request, "scanId", "INVALID_SCAN_ID", "Scan identifier is invalid")
	if !ok {
		return
	}
	results, err := handler.store.ListCookieObservations(request.Context(), scanID)
	if err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	response := make([]cookieResponse, 0, len(results))
	for _, item := range results {
		response = append(response, cookieResponse{
			Sequence: item.Sequence, HopSequence: item.HopSequence, Name: item.Name,
			Domain: item.Domain, Path: item.Path, Secure: item.Secure, HTTPOnly: item.HTTPOnly,
			SameSite: item.SameSite, Partitioned: item.Partitioned,
			HostOnly: item.HostOnly, Prefix: item.Prefix,
		})
	}
	writeJSON(w, http.StatusOK, cookieListResponse{Cookies: response})
}

func (handler *ScanHandler) Certificates(w http.ResponseWriter, request *http.Request) {
	scanID, ok := parseUUIDPath(w, request, "scanId", "INVALID_SCAN_ID", "Scan identifier is invalid")
	if !ok {
		return
	}
	results, err := handler.store.ListCertificateObservations(request.Context(), scanID)
	if err != nil {
		handler.writeScanError(w, request, err)
		return
	}
	response := make([]certificateResponse, 0, len(results))
	for _, item := range results {
		var notBefore, notAfter *time.Time
		if !item.NotBefore.IsZero() {
			value := item.NotBefore
			notBefore = &value
		}
		if !item.NotAfter.IsZero() {
			value := item.NotAfter
			notAfter = &value
		}
		dnsNames := append([]string(nil), item.DNSNames...)
		if dnsNames == nil {
			dnsNames = []string{}
		}
		response = append(response, certificateResponse{
			Sequence: item.Sequence, SourceURL: item.SourceURL, Subject: item.Subject,
			Issuer: item.Issuer, SerialNumber: item.SerialNumber,
			NotBefore: notBefore, NotAfter: notAfter, DNSNames: dnsNames,
			SignatureAlgorithm: item.SignatureAlgorithm,
			PublicKeyAlgorithm: item.PublicKeyAlgorithm, PublicKeyBits: item.PublicKeyBits,
			HostnameVerified: item.HostnameVerified, ChainVerified: item.ChainVerified,
			SelfSigned: item.SelfSigned, VerificationStatus: item.VerificationStatus,
			VerificationErrorCategory: item.VerificationErrorCategory,
			ObservedAt:                item.ObservedAt,
		})
	}
	writeJSON(w, http.StatusOK, certificateListResponse{Certificates: response})
}

func (handler *ScanHandler) Compare(w http.ResponseWriter, request *http.Request) {
	baseID, ok := parseUUIDQuery(
		w, request, "base", "INVALID_BASE_SCAN_ID", "Base scan identifier is invalid",
	)
	if !ok {
		return
	}
	currentID, ok := parseUUIDQuery(
		w, request, "current", "INVALID_CURRENT_SCAN_ID", "Current scan identifier is invalid",
	)
	if !ok {
		return
	}
	result, err := handler.comparison.Compare(request.Context(), baseID, currentID)
	if err != nil {
		handler.writeComparisonError(w, request, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (handler *ScanHandler) writeComparisonError(w http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, compare.ErrInvalid):
		writeError(w, request, http.StatusBadRequest, "INVALID_COMPARISON", "Comparison request is invalid")
	case errors.Is(err, compare.ErrSameScan):
		writeError(w, request, http.StatusBadRequest, "COMPARISON_SAME_SCAN", "Base and current scans must differ")
	case errors.Is(err, compare.ErrTargetMismatch):
		writeError(w, request, http.StatusBadRequest, "COMPARISON_TARGET_MISMATCH", "Scans must belong to the same target")
	case errors.Is(err, compare.ErrIncomplete):
		writeError(w, request, http.StatusBadRequest, "COMPARISON_SCAN_INCOMPLETE", "Both scans must be completed")
	case errors.Is(err, compare.ErrNotFound):
		writeError(w, request, http.StatusNotFound, "SCAN_NOT_FOUND", "A comparison scan was not found")
	default:
		handler.logger.Error(
			"scan comparison failed",
			"request_id", requestIDFromContext(request.Context()),
			"error_type", "internal",
		)
		writeError(w, request, http.StatusInternalServerError, "INTERNAL_ERROR", "The request could not be completed")
	}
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
	case errors.Is(err, scan.ErrScoreUnavailable):
		writeError(w, request, http.StatusNotFound, "SCORE_UNAVAILABLE", "A score is not available for this scan")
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

func parseUUIDQuery(
	w http.ResponseWriter,
	request *http.Request,
	name, code, message string,
) (uuid.UUID, bool) {
	value, err := uuid.Parse(request.URL.Query().Get(name))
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
