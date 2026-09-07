package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/ratelimit"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

type apiScanStoreStub struct {
	get          func(context.Context, uuid.UUID) (scan.Scan, error)
	list         func(context.Context, uuid.UUID) ([]scan.Scan, error)
	transactions func(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error)
	findings     func(context.Context, uuid.UUID) ([]findings.Finding, error)
	score        func(context.Context, uuid.UUID) (scoring.Result, error)
	cookies      func(context.Context, uuid.UUID) ([]scan.CookieObservation, error)
	certificates func(context.Context, uuid.UUID) ([]certificate.Observation, error)
}

func (stub apiScanStoreStub) GetByPublicID(ctx context.Context, id uuid.UUID) (scan.Scan, error) {
	return stub.get(ctx, id)
}

func (stub apiScanStoreStub) ListByTargetPublicID(ctx context.Context, id uuid.UUID) ([]scan.Scan, error) {
	return stub.list(ctx, id)
}

func (stub apiScanStoreStub) ListTransactions(ctx context.Context, id uuid.UUID) ([]scan.HTTPTransaction, error) {
	return stub.transactions(ctx, id)
}

func (stub apiScanStoreStub) ListFindings(ctx context.Context, id uuid.UUID) ([]findings.Finding, error) {
	return stub.findings(ctx, id)
}

func (stub apiScanStoreStub) GetScoreSnapshot(ctx context.Context, id uuid.UUID) (scoring.Result, error) {
	return stub.score(ctx, id)
}

func (stub apiScanStoreStub) ListCookieObservations(ctx context.Context, id uuid.UUID) ([]scan.CookieObservation, error) {
	return stub.cookies(ctx, id)
}

func (stub apiScanStoreStub) ListCertificateObservations(ctx context.Context, id uuid.UUID) ([]certificate.Observation, error) {
	return stub.certificates(ctx, id)
}

type apiScanRunnerFunc func(context.Context, uuid.UUID) (scan.Scan, error)

func (function apiScanRunnerFunc) Run(ctx context.Context, id uuid.UUID) (scan.Scan, error) {
	return function(ctx, id)
}

func TestScanCreateReturnsPersistedResult(t *testing.T) {
	targetID := uuid.New()
	item := completeAPIScan(uuid.New(), targetID)
	runner := apiScanRunnerFunc(func(ctx context.Context, id uuid.UUID) (scan.Scan, error) {
		if id != targetID || ctx.Err() != nil {
			t.Fatalf("Run() id = %s, context error = %v", id, ctx.Err())
		}
		return item, nil
	})
	router := testScanRouter(defaultAPIScanStore(), runner, io.Discard)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/targets/"+targetID.String()+"/scans", nil))

	if response.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var body scanResponse
	decodeResponse(t, response, &body)
	if body.PublicID != item.PublicID.String() || body.TargetPublicID != targetID.String() ||
		body.ResolvedIP == nil || *body.ResolvedIP != item.ResolvedIP.String() ||
		body.FinalHTTPStatus == nil || *body.FinalHTTPStatus != http.StatusOK {
		t.Fatalf("body = %#v", body)
	}
	if response.Header().Get("X-Request-ID") == "" || response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", response.Header())
	}
}

func TestScanCreateAppliesUserIPTargetAndCooldownLimits(t *testing.T) {
	targetID := uuid.New()
	user := auth.User{ID: uuid.New()}
	runCount := 0
	runner := apiScanRunnerFunc(func(context.Context, uuid.UUID) (scan.Scan, error) {
		runCount++
		return completeAPIScan(uuid.New(), targetID), nil
	})
	handler := NewScanHandlerWithRateLimits(
		defaultAPIScanStore(),
		runner,
		RateLimits{
			Limiter:            ratelimit.New(100),
			ScanAttempts:       10,
			ScanWindow:         time.Hour,
			ScanTargetCooldown: time.Hour,
		},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)

	request := httptest.NewRequest(http.MethodPost, "/api/v1/targets/"+targetID.String()+"/scans", nil)
	request.SetPathValue("targetId", targetID.String())
	request = request.WithContext(auth.WithUser(request.Context(), user))
	response := httptest.NewRecorder()
	withRequestID(http.HandlerFunc(handler.Create)).ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("first scan status = %d, body = %s", response.Code, response.Body.String())
	}

	otherUser := auth.User{ID: uuid.New()}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/targets/"+targetID.String()+"/scans", nil)
	request.SetPathValue("targetId", targetID.String())
	request.RemoteAddr = "192.0.2.20:1234"
	request = request.WithContext(auth.WithUser(request.Context(), otherUser))
	response = httptest.NewRecorder()
	withRequestID(http.HandlerFunc(handler.Create)).ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("independent user scan status = %d, body = %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/targets/"+targetID.String()+"/scans", nil)
	request.SetPathValue("targetId", targetID.String())
	request = request.WithContext(auth.WithUser(request.Context(), user))
	response = httptest.NewRecorder()
	withRequestID(http.HandlerFunc(handler.Create)).ServeHTTP(response, request)
	assertAPIError(t, response, http.StatusTooManyRequests, "SCAN_RATE_LIMITED")
	if response.Header().Get("Retry-After") == "" {
		t.Fatal("rate-limited scan response omitted Retry-After")
	}
	if runCount != 2 {
		t.Fatalf("runner called %d times, want 2", runCount)
	}
}

func TestScanListGetTransactionsAndFindings(t *testing.T) {
	targetID := uuid.New()
	scanID := uuid.New()
	item := completeAPIScan(scanID, targetID)
	timestamp := time.Now().UTC().Truncate(time.Millisecond)
	store := defaultAPIScanStore()
	store.list = func(_ context.Context, id uuid.UUID) ([]scan.Scan, error) {
		if id != targetID {
			t.Fatalf("ListByTargetPublicID() id = %s", id)
		}
		return []scan.Scan{item}, nil
	}
	store.get = func(_ context.Context, id uuid.UUID) (scan.Scan, error) {
		if id != scanID {
			t.Fatalf("GetByPublicID() id = %s", id)
		}
		return item, nil
	}
	store.transactions = func(_ context.Context, id uuid.UUID) ([]scan.HTTPTransaction, error) {
		if id != scanID {
			t.Fatalf("ListTransactions() id = %s", id)
		}
		return []scan.HTTPTransaction{
			{
				Sequence:          0,
				RequestURL:        "https://example.com/start",
				Method:            http.MethodGet,
				ResolvedIP:        netip.MustParseAddr("203.0.113.20"),
				ResponseStatus:    http.StatusFound,
				ResponseHeaders:   http.Header{"Set-Cookie": {"[REDACTED]"}, "X-Script": {"<script>alert(1)</script>"}},
				ResponseTimestamp: timestamp,
				RedirectLocation:  "/final",
				Duration:          1500 * time.Microsecond,
				TLSUsed:           true,
				CrossHost:         true,
				HTTPSDowngrade:    false,
			},
			{
				Sequence:          1,
				RequestURL:        "https://other.example/final",
				Method:            http.MethodGet,
				ResponseStatus:    http.StatusOK,
				ResponseHeaders:   http.Header{},
				ResponseTimestamp: timestamp,
			},
		}, nil
	}
	findingID := uuid.New()
	store.findings = func(_ context.Context, id uuid.UUID) ([]findings.Finding, error) {
		if id != scanID {
			t.Fatalf("ListFindings() id = %s", id)
		}
		return []findings.Finding{{
			PublicID: findingID, Sequence: 3, RuleID: "headers.test", RuleVersion: "1.0.0",
			Title: "Hostile evidence", Category: "headers", Severity: findings.SeverityHigh,
			Confidence: findings.ConfidenceHigh, AffectedURL: "https://example.com/final",
			Evidence:    map[string]string{"value": `<script>alert("finding")</script>`},
			Explanation: "Explanation", Impact: "Impact", Remediation: "Remediation",
			References: []string{"https://example.com/reference"}, CreatedAt: timestamp,
		}}, nil
	}
	router := testScanRouter(store, defaultAPIScanRunner(), io.Discard)

	t.Run("list", func(t *testing.T) {
		response := serve(router, http.MethodGet, "/api/v1/targets/"+targetID.String()+"/scans")
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
		}
		var body scanListResponse
		decodeResponse(t, response, &body)
		if len(body.Scans) != 1 || body.Scans[0].PublicID != scanID.String() {
			t.Fatalf("body = %#v", body)
		}
	})

	t.Run("get", func(t *testing.T) {
		response := serve(router, http.MethodGet, "/api/v1/scans/"+scanID.String())
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
		}
		var body scanResponse
		decodeResponse(t, response, &body)
		if body.PublicID != scanID.String() || body.Status != scan.StatusCompleted {
			t.Fatalf("body = %#v", body)
		}
	})

	t.Run("transactions", func(t *testing.T) {
		response := serve(router, http.MethodGet, "/api/v1/scans/"+scanID.String()+"/transactions")
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
		}
		var body transactionListResponse
		decodeResponse(t, response, &body)
		if len(body.Transactions) != 2 || body.Transactions[0].Sequence != 0 ||
			body.Transactions[1].Sequence != 1 || body.Transactions[0].DurationMS != 1 {
			t.Fatalf("body = %#v", body)
		}
		first := body.Transactions[0]
		if first.ResolvedIP == nil || *first.ResolvedIP != "203.0.113.20" ||
			first.ResponseHeaders["Set-Cookie"][0] != "[REDACTED]" ||
			first.ResponseHeaders["X-Script"][0] != "<script>alert(1)</script>" {
			t.Fatalf("transaction = %#v", first)
		}
		if body.Transactions[1].ResolvedIP != nil {
			t.Fatalf("invalid address was not encoded as null: %#v", body.Transactions[1])
		}
	})

	t.Run("findings", func(t *testing.T) {
		response := serve(router, http.MethodGet, "/api/v1/scans/"+scanID.String()+"/findings")
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
		}
		var body findingListResponse
		decodeResponse(t, response, &body)
		if len(body.Findings) != 1 || body.Findings[0].PublicID != findingID.String() ||
			body.Findings[0].Sequence != 3 || body.Findings[0].RuleID != "headers.test" ||
			body.Findings[0].Evidence["value"] != `<script>alert("finding")</script>` {
			t.Fatalf("body = %#v", body)
		}
	})
}

func TestFindingsAPIResponseNeverReturnsCookieValues(t *testing.T) {
	const sentinel = "COOKIE_API_SENTINEL_63af"
	scanID := uuid.New()
	item, err := findings.New("cookie.missing_secure", "1.0.0", findings.Draft{
		Title: "Cookie is missing the Secure attribute", Category: "cookie",
		Severity: findings.SeverityMedium, Confidence: findings.ConfidenceHigh,
		AffectedURL: "https://example.com/account?private=removed#fragment",
		Evidence: map[string]string{
			"set_cookie": "session=" + sentinel,
			"name":       "session", "source_url": "https://example.com/account",
			"secure": "false", "http_only": "true", "same_site": "lax",
		},
		Explanation: "The observed metadata did not include Secure.",
		Impact:      "The value could be sent over an unencrypted connection.",
		Remediation: "Add Secure and use HTTPS.",
		References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	item.PublicID = uuid.New()
	store := defaultAPIScanStore()
	store.findings = func(_ context.Context, id uuid.UUID) ([]findings.Finding, error) {
		if id != scanID {
			t.Fatalf("ListFindings() id = %s", id)
		}
		return []findings.Finding{item}, nil
	}
	response := serve(testScanRouter(store, defaultAPIScanRunner(), io.Discard),
		http.MethodGet, "/api/v1/scans/"+scanID.String()+"/findings")
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), sentinel) ||
		!strings.Contains(response.Body.String(), `"set_cookie":"[REDACTED]"`) ||
		!strings.Contains(response.Body.String(), `"category":"cookie"`) {
		t.Fatalf("unsafe findings response: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestScanRoutesRejectInvalidIdentifiers(t *testing.T) {
	router := testScanRouter(defaultAPIScanStore(), defaultAPIScanRunner(), io.Discard)
	for _, test := range []struct {
		name string
		path string
		code string
	}{
		{"create malformed target", "/api/v1/targets/not-a-uuid/scans", "INVALID_TARGET_ID"},
		{"create nil target", "/api/v1/targets/00000000-0000-0000-0000-000000000000/scans", "INVALID_TARGET_ID"},
		{"list malformed target", "/api/v1/targets/not-a-uuid/scans", "INVALID_TARGET_ID"},
		{"get malformed scan", "/api/v1/scans/not-a-uuid", "INVALID_SCAN_ID"},
		{"transactions malformed scan", "/api/v1/scans/not-a-uuid/transactions", "INVALID_SCAN_ID"},
		{"findings malformed scan", "/api/v1/scans/not-a-uuid/findings", "INVALID_SCAN_ID"},
	} {
		t.Run(test.name, func(t *testing.T) {
			method := http.MethodGet
			if strings.HasPrefix(test.name, "create") {
				method = http.MethodPost
			}
			response := serve(router, method, test.path)
			assertAPIError(t, response, http.StatusBadRequest, test.code)
		})
	}
}

func TestScanErrorsAreMappedAndSanitised(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"invalid", scan.ErrInvalid, http.StatusBadRequest, "INVALID_SCAN"},
		{"not authorised", scan.ErrNotAuthorised, http.StatusForbidden, "SCAN_NOT_AUTHORISED"},
		{"unavailable", scan.ErrUnavailable, http.StatusServiceUnavailable, "SCAN_UNAVAILABLE"},
		{"not found", scan.ErrNotFound, http.StatusNotFound, "SCAN_NOT_FOUND"},
		{"wrapped not found", errors.Join(errors.New("repository"), scan.ErrNotFound), http.StatusNotFound, "SCAN_NOT_FOUND"},
		{"target not found", target.ErrNotFound, http.StatusNotFound, "TARGET_NOT_FOUND"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner := apiScanRunnerFunc(func(context.Context, uuid.UUID) (scan.Scan, error) {
				return scan.Scan{}, test.err
			})
			router := testScanRouter(defaultAPIScanStore(), runner, io.Discard)
			response := serve(router, http.MethodPost, "/api/v1/targets/"+uuid.NewString()+"/scans")
			assertAPIError(t, response, test.wantStatus, test.wantCode)
		})
	}

	secret := "postgres password=secret at C:\\internal\\repository.go"
	store := defaultAPIScanStore()
	store.list = func(context.Context, uuid.UUID) ([]scan.Scan, error) {
		return nil, errors.New(secret)
	}
	var logs bytes.Buffer
	router := testScanRouter(store, defaultAPIScanRunner(), &logs)
	response := serve(router, http.MethodGet, "/api/v1/targets/"+uuid.NewString()+"/scans")
	assertAPIError(t, response, http.StatusInternalServerError, "INTERNAL_ERROR")
	for _, sensitive := range []string{"postgres", "password", "secret", "repository.go", "internal"} {
		if strings.Contains(response.Body.String(), sensitive) {
			t.Fatalf("response disclosed %q: %s", sensitive, response.Body.String())
		}
	}
	if strings.Contains(logs.String(), secret) || !strings.Contains(logs.String(), "scan operation failed") {
		t.Fatalf("log was missing sanitised event or contained details: %s", logs.String())
	}
}

func TestScanGetListAndTransactionFailures(t *testing.T) {
	scanID := uuid.New()
	targetID := uuid.New()
	tests := []struct {
		name   string
		path   string
		mutate func(*apiScanStoreStub)
	}{
		{
			name: "get not found", path: "/api/v1/scans/" + scanID.String(),
			mutate: func(store *apiScanStoreStub) {
				store.get = func(context.Context, uuid.UUID) (scan.Scan, error) { return scan.Scan{}, scan.ErrNotFound }
			},
		},
		{
			name: "list not found", path: "/api/v1/targets/" + targetID.String() + "/scans",
			mutate: func(store *apiScanStoreStub) {
				store.list = func(context.Context, uuid.UUID) ([]scan.Scan, error) { return nil, scan.ErrNotFound }
			},
		},
		{
			name: "transactions scan not found", path: "/api/v1/scans/" + scanID.String() + "/transactions",
			mutate: func(store *apiScanStoreStub) {
				store.get = func(context.Context, uuid.UUID) (scan.Scan, error) { return scan.Scan{}, scan.ErrNotFound }
				store.transactions = func(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error) {
					t.Fatal("ListTransactions called for missing scan")
					return nil, nil
				}
			},
		},
		{
			name: "transactions unavailable", path: "/api/v1/scans/" + scanID.String() + "/transactions",
			mutate: func(store *apiScanStoreStub) {
				store.transactions = func(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error) {
					return nil, scan.ErrUnavailable
				}
			},
		},
		{
			name: "findings scan not found", path: "/api/v1/scans/" + scanID.String() + "/findings",
			mutate: func(store *apiScanStoreStub) {
				store.findings = func(context.Context, uuid.UUID) ([]findings.Finding, error) {
					return nil, scan.ErrNotFound
				}
			},
		},
		{
			name: "findings internal error", path: "/api/v1/scans/" + scanID.String() + "/findings",
			mutate: func(store *apiScanStoreStub) {
				store.findings = func(context.Context, uuid.UUID) ([]findings.Finding, error) {
					return nil, errors.New("database password=secret")
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := defaultAPIScanStore()
			test.mutate(&store)
			response := serve(testScanRouter(store, defaultAPIScanRunner(), io.Discard), http.MethodGet, test.path)
			wantStatus, wantCode := http.StatusNotFound, "SCAN_NOT_FOUND"
			if test.name == "transactions unavailable" {
				wantStatus, wantCode = http.StatusServiceUnavailable, "SCAN_UNAVAILABLE"
			} else if test.name == "findings internal error" {
				wantStatus, wantCode = http.StatusInternalServerError, "INTERNAL_ERROR"
			}
			assertAPIError(t, response, wantStatus, wantCode)
		})
	}
}

func TestScanEmptyListsEncodeAsArrays(t *testing.T) {
	router := testScanRouter(defaultAPIScanStore(), defaultAPIScanRunner(), io.Discard)
	targetID := uuid.NewString()
	scanID := uuid.NewString()
	for _, path := range []string{
		"/api/v1/targets/" + targetID + "/scans",
		"/api/v1/scans/" + scanID + "/transactions",
		"/api/v1/scans/" + scanID + "/findings",
	} {
		response := serve(router, http.MethodGet, path)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "[]") {
			t.Fatalf("%s: status = %d, body = %s", path, response.Code, response.Body.String())
		}
	}
}

func TestScoreCookieAndCertificateAPIs(t *testing.T) {
	scanID := uuid.New()
	store := defaultAPIScanStore()
	store.score = func(_ context.Context, id uuid.UUID) (scoring.Result, error) {
		if id != scanID {
			t.Fatalf("score id = %s", id)
		}
		return scoring.Result{
			ModelVersion: 1, OverallScore: 85,
			CategoryScores: []scoring.CategoryScore{{Category: scoring.TransportSecurity, Score: 85}},
			Deductions: []scoring.Deduction{{
				RootIssue: "transport.hsts", Category: scoring.TransportSecurity,
				Points: 15, Severity: findings.SeverityHigh,
				RuleIDs:      []string{"headers.hsts_presence"},
				AffectedURLs: []string{"https://example.com/\"><script>alert(1)</script>"},
			}},
		}, nil
	}
	store.cookies = func(context.Context, uuid.UUID) ([]scan.CookieObservation, error) {
		return []scan.CookieObservation{{
			Sequence: 0, HopSequence: 1, Name: `hostile"><script>`,
			Secure: true, HTTPOnly: true, SameSite: "lax", HostOnly: true, Prefix: "",
		}}, nil
	}
	store.certificates = func(context.Context, uuid.UUID) ([]certificate.Observation, error) {
		return []certificate.Observation{{
			Sequence: 1, SourceURL: "https://example.com/", Subject: `<script>alert(1)</script>`,
			DNSNames: []string{"example.com"}, VerificationStatus: certificate.StatusVerified,
			ObservedAt: time.Now().UTC(),
		}}, nil
	}
	router := testScanRouter(store, defaultAPIScanRunner(), io.Discard)

	scoreRecorder := serve(router, http.MethodGet, "/api/v1/scans/"+scanID.String()+"/score")
	if scoreRecorder.Code != http.StatusOK {
		t.Fatalf("score status = %d, body = %s", scoreRecorder.Code, scoreRecorder.Body.String())
	}
	if strings.Contains(scoreRecorder.Body.String(), "<script>") ||
		!strings.Contains(scoreRecorder.Body.String(), `"model_version":1`) {
		t.Fatalf("unsafe or incorrect score JSON = %s", scoreRecorder.Body.String())
	}

	cookieRecorder := serve(router, http.MethodGet, "/api/v1/scans/"+scanID.String()+"/cookies")
	if cookieRecorder.Code != http.StatusOK || strings.Contains(strings.ToLower(cookieRecorder.Body.String()), `"value"`) ||
		strings.Contains(cookieRecorder.Body.String(), "<script>") {
		t.Fatalf("unsafe cookie JSON = %s", cookieRecorder.Body.String())
	}
	var cookies cookieListResponse
	decodeResponse(t, cookieRecorder, &cookies)
	if len(cookies.Cookies) != 1 || cookies.Cookies[0].HopSequence != 1 {
		t.Fatalf("cookies = %#v", cookies)
	}

	certificateRecorder := serve(router, http.MethodGet, "/api/v1/scans/"+scanID.String()+"/certificates")
	if certificateRecorder.Code != http.StatusOK ||
		strings.Contains(certificateRecorder.Body.String(), "<script>") {
		t.Fatalf("unsafe certificate JSON = %s", certificateRecorder.Body.String())
	}
}

func TestScoreAPIUnavailableForHistoricalScan(t *testing.T) {
	router := testScanRouter(defaultAPIScanStore(), defaultAPIScanRunner(), io.Discard)
	response := serve(router, http.MethodGet, "/api/v1/scans/"+uuid.NewString()+"/score")
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
}

func TestScanCompareReturnsCamelCaseContract(t *testing.T) {
	baseID, currentID, targetID := uuid.New(), uuid.New(), uuid.New()
	store := defaultAPIScanStore()
	store.get = func(_ context.Context, id uuid.UUID) (scan.Scan, error) {
		switch id {
		case baseID, currentID:
			return completeAPIScan(id, targetID), nil
		default:
			return scan.Scan{}, scan.ErrNotFound
		}
	}
	store.score = func(_ context.Context, id uuid.UUID) (scoring.Result, error) {
		overall := 90
		if id == currentID {
			overall = 95
		}
		return scoring.Result{
			ModelVersion: 1, OverallScore: overall,
			CategoryScores: []scoring.CategoryScore{{Category: scoring.TransportSecurity, Score: overall}},
		}, nil
	}
	store.cookies = func(_ context.Context, id uuid.UUID) ([]scan.CookieObservation, error) {
		return []scan.CookieObservation{{
			Sequence: 0, HopSequence: 0, Name: "session", Path: "/", HostOnly: true,
			Secure: id == currentID,
		}}, nil
	}
	router := testScanRouter(store, defaultAPIScanRunner(), io.Discard)

	response := serve(
		router,
		http.MethodGet,
		"/api/v1/scans/compare?base="+baseID.String()+"&current="+currentID.String(),
	)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var body map[string]any
	decodeResponse(t, response, &body)
	for _, key := range []string{
		"targetPublicId", "baseScanId", "currentScanId", "availability", "score",
		"findings", "headers", "cookies", "redirects", "certificates",
	} {
		if _, ok := body[key]; !ok {
			t.Fatalf("missing camelCase key %q in %s", key, response.Body.String())
		}
	}
	if strings.Contains(response.Body.String(), `"target_public_id"`) ||
		strings.Contains(response.Body.String(), `"model_version"`) ||
		strings.Contains(response.Body.String(), `"http_only"`) {
		t.Fatalf("snake_case leaked into comparison contract: %s", response.Body.String())
	}
}

func TestScanCompareErrorMapping(t *testing.T) {
	baseID, currentID, targetID := uuid.New(), uuid.New(), uuid.New()
	tests := []struct {
		name   string
		path   string
		change func(*apiScanStoreStub)
		status int
		code   string
	}{
		{"missing base", "/api/v1/scans/compare?current=" + currentID.String(), nil, 400, "INVALID_BASE_SCAN_ID"},
		{"invalid current", "/api/v1/scans/compare?base=" + baseID.String() + "&current=no", nil, 400, "INVALID_CURRENT_SCAN_ID"},
		{"same", "/api/v1/scans/compare?base=" + baseID.String() + "&current=" + baseID.String(), nil, 400, "COMPARISON_SAME_SCAN"},
		{"not found", "/api/v1/scans/compare?base=" + baseID.String() + "&current=" + currentID.String(), func(store *apiScanStoreStub) {
			store.get = func(context.Context, uuid.UUID) (scan.Scan, error) { return scan.Scan{}, scan.ErrNotFound }
		}, 404, "SCAN_NOT_FOUND"},
		{"target mismatch", "/api/v1/scans/compare?base=" + baseID.String() + "&current=" + currentID.String(), func(store *apiScanStoreStub) {
			store.get = func(_ context.Context, id uuid.UUID) (scan.Scan, error) {
				itemTarget := targetID
				if id == currentID {
					itemTarget = uuid.New()
				}
				return completeAPIScan(id, itemTarget), nil
			}
		}, 400, "COMPARISON_TARGET_MISMATCH"},
		{"incomplete", "/api/v1/scans/compare?base=" + baseID.String() + "&current=" + currentID.String(), func(store *apiScanStoreStub) {
			store.get = func(_ context.Context, id uuid.UUID) (scan.Scan, error) {
				item := completeAPIScan(id, targetID)
				if id == currentID {
					item.Status = scan.StatusRunning
					item.CompletedAt = nil
				}
				return item, nil
			}
		}, 400, "COMPARISON_SCAN_INCOMPLETE"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := defaultAPIScanStore()
			store.get = func(_ context.Context, id uuid.UUID) (scan.Scan, error) {
				return completeAPIScan(id, targetID), nil
			}
			if test.change != nil {
				test.change(&store)
			}
			response := serve(testScanRouter(store, defaultAPIScanRunner(), io.Discard), http.MethodGet, test.path)
			assertAPIError(t, response, test.status, test.code)
		})
	}
}

func defaultAPIScanStore() apiScanStoreStub {
	return apiScanStoreStub{
		get: func(_ context.Context, id uuid.UUID) (scan.Scan, error) {
			return completeAPIScan(id, uuid.New()), nil
		},
		list: func(context.Context, uuid.UUID) ([]scan.Scan, error) {
			return []scan.Scan{}, nil
		},
		transactions: func(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error) {
			return []scan.HTTPTransaction{}, nil
		},
		findings: func(context.Context, uuid.UUID) ([]findings.Finding, error) {
			return []findings.Finding{}, nil
		},
		score: func(context.Context, uuid.UUID) (scoring.Result, error) {
			return scoring.Result{}, scan.ErrScoreUnavailable
		},
		cookies: func(context.Context, uuid.UUID) ([]scan.CookieObservation, error) {
			return []scan.CookieObservation{}, nil
		},
		certificates: func(context.Context, uuid.UUID) ([]certificate.Observation, error) {
			return []certificate.Observation{}, nil
		},
	}
}

func defaultAPIScanRunner() apiScanRunnerFunc {
	return func(_ context.Context, id uuid.UUID) (scan.Scan, error) {
		return completeAPIScan(uuid.New(), id), nil
	}
}

func completeAPIScan(publicID, targetID uuid.UUID) scan.Scan {
	finalURL := "https://example.com/final"
	status := http.StatusOK
	now := time.Now().UTC().Truncate(time.Millisecond)
	return scan.Scan{
		ID:              1,
		PublicID:        publicID,
		TargetID:        2,
		TargetPublicID:  targetID,
		Status:          scan.StatusCompleted,
		InitialURL:      "https://example.com/start",
		FinalURL:        &finalURL,
		FinalHTTPStatus: &status,
		ResolvedIP:      netip.MustParseAddr("203.0.113.20"),
		ScannerVersion:  scan.ScannerVersion,
		StartedAt:       now,
		CompletedAt:     &now,
		CreatedAt:       now,
	}
}

func testScanRouter(store scanStore, runner scanRunner, logOutput io.Writer) http.Handler {
	return NewRouterWithScans(
		pingerFunc(func(context.Context) error { return nil }),
		defaultTargetStoreStub(),
		store,
		runner,
		time.Second,
		slog.New(slog.NewTextHandler(logOutput, nil)),
	)
}

func serve(handler http.Handler, method, path string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(method, path, nil))
	return response
}

func decodeResponse(t *testing.T, response *httptest.ResponseRecorder, destination any) {
	t.Helper()
	if err := json.Unmarshal(response.Body.Bytes(), destination); err != nil {
		t.Fatalf("decode response %q: %v", response.Body.String(), err)
	}
}

func assertAPIError(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if response.Code != status || !strings.Contains(response.Body.String(), `"`+code+`"`) {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	requestID := response.Header().Get("X-Request-ID")
	if requestID == "" || !strings.Contains(response.Body.String(), requestID) {
		t.Fatalf("request ID missing: headers=%v body=%s", response.Header(), response.Body.String())
	}
}
