package compare

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
)

type loaderStub struct {
	scans        map[uuid.UUID]scan.Scan
	findings     map[uuid.UUID][]findings.Finding
	transactions map[uuid.UUID][]scan.HTTPTransaction
	scores       map[uuid.UUID]scoring.Result
	cookies      map[uuid.UUID][]scan.CookieObservation
	certificates map[uuid.UUID][]certificate.Observation
	err          error
}

func (stub loaderStub) GetByPublicID(_ context.Context, id uuid.UUID) (scan.Scan, error) {
	if stub.err != nil {
		return scan.Scan{}, stub.err
	}
	item, ok := stub.scans[id]
	if !ok {
		return scan.Scan{}, scan.ErrNotFound
	}
	return item, nil
}

func (stub loaderStub) ListFindings(_ context.Context, id uuid.UUID) ([]findings.Finding, error) {
	return stub.findings[id], nil
}

func (stub loaderStub) ListTransactions(_ context.Context, id uuid.UUID) ([]scan.HTTPTransaction, error) {
	return stub.transactions[id], nil
}

func (stub loaderStub) GetScoreSnapshot(_ context.Context, id uuid.UUID) (scoring.Result, error) {
	item, ok := stub.scores[id]
	if !ok {
		return scoring.Result{}, scan.ErrScoreUnavailable
	}
	return item, nil
}

func (stub loaderStub) ListCookieObservations(_ context.Context, id uuid.UUID) ([]scan.CookieObservation, error) {
	return stub.cookies[id], nil
}

func (stub loaderStub) ListCertificateObservations(_ context.Context, id uuid.UUID) ([]certificate.Observation, error) {
	return stub.certificates[id], nil
}

func TestCompareClassifiesAndComparesEveryDimension(t *testing.T) {
	baseID, currentID, targetID := uuid.New(), uuid.New(), uuid.New()
	now := time.Date(2026, 7, 28, 1, 2, 3, 0, time.UTC)
	stub := completeLoader(baseID, currentID, targetID)
	stub.findings[baseID] = []findings.Finding{
		testFinding("z.rule", "1", 9, map[string]string{"value": "same"}),
		testFinding("cookie.missing_secure", "1", 4, map[string]string{
			"name": "session", "source_url": "https://example.com/", "domain_scope": "host-only",
			"path_scope": "default", "secure": "false",
		}),
		testFinding("csp.wildcard_source", "1", 3, map[string]string{
			"policy_kind": "enforced", "header_index": "0", "directive_index": "0",
			"directive": "script-src", "source": "*",
		}),
	}
	stub.findings[currentID] = []findings.Finding{
		testFinding("csp.wildcard_source", "1", 8, map[string]string{
			"policy_kind": "enforced", "header_index": "0", "directive_index": "0",
			"directive": "script-src", "source": "https://*.example.com",
		}),
		testFinding("cookie.missing_secure", "2", 1, map[string]string{
			"name": "session", "source_url": "https://example.com/", "domain_scope": "host-only",
			"path_scope": "default", "secure": "true",
		}),
		testFinding("z.rule", "1", 2, map[string]string{"value": "same"}),
	}
	stub.transactions[baseID] = []scan.HTTPTransaction{{
		Sequence: 0, RequestURL: "https://example.com/start", Method: http.MethodGet,
		ResolvedIP: netip.MustParseAddr("203.0.113.1"), ResponseStatus: http.StatusFound,
		ResponseHeaders:  http.Header{"X-Test": {"one", "two"}, "Set-Cookie": {"secret=base"}},
		RedirectLocation: "/old", Duration: 10 * time.Millisecond, TLSUsed: true,
	}}
	stub.transactions[currentID] = []scan.HTTPTransaction{{
		Sequence: 0, RequestURL: "https://example.com/start", Method: http.MethodHead,
		ResolvedIP: netip.MustParseAddr("203.0.113.2"), ResponseStatus: http.StatusOK,
		ResponseHeaders: http.Header{"x-test": {"two", "one"}, "set-cookie": {"secret=current"}},
		Duration:        20 * time.Millisecond, TLSUsed: false, CrossHost: true, HTTPSDowngrade: true,
	}}
	baseScan := stub.scans[baseID]
	currentScan := stub.scans[currentID]
	baseFinal, currentFinal := "https://example.com/old", "https://example.com/new"
	baseStatus, currentStatus := http.StatusFound, http.StatusOK
	baseScan.FinalURL, currentScan.FinalURL = &baseFinal, &currentFinal
	baseScan.FinalHTTPStatus, currentScan.FinalHTTPStatus = &baseStatus, &currentStatus
	stub.scans[baseID], stub.scans[currentID] = baseScan, currentScan
	stub.cookies[baseID] = []scan.CookieObservation{{
		Sequence: 0, HopSequence: 0, Name: "session", Path: "/", HostOnly: true,
		Secure: false, HTTPOnly: false, SameSite: "lax",
	}}
	stub.cookies[currentID] = []scan.CookieObservation{{
		Sequence: 0, HopSequence: 0, Name: "session", Path: "/", HostOnly: true,
		Secure: true, HTTPOnly: true, SameSite: "strict", Partitioned: true, Prefix: "__Host-",
	}}
	stub.certificates[baseID] = []certificate.Observation{{
		Sequence: 0, SourceURL: "https://example.com/", Subject: "old", DNSNames: []string{"example.com"},
		VerificationStatus: certificate.StatusVerified, ObservedAt: now,
	}}
	stub.certificates[currentID] = []certificate.Observation{{
		Sequence: 0, SourceURL: "https://example.com/", Subject: "new", DNSNames: []string{"www.example.com"},
		VerificationStatus: certificate.StatusFailed, VerificationErrorCategory: certificate.ErrorUntrustedChain,
		ObservedAt: now.Add(time.Minute),
	}}
	stub.scores[baseID] = scoring.Result{
		ModelVersion: 1, OverallScore: 90,
		CategoryScores: []scoring.CategoryScore{{Category: scoring.CookieSecurity, Score: 90}},
		Deductions: []scoring.Deduction{{
			RootIssue: "cookie.transport_attribute", Category: scoring.CookieSecurity, Points: 8,
			Severity: findings.SeverityMedium, RuleIDs: []string{"b", "a"},
		}, {
			RootIssue: "removed", Category: scoring.TransportSecurity, Points: 3, Severity: findings.SeverityLow,
		}},
	}
	stub.scores[currentID] = scoring.Result{
		ModelVersion: 2, OverallScore: 95,
		CategoryScores: []scoring.CategoryScore{{Category: scoring.CookieSecurity, Score: 95}},
		Deductions: []scoring.Deduction{{
			RootIssue: "cookie.transport_attribute", Category: scoring.CookieSecurity, Points: 3,
			Severity: findings.SeverityLow, RuleIDs: []string{"a"},
		}, {
			RootIssue: "added", Category: scoring.TLSConfiguration, Points: 3, Severity: findings.SeverityLow,
		}},
	}

	result, err := NewService(stub).Compare(context.Background(), baseID, currentID)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}
	if result.TargetPublicID != targetID.String() || !result.Availability.Score ||
		!result.Availability.Cookies || !result.Availability.Headers ||
		!result.Availability.Redirects || !result.Availability.Certificates {
		t.Fatalf("availability/identity = %#v", result)
	}
	if len(result.Findings.New) != 1 || len(result.Findings.Resolved) != 1 ||
		len(result.Findings.Changed) != 1 || len(result.Findings.Unchanged) != 1 {
		t.Fatalf("finding classifications = %#v", result.Findings)
	}
	changed := result.Findings.Changed[0]
	if changed.Base.RuleVersion != "1" || changed.Current.RuleVersion != "2" ||
		!hasField(changed.Changes, "ruleVersion") || !hasField(changed.Changes, "evidence") {
		t.Fatalf("changed finding = %#v", changed)
	}
	if result.Findings.New[0].Current.Evidence["source"] != "https://*.example.com" ||
		result.Findings.Resolved[0].Base.Evidence["source"] != "*" {
		t.Fatalf("CSP source identities false-matched: %#v", result.Findings)
	}
	if len(result.Headers) != 2 || !hasField(result.Headers[1].Changes, "values") {
		t.Fatalf("header comparisons = %#v", result.Headers)
	}
	for _, header := range result.Headers {
		if header.Base != nil && header.Base.Name == "set-cookie" && header.Base.Values[0] != "[REDACTED]" {
			t.Fatalf("Set-Cookie leaked: %#v", header)
		}
	}
	if len(result.Cookies) != 1 || !hasField(result.Cookies[0].Changes, "secure") ||
		!hasField(result.Cookies[0].Changes, "prefix") {
		t.Fatalf("cookie comparisons = %#v", result.Cookies)
	}
	if len(result.Redirects) != 1 || !hasField(result.Redirects[0].Changes, "finalUrl") ||
		!hasField(result.Redirects[0].Changes, "resolvedIp") ||
		!hasField(result.Redirects[0].Changes, "durationMs") {
		t.Fatalf("redirect comparisons = %#v", result.Redirects)
	}
	if len(result.Certificates) != 1 || !hasField(result.Certificates[0].Changes, "subject") ||
		!hasField(result.Certificates[0].Changes, "verificationStatus") {
		t.Fatalf("certificate comparisons = %#v", result.Certificates)
	}
	if result.Score == nil || result.Score.OverallDelta != 5 || result.Score.BaseModelVersion != 1 ||
		result.Score.CurrentModelVersion != 2 || len(result.Score.CategoryDeltas) != 1 ||
		len(result.Score.DeductionChanges) != 3 {
		t.Fatalf("score comparison = %#v", result.Score)
	}
}

func TestFindingIdentityFailSafeAndDuplicateDisambiguation(t *testing.T) {
	base := []findings.Finding{
		testFinding("cookie.missing_secure", "1", 1, map[string]string{"name": "a"}),
		testFinding("cookie.missing_secure", "1", 2, map[string]string{"name": "a"}),
	}
	current := []findings.Finding{
		testFinding("cookie.missing_secure", "2", 1, map[string]string{"name": "b"}),
		testFinding("cookie.missing_secure", "2", 2, map[string]string{"name": "b"}),
	}
	result := compareFindings(base, current)
	if len(result.Changed) != 2 || len(result.New) != 0 || len(result.Resolved) != 0 {
		t.Fatalf("sequence fallback classifications = %#v", result)
	}

	conflictingBase := testFinding("cookie.conflicting_scope", "1", 10, map[string]string{
		"name": "session", "source_url": "https://example.com/", "domain_scope": "host-only",
		"path_scope": "/", "scope_a": "host-only|/",
	})
	conflictingCurrent := testFinding("cookie.conflicting_scope", "1", 20, map[string]string{
		"name": "session", "source_url": "https://example.com/", "domain_scope": "example.com",
		"path_scope": "/app", "scope_a": "example.com|/app",
	})
	conflicting := compareFindings(
		[]findings.Finding{conflictingBase},
		[]findings.Finding{conflictingCurrent},
	)
	if len(conflicting.Changed) != 1 || len(conflicting.New) != 0 || len(conflicting.Resolved) != 0 {
		t.Fatalf("conflicting-scope cookie identity = %#v", conflicting)
	}

	cookies := compareCookies(
		[]scan.CookieObservation{
			{Sequence: 2, HopSequence: 0, Name: "same", Path: "/", HostOnly: true},
			{Sequence: 1, HopSequence: 0, Name: "same", Path: "/", HostOnly: true},
		},
		[]scan.CookieObservation{
			{Sequence: 4, HopSequence: 0, Name: "same", Path: "/", HostOnly: true, Secure: true},
			{Sequence: 3, HopSequence: 0, Name: "same", Path: "/", HostOnly: true},
		},
	)
	if len(cookies) != 2 || cookies[0].Base.Sequence != 1 || cookies[0].Current.Sequence != 3 {
		t.Fatalf("duplicate cookie ordering = %#v", cookies)
	}
}

func TestCompareUnavailableSnapshotsAndEmptyCertificates(t *testing.T) {
	baseID, currentID, targetID := uuid.New(), uuid.New(), uuid.New()
	stub := completeLoader(baseID, currentID, targetID)
	delete(stub.scores, baseID)
	stub.cookies[baseID] = []scan.CookieObservation{{Name: "must-not-be-used"}}

	result, err := NewService(stub).Compare(context.Background(), baseID, currentID)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}
	if result.Availability.Score || result.Score != nil || result.Availability.Cookies || result.Cookies != nil {
		t.Fatalf("snapshot availability = %#v", result)
	}
	if !result.Availability.Certificates || result.Certificates == nil || len(result.Certificates) != 0 {
		t.Fatalf("empty certificates should be available: %#v", result)
	}
}

func TestCompareRejectsInvalidSameUnknownCrossTargetAndIncomplete(t *testing.T) {
	baseID, currentID, targetID := uuid.New(), uuid.New(), uuid.New()
	tests := []struct {
		name    string
		service *Service
		base    uuid.UUID
		current uuid.UUID
		want    error
	}{
		{"nil loader", NewService(nil), baseID, currentID, ErrInvalid},
		{"nil UUID", NewService(completeLoader(baseID, currentID, targetID)), uuid.Nil, currentID, ErrInvalid},
		{"same", NewService(completeLoader(baseID, currentID, targetID)), baseID, baseID, ErrSameScan},
		{"unknown", NewService(completeLoader(baseID, currentID, targetID)), uuid.New(), currentID, ErrNotFound},
	}
	cross := completeLoader(baseID, currentID, targetID)
	item := cross.scans[currentID]
	item.TargetPublicID = uuid.New()
	cross.scans[currentID] = item
	tests = append(tests, struct {
		name    string
		service *Service
		base    uuid.UUID
		current uuid.UUID
		want    error
	}{"cross target", NewService(cross), baseID, currentID, ErrTargetMismatch})
	incomplete := completeLoader(baseID, currentID, targetID)
	item = incomplete.scans[currentID]
	item.Status = scan.StatusRunning
	incomplete.scans[currentID] = item
	tests = append(tests, struct {
		name    string
		service *Service
		base    uuid.UUID
		current uuid.UUID
		want    error
	}{"incomplete", NewService(incomplete), baseID, currentID, ErrIncomplete})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := test.service.Compare(context.Background(), test.base, test.current)
			if !errors.Is(err, test.want) {
				t.Fatalf("Compare() error = %v, want %v", err, test.want)
			}
		})
	}
}

func completeLoader(baseID, currentID, targetID uuid.UUID) loaderStub {
	completed := time.Now().UTC()
	result := loaderStub{
		scans: map[uuid.UUID]scan.Scan{
			baseID:    {PublicID: baseID, TargetPublicID: targetID, Status: scan.StatusCompleted, CompletedAt: &completed},
			currentID: {PublicID: currentID, TargetPublicID: targetID, Status: scan.StatusCompleted, CompletedAt: &completed},
		},
		findings:     map[uuid.UUID][]findings.Finding{baseID: {}, currentID: {}},
		transactions: map[uuid.UUID][]scan.HTTPTransaction{baseID: {}, currentID: {}},
		scores: map[uuid.UUID]scoring.Result{
			baseID:    {ModelVersion: 1, OverallScore: 100},
			currentID: {ModelVersion: 1, OverallScore: 100},
		},
		cookies:      map[uuid.UUID][]scan.CookieObservation{baseID: {}, currentID: {}},
		certificates: map[uuid.UUID][]certificate.Observation{baseID: {}, currentID: {}},
	}
	return result
}

func testFinding(ruleID, version string, sequence int, evidence map[string]string) findings.Finding {
	return findings.Finding{
		PublicID: uuid.New(), Sequence: sequence, RuleID: ruleID, RuleVersion: version,
		Title: "Title", Category: "test", Severity: findings.SeverityLow,
		Confidence: findings.ConfidenceHigh, AffectedURL: "https://example.com/",
		Evidence: evidence, Explanation: "Explanation", Impact: "Impact", Remediation: "Remediation",
		References: []string{"https://example.com/b", "https://example.com/a"},
		CreatedAt:  time.Date(2026, 7, 28, 0, 0, 0, 0, time.UTC),
	}
}

func hasField(changes []FieldChange, field string) bool {
	for _, change := range changes {
		if change.Field == field {
			return true
		}
	}
	return false
}
