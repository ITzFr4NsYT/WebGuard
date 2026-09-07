package reports

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

type scanStub struct {
	item         scan.Scan
	transactions []scan.HTTPTransaction
	findings     []findings.Finding
	score        scoring.Result
	cookies      []scan.CookieObservation
	certificates []certificate.Observation
}

func (stub scanStub) GetByPublicID(context.Context, uuid.UUID) (scan.Scan, error) {
	return stub.item, nil
}
func (stub scanStub) ListTransactions(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error) {
	return stub.transactions, nil
}
func (stub scanStub) ListFindings(context.Context, uuid.UUID) ([]findings.Finding, error) {
	return stub.findings, nil
}
func (stub scanStub) GetScoreSnapshot(context.Context, uuid.UUID) (scoring.Result, error) {
	return stub.score, nil
}
func (stub scanStub) ListCookieObservations(context.Context, uuid.UUID) ([]scan.CookieObservation, error) {
	return stub.cookies, nil
}
func (stub scanStub) ListCertificateObservations(context.Context, uuid.UUID) ([]certificate.Observation, error) {
	return stub.certificates, nil
}

type targetStub struct{ item target.Target }

func (stub targetStub) GetByPublicID(context.Context, uuid.UUID) (target.Target, error) {
	return stub.item, nil
}

func testService() (*Service, uuid.UUID) {
	scanID := uuid.MustParse("71dfd0d0-aec9-4aa5-82a7-a5cc522cad72")
	targetID := uuid.MustParse("856408a9-ea8a-4f41-a972-81a2528f2fdd")
	completed := time.Date(2026, 7, 20, 0, 0, 1, 0, time.UTC)
	service := NewService(scanStub{
		item: scan.Scan{
			PublicID: scanID, TargetPublicID: targetID, Status: scan.StatusCompleted,
			InitialURL: "https://example.test", ScannerVersion: "0.1",
			StartedAt: completed.Add(-time.Second), CompletedAt: &completed, CreatedAt: completed.Add(-time.Second),
		},
		transactions: []scan.HTTPTransaction{{
			Sequence: 0, RequestURL: "https://example.test", Method: http.MethodGet,
			ResponseStatus: 200, ResponseHeaders: http.Header{
				"Set-Cookie":  {"session=COOKIE_SECRET_SENTINEL"},
				"Server":      {"<script>alert(1)</script>"},
				"X-Safe-Test": {"present"},
			},
			ResponseTimestamp: completed, TLSUsed: true,
		}},
		findings: []findings.Finding{{
			Sequence: 0, RuleID: "test.rule", RuleVersion: "1.0.0",
			Title: "=HYPERLINK(\"https://attacker.test\")", Category: "headers",
			Severity: findings.SeverityMedium, Confidence: findings.ConfidenceHigh,
			AffectedURL: "https://example.test/<script>alert(1)</script>",
			Evidence:    map[string]string{"payload": "<img src=x onerror=alert(1)>"},
			Explanation: "+formula", Impact: "@formula", Remediation: "-formula",
			References: []string{"https://reference.test"},
		}},
		score: scoring.Result{
			ModelVersion: 1, OverallScore: 92,
			CategoryScores: []scoring.CategoryScore{{Category: scoring.BrowserProtections, Score: 92}},
		},
		cookies: []scan.CookieObservation{{Sequence: 0, Name: "session", Secure: true, HTTPOnly: true}},
	}, targetStub{item: target.Target{
		PublicID: targetID, DisplayName: "<script>target</script>", NormalisedURL: "https://example.test",
		Hostname: "example.test", Environment: "test", AuthorisationConfirmed: true,
	}})
	return service, scanID
}

func TestJSONPreservesEvidenceAndRedactsSensitiveHeaders(t *testing.T) {
	service, scanID := testService()
	output, err := service.JSON(context.Background(), scanID)
	if err != nil {
		t.Fatalf("JSON() error = %v", err)
	}
	var document Document
	if err := json.Unmarshal(output, &document); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if got := document.Findings[0].Evidence["payload"]; got != "<img src=x onerror=alert(1)>" {
		t.Fatalf("evidence payload = %q", got)
	}
	if got := document.Transactions[0].ResponseHeaders["Set-Cookie"]; len(got) != 1 || got[0] != "[REDACTED]" {
		t.Fatalf("Set-Cookie export = %#v", got)
	}
	if strings.Contains(string(output), "COOKIE_SECRET_SENTINEL") {
		t.Fatal("JSON contained a cookie value")
	}
}

func TestCSVNeutralisesFormulaLikeCells(t *testing.T) {
	service, scanID := testService()
	output, err := service.CSV(context.Background(), scanID)
	if err != nil {
		t.Fatalf("CSV() error = %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(string(output))).ReadAll()
	if err != nil {
		t.Fatalf("decode CSV: %v", err)
	}
	for _, column := range []int{5, 11, 12} {
		if !strings.HasPrefix(records[1][column], "'") {
			t.Errorf("column %d was not neutralised: %q", column, records[1][column])
		}
	}
}

func TestHTMLEncodesTargetControlledValues(t *testing.T) {
	service, scanID := testService()
	output, err := service.HTML(context.Background(), scanID)
	if err != nil {
		t.Fatalf("HTML() error = %v", err)
	}
	text := string(output)
	for _, unsafe := range []string{"<script>target</script>", "<img src=x onerror=alert(1)>", "COOKIE_SECRET_SENTINEL"} {
		if strings.Contains(text, unsafe) {
			t.Errorf("HTML contained unsafe value %q", unsafe)
		}
	}
	if !strings.Contains(text, "&lt;script&gt;target&lt;/script&gt;") {
		t.Fatal("HTML did not contain encoded target name")
	}
}

func TestBuildRejectsIncompleteScan(t *testing.T) {
	service, scanID := testService()
	service.scans = scanStub{item: scan.Scan{PublicID: scanID, Status: scan.StatusRunning}}
	if _, err := service.Build(context.Background(), scanID); err != ErrIncomplete {
		t.Fatalf("Build() error = %v, want ErrIncomplete", err)
	}
}
