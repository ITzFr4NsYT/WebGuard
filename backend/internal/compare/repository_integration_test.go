package compare

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/database"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

func TestComparisonRepositoryIntegration(t *testing.T) {
	databaseURL := os.Getenv("WEBGUARD_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("WEBGUARD_TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := database.Migrate(ctx, databaseURL, database.MigrateUp); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer pool.Close()

	targetRepository := target.NewRepository(pool)
	scanRepository := scan.NewRepository(pool)
	targetItem := createComparisonTarget(t, ctx, targetRepository, "same")
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_ = targetRepository.DeleteByPublicID(cleanupCtx, targetItem.PublicID)
	})

	baseFindingSet := []findings.Finding{
		comparisonFinding(t, "headers.shared", "1.0.0", findings.SeverityLow, "shared"),
		comparisonFinding(t, "headers.changed", "1.0.0", findings.SeverityMedium, "base"),
		comparisonFinding(t, "headers.resolved", "1.0.0", findings.SeverityLow, "resolved"),
	}
	currentFindingSet := []findings.Finding{
		comparisonFinding(t, "headers.shared", "1.0.0", findings.SeverityLow, "shared"),
		comparisonFinding(t, "headers.changed", "2.0.0", findings.SeverityHigh, "current"),
		comparisonFinding(t, "headers.new", "1.0.0", findings.SeverityLow, "new"),
	}
	base := persistComparisonScan(
		t, ctx, scanRepository, targetItem, "https://example.com/base-final", http.StatusOK,
		baseFindingSet,
		[]scan.HTTPTransaction{
			comparisonTransaction(0, "https://example.com/start", http.StatusFound, "/base-final", "base", false),
			comparisonTransaction(1, "https://example.com/base-final", http.StatusOK, "", "final", false),
		},
		scan.CookieObservation{
			Sequence: 0, HopSequence: 0, Name: "session", Path: "/", HostOnly: true,
			Secure: false, HTTPOnly: false, SameSite: "lax",
		},
		comparisonCertificate("base", time.Date(2026, 7, 28, 0, 0, 0, 0, time.UTC)),
	)
	current := persistComparisonScan(
		t, ctx, scanRepository, targetItem, "https://example.com/current-final", http.StatusNoContent,
		currentFindingSet,
		[]scan.HTTPTransaction{
			comparisonTransaction(0, "https://example.com/start", http.StatusMovedPermanently, "/current-final", "current", true),
			comparisonTransaction(1, "https://example.com/current-final", http.StatusNoContent, "", "final", true),
		},
		scan.CookieObservation{
			Sequence: 0, HopSequence: 0, Name: "session", Path: "/", HostOnly: true,
			Secure: true, HTTPOnly: true, SameSite: "strict", Partitioned: true, Prefix: "__Host-",
		},
		comparisonCertificate("current", time.Date(2026, 7, 28, 1, 0, 0, 0, time.UTC)),
	)

	beforeBase := loadPersistedComparisonState(t, ctx, scanRepository, base.PublicID)
	beforeCurrent := loadPersistedComparisonState(t, ctx, scanRepository, current.PublicID)
	result, err := NewService(scanRepository).Compare(ctx, base.PublicID, current.PublicID)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}

	if result.TargetPublicID != targetItem.PublicID.String() ||
		len(result.Findings.New) != 1 || len(result.Findings.Resolved) != 1 ||
		len(result.Findings.Changed) != 1 || len(result.Findings.Unchanged) != 1 {
		t.Fatalf("finding comparison = %#v", result.Findings)
	}
	if result.Findings.Changed[0].Base.RuleVersion != "1.0.0" ||
		result.Findings.Changed[0].Current.RuleVersion != "2.0.0" ||
		!integrationHasChange(result.Findings.Changed[0].Changes, "ruleVersion") {
		t.Fatalf("rule-version comparison = %#v", result.Findings.Changed[0])
	}
	if result.Score == nil || !result.Availability.Score ||
		result.Score.BaseOverall != scoring.Calculate(baseFindingSet).OverallScore ||
		result.Score.CurrentOverall != scoring.Calculate(currentFindingSet).OverallScore ||
		result.Score.OverallDelta != -7 {
		t.Fatalf("score comparison = %#v", result.Score)
	}
	if !integrationHeaderChanged(result.Headers, "x-phase") ||
		!integrationHeaderRedacted(result.Headers, "set-cookie") {
		t.Fatalf("header comparison = %#v", result.Headers)
	}
	if !result.Availability.Cookies || len(result.Cookies) != 1 ||
		!integrationHasChange(result.Cookies[0].Changes, "secure") ||
		!integrationHasChange(result.Cookies[0].Changes, "sameSite") {
		t.Fatalf("cookie comparison = %#v", result.Cookies)
	}
	if len(result.Redirects) != 2 ||
		!integrationHasChange(result.Redirects[0].Changes, "finalUrl") ||
		!integrationHasChange(result.Redirects[0].Changes, "responseStatus") ||
		!integrationHasChange(result.Redirects[0].Changes, "crossHost") {
		t.Fatalf("redirect comparison = %#v", result.Redirects)
	}
	if len(result.Certificates) != 1 ||
		!integrationHasChange(result.Certificates[0].Changes, "subject") ||
		!integrationHasChange(result.Certificates[0].Changes, "serialNumber") {
		t.Fatalf("certificate comparison = %#v", result.Certificates)
	}

	afterBase := loadPersistedComparisonState(t, ctx, scanRepository, base.PublicID)
	afterCurrent := loadPersistedComparisonState(t, ctx, scanRepository, current.PublicID)
	if !reflect.DeepEqual(beforeBase, afterBase) || !reflect.DeepEqual(beforeCurrent, afterCurrent) {
		t.Fatal("comparison mutated persisted scan history")
	}

	t.Run("rejects scans from different targets", func(t *testing.T) {
		otherTarget := createComparisonTarget(t, ctx, targetRepository, "other")
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cleanupCancel()
			_ = targetRepository.DeleteByPublicID(cleanupCtx, otherTarget.PublicID)
		})
		other := persistComparisonScan(
			t, ctx, scanRepository, otherTarget, "https://other.example/final", http.StatusOK,
			nil, nil, scan.CookieObservation{}, certificate.Observation{},
		)
		if _, err := NewService(scanRepository).Compare(ctx, base.PublicID, other.PublicID); !errors.Is(err, ErrTargetMismatch) {
			t.Fatalf("cross-target Compare() error = %v, want ErrTargetMismatch", err)
		}
	})
}

func createComparisonTarget(
	t *testing.T,
	ctx context.Context,
	repository *target.Repository,
	label string,
) target.Target {
	t.Helper()
	hostname := label + "-" + uuid.NewString() + ".example.com"
	item, err := repository.Create(ctx, target.CreateParams{
		DisplayName:            "Phase 16 comparison " + label,
		OriginalURL:            "https://" + hostname + "/start",
		NormalisedURL:          "https://" + hostname + "/start",
		Hostname:               hostname,
		Environment:            "test",
		AuthorisationConfirmed: true,
	})
	if err != nil {
		t.Fatalf("create %s target: %v", label, err)
	}
	return item
}

func persistComparisonScan(
	t *testing.T,
	ctx context.Context,
	repository *scan.Repository,
	targetItem target.Target,
	finalURL string,
	finalStatus int,
	findingSet []findings.Finding,
	transactions []scan.HTTPTransaction,
	cookie scan.CookieObservation,
	certificateObservation certificate.Observation,
) scan.Scan {
	t.Helper()
	created, err := repository.Create(ctx, targetItem)
	if err != nil {
		t.Fatalf("create comparison scan: %v", err)
	}
	for index := range findingSet {
		findingSet[index].Sequence = index
	}
	score := scoring.Calculate(findingSet)
	cookies := []scan.CookieObservation{}
	if cookie.Name != "" {
		cookies = append(cookies, cookie)
	}
	certificates := []certificate.Observation{}
	if certificateObservation.SourceURL != "" {
		certificates = append(certificates, certificateObservation)
	}
	if err := repository.Finish(ctx, created.ID, scan.Outcome{
		Status: scan.StatusCompleted, FinalURL: finalURL, FinalHTTPStatus: finalStatus,
		ResolvedIP: netip.MustParseAddr("203.0.113.40"), Transactions: transactions,
		Findings: findingSet, Score: &score, Cookies: cookies, Certificates: certificates,
	}); err != nil {
		t.Fatalf("finish comparison scan: %v", err)
	}
	return created
}

func comparisonFinding(
	t *testing.T,
	ruleID, version string,
	severity findings.Severity,
	observation string,
) findings.Finding {
	t.Helper()
	result, err := findings.New(ruleID, version, findings.Draft{
		Title: "Phase 16 " + ruleID, Category: "headers", Severity: severity,
		Confidence: findings.ConfidenceHigh, AffectedURL: "https://example.com/final",
		Evidence:    map[string]string{"observation": observation},
		Explanation: "Deterministic integration explanation.",
		Impact:      "Deterministic integration impact.",
		Remediation: "Deterministic integration remediation.",
		References:  []string{"https://example.com/reference"},
	})
	if err != nil {
		t.Fatalf("create finding %s: %v", ruleID, err)
	}
	return result
}

func comparisonTransaction(
	sequence int,
	requestURL string,
	status int,
	location, phase string,
	crossHost bool,
) scan.HTTPTransaction {
	return scan.HTTPTransaction{
		Sequence: sequence, RequestURL: requestURL, Method: http.MethodGet,
		ResolvedIP: netip.MustParseAddr("203.0.113.40"), ResponseStatus: status,
		ResponseHeaders:   http.Header{"X-Phase": {phase}, "Set-Cookie": {"[REDACTED]"}},
		ResponseTimestamp: time.Date(2026, 7, 28, sequence, 0, 0, 0, time.UTC),
		RedirectLocation:  location, Duration: time.Duration(sequence+1) * time.Millisecond,
		TLSUsed: true, CrossHost: crossHost, HTTPSDowngrade: crossHost,
	}
}

func comparisonCertificate(label string, observedAt time.Time) certificate.Observation {
	return certificate.Observation{
		Sequence: 0, SourceURL: "https://example.com/final",
		Subject: "CN=" + label, Issuer: "CN=integration-ca", SerialNumber: label,
		NotBefore: observedAt.Add(-time.Hour), NotAfter: observedAt.Add(24 * time.Hour),
		DNSNames: []string{"example.com"}, SignatureAlgorithm: "SHA256-RSA",
		PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, HostnameVerified: true,
		ChainVerified: true, VerificationStatus: certificate.StatusVerified, ObservedAt: observedAt,
	}
}

type persistedComparisonState struct {
	scan         scan.Scan
	findings     []findings.Finding
	transactions []scan.HTTPTransaction
	score        scoring.Result
	cookies      []scan.CookieObservation
	certificates []certificate.Observation
}

func loadPersistedComparisonState(
	t *testing.T,
	ctx context.Context,
	repository *scan.Repository,
	id uuid.UUID,
) persistedComparisonState {
	t.Helper()
	var result persistedComparisonState
	var err error
	if result.scan, err = repository.GetByPublicID(ctx, id); err != nil {
		t.Fatalf("load scan state: %v", err)
	}
	if result.findings, err = repository.ListFindings(ctx, id); err != nil {
		t.Fatalf("load finding state: %v", err)
	}
	if result.transactions, err = repository.ListTransactions(ctx, id); err != nil {
		t.Fatalf("load transaction state: %v", err)
	}
	if result.score, err = repository.GetScoreSnapshot(ctx, id); err != nil {
		t.Fatalf("load score state: %v", err)
	}
	if result.cookies, err = repository.ListCookieObservations(ctx, id); err != nil {
		t.Fatalf("load cookie state: %v", err)
	}
	if result.certificates, err = repository.ListCertificateObservations(ctx, id); err != nil {
		t.Fatalf("load certificate state: %v", err)
	}
	return result
}

func integrationHasChange(changes []FieldChange, field string) bool {
	for _, change := range changes {
		if change.Field == field {
			return true
		}
	}
	return false
}

func integrationHeaderChanged(headers []HeaderComparison, name string) bool {
	for _, header := range headers {
		if header.Base != nil && header.Current != nil && header.Base.Name == name &&
			integrationHasChange(header.Changes, "values") {
			return true
		}
	}
	return false
}

func integrationHeaderRedacted(headers []HeaderComparison, name string) bool {
	for _, header := range headers {
		if header.Base != nil && header.Current != nil && header.Base.Name == name &&
			len(header.Base.Values) == 1 && header.Base.Values[0] == "[REDACTED]" &&
			len(header.Current.Values) == 1 && header.Current.Values[0] == "[REDACTED]" {
			return true
		}
	}
	return false
}
