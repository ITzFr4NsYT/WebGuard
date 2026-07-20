package scan

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/database"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/rules"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

func TestScanRepositoryIntegration(t *testing.T) {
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

	for _, table := range []string{"scans", "http_transactions", "findings"} {
		var name pgtype.Text
		if err := pool.QueryRow(ctx, "SELECT to_regclass($1)::text", "public."+table).Scan(&name); err != nil {
			t.Fatalf("inspect %s migration: %v", table, err)
		}
		if !name.Valid {
			t.Fatalf("%s table is absent after migration", table)
		}
	}

	targetRepository := target.NewRepository(pool)
	targetItem, err := targetRepository.Create(ctx, target.CreateParams{
		DisplayName:            "Phase 8 scan test " + uuid.NewString(),
		OriginalURL:            "https://example.com/start",
		NormalisedURL:          "https://example.com/start",
		Hostname:               "example.com",
		Environment:            "test",
		AuthorisationConfirmed: true,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_ = targetRepository.DeleteByPublicID(cleanupCtx, targetItem.PublicID)
	})

	repository := NewRepository(pool)
	created, err := repository.Create(ctx, targetItem)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.ID <= 0 || created.PublicID == uuid.Nil || created.TargetPublicID != targetItem.PublicID ||
		created.Status != StatusRunning || created.ScannerVersion != ScannerVersion {
		t.Fatalf("created scan = %#v", created)
	}

	finalURL := "https://other.example/final"
	address := netip.MustParseAddr("203.0.113.30")
	registry, err := rules.NewRegistry(rules.ProductionRules()...)
	if err != nil {
		t.Fatalf("create production rule registry: %v", err)
	}
	executor, err := rules.NewExecutor(registry)
	if err != nil {
		t.Fatalf("create production rule executor: %v", err)
	}
	productionFindings, err := executor.Execute(ctx, rules.EvaluationContext{
		InitialURL: targetItem.NormalisedURL,
		FinalURL:   finalURL,
		Transactions: []rules.Transaction{{
			Sequence: 0, RequestURL: finalURL, Method: http.MethodGet,
			ResponseStatus: http.StatusFound, ResponseHeaders: http.Header{},
			TLSUsed: true,
		}},
	})
	if err != nil || len(productionFindings) < 2 {
		t.Fatalf("execute production rules: findings=%d error=%v", len(productionFindings), err)
	}
	outcome := Outcome{
		Status:          StatusFailed,
		FinalURL:        finalURL,
		FinalHTTPStatus: http.StatusFound,
		ResolvedIP:      address,
		ErrorCode:       "REDIRECT_DESTINATION_BLOCKED",
		ErrorMessage:    "redirect destination is not permitted",
		Transactions: []HTTPTransaction{
			{
				Sequence:          0,
				RequestURL:        targetItem.NormalisedURL,
				Method:            http.MethodGet,
				ResolvedIP:        address,
				ResponseStatus:    http.StatusFound,
				ResponseHeaders:   http.Header{"Set-Cookie": {"[REDACTED]"}, "X-Value": {"<script>alert(1)</script>"}},
				ResponseTimestamp: time.Now().UTC(),
				RedirectLocation:  finalURL,
				Duration:          1750 * time.Microsecond,
				TLSUsed:           true,
				CrossHost:         true,
			},
		},
		Findings: productionFindings,
	}
	if err := repository.Finish(ctx, created.ID, outcome); err != nil {
		t.Fatalf("Finish() error = %v", err)
	}

	retrieved, err := repository.GetByPublicID(ctx, created.PublicID)
	if err != nil {
		t.Fatalf("GetByPublicID() error = %v", err)
	}
	if retrieved.Status != StatusFailed || retrieved.TargetPublicID != targetItem.PublicID ||
		retrieved.FinalURL == nil || *retrieved.FinalURL != finalURL ||
		retrieved.FinalHTTPStatus == nil || *retrieved.FinalHTTPStatus != http.StatusFound ||
		retrieved.ResolvedIP != address || retrieved.ErrorCode == nil || *retrieved.ErrorCode != outcome.ErrorCode ||
		retrieved.CompletedAt == nil {
		t.Fatalf("retrieved scan = %#v", retrieved)
	}

	scans, err := repository.ListByTargetPublicID(ctx, targetItem.PublicID)
	if err != nil {
		t.Fatalf("ListByTargetPublicID() error = %v", err)
	}
	if len(scans) != 1 || scans[0].PublicID != created.PublicID {
		t.Fatalf("listed scans = %#v", scans)
	}
	transactions, err := repository.ListTransactions(ctx, created.PublicID)
	if err != nil {
		t.Fatalf("ListTransactions() error = %v", err)
	}
	if len(transactions) != 1 {
		t.Fatalf("transactions = %#v", transactions)
	}
	transaction := transactions[0]
	if transaction.Sequence != 0 || transaction.ResolvedIP != address ||
		transaction.ResponseHeaders.Get("Set-Cookie") != "[REDACTED]" ||
		transaction.ResponseHeaders.Get("X-Value") != "<script>alert(1)</script>" ||
		transaction.Duration != time.Millisecond || !transaction.TLSUsed || !transaction.CrossHost {
		t.Fatalf("transaction = %#v", transaction)
	}
	storedFindings, err := repository.ListFindings(ctx, created.PublicID)
	if err != nil {
		t.Fatalf("ListFindings() error = %v", err)
	}
	if len(storedFindings) != len(productionFindings) {
		t.Fatalf("stored findings = %d, want %d", len(storedFindings), len(productionFindings))
	}
	for index, stored := range storedFindings {
		expected := productionFindings[index]
		if stored.PublicID == uuid.Nil || stored.ScanID != created.ID || stored.Sequence != index ||
			stored.RuleID != expected.RuleID || stored.RuleVersion != expected.RuleVersion ||
			stored.AffectedURL != finalURL || stored.CreatedAt.IsZero() {
			t.Fatalf("stored finding %d = %#v, want %#v", index, stored, expected)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE findings SET title = 'changed' WHERE scan_id = $1`, created.ID); err == nil {
		t.Fatal("historical finding was mutable")
	}
	if _, err := pool.Exec(
		ctx,
		`INSERT INTO findings (
			scan_id, sequence, rule_id, rule_version, title, category, severity, confidence,
			affected_url, evidence, explanation, impact, remediation, reference_urls
		)
		SELECT scan_id, sequence + 100, rule_id, rule_version, title || ' invalid', category,
			'urgent', confidence, affected_url, evidence, explanation, impact, remediation,
			reference_urls
		FROM findings WHERE scan_id = $1`,
		created.ID,
	); err == nil {
		t.Fatal("database accepted an invalid finding severity")
	}

	t.Run("rejects invalid and unknown inputs", func(t *testing.T) {
		unauthorised := targetItem
		unauthorised.AuthorisationConfirmed = false
		if _, err := repository.Create(ctx, unauthorised); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Create(unauthorised) error = %v, want ErrInvalid", err)
		}
		if err := repository.Finish(ctx, 0, outcome); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Finish(0) error = %v, want ErrInvalid", err)
		}
		nonterminal := outcome
		nonterminal.Status = StatusRunning
		if err := repository.Finish(ctx, created.ID, nonterminal); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Finish(nonterminal) error = %v, want ErrInvalid", err)
		}
		if _, err := repository.GetByPublicID(ctx, uuid.Nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("GetByPublicID(nil) error = %v, want ErrInvalid", err)
		}
		if _, err := repository.GetByPublicID(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetByPublicID(unknown) error = %v, want ErrNotFound", err)
		}
		if _, err := repository.ListByTargetPublicID(ctx, uuid.Nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ListByTargetPublicID(nil) error = %v, want ErrInvalid", err)
		}
		if _, err := repository.ListTransactions(ctx, uuid.Nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ListTransactions(nil) error = %v, want ErrInvalid", err)
		}
		if _, err := repository.ListFindings(ctx, uuid.Nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ListFindings(nil) error = %v, want ErrInvalid", err)
		}
		if _, err := repository.ListFindings(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ListFindings(unknown) error = %v, want ErrNotFound", err)
		}
	})

	t.Run("rolls back transactions when completion fails", func(t *testing.T) {
		pending, err := repository.Create(ctx, targetItem)
		if err != nil {
			t.Fatalf("create pending scan: %v", err)
		}
		badOutcome := Outcome{
			Status: StatusCompleted,
			Transactions: []HTTPTransaction{
				{
					Sequence: 0, RequestURL: targetItem.NormalisedURL, Method: http.MethodGet,
					ResponseStatus: http.StatusOK, ResponseHeaders: http.Header{},
					ResponseTimestamp: time.Now().UTC(),
				},
				{
					Sequence: 0, RequestURL: targetItem.NormalisedURL, Method: http.MethodGet,
					ResponseStatus: http.StatusOK, ResponseHeaders: http.Header{},
					ResponseTimestamp: time.Now().UTC(),
				},
			},
		}
		if err := repository.Finish(ctx, pending.ID, badOutcome); err == nil {
			t.Fatal("Finish() accepted duplicate transaction sequences")
		}
		stillRunning, err := repository.GetByPublicID(ctx, pending.PublicID)
		if err != nil {
			t.Fatalf("retrieve pending scan: %v", err)
		}
		if stillRunning.Status != StatusRunning || stillRunning.CompletedAt != nil {
			t.Fatalf("failed completion changed scan = %#v", stillRunning)
		}
		persisted, err := repository.ListTransactions(ctx, pending.PublicID)
		if err != nil {
			t.Fatalf("list rolled-back transactions: %v", err)
		}
		if len(persisted) != 0 {
			t.Fatalf("transactions were not rolled back: %#v", persisted)
		}
	})

	t.Run("rolls back findings and terminal state atomically", func(t *testing.T) {
		pending, err := repository.Create(ctx, targetItem)
		if err != nil {
			t.Fatalf("create pending scan: %v", err)
		}
		duplicate := productionFindings[0]
		duplicate.Sequence = 0
		badOutcome := Outcome{
			Status: StatusCompleted,
			Transactions: []HTTPTransaction{{
				Sequence: 0, RequestURL: targetItem.NormalisedURL, Method: http.MethodGet,
				ResponseStatus: http.StatusOK, ResponseHeaders: http.Header{},
				ResponseTimestamp: time.Now().UTC(),
			}},
			Findings: []findings.Finding{duplicate, duplicate},
		}
		if err := repository.Finish(ctx, pending.ID, badOutcome); err == nil {
			t.Fatal("Finish() accepted duplicate findings")
		}
		stillRunning, err := repository.GetByPublicID(ctx, pending.PublicID)
		if err != nil {
			t.Fatalf("retrieve pending scan: %v", err)
		}
		var transactionCount, findingCount int
		if err := pool.QueryRow(
			ctx,
			`SELECT
				(SELECT count(*) FROM http_transactions WHERE scan_id = $1),
				(SELECT count(*) FROM findings WHERE scan_id = $1)`,
			pending.ID,
		).Scan(&transactionCount, &findingCount); err != nil {
			t.Fatalf("count rolled-back rows: %v", err)
		}
		if stillRunning.Status != StatusRunning || stillRunning.CompletedAt != nil ||
			transactionCount != 0 || findingCount != 0 {
			t.Fatalf(
				"atomic rollback failed: scan=%#v transactions=%d findings=%d",
				stillRunning,
				transactionCount,
				findingCount,
			)
		}
	})

	t.Run("cascades findings with their target", func(t *testing.T) {
		if err := targetRepository.DeleteByPublicID(ctx, targetItem.PublicID); err != nil {
			t.Fatalf("delete target: %v", err)
		}
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE scan_id = $1`, created.ID).Scan(&count); err != nil {
			t.Fatalf("count cascaded findings: %v", err)
		}
		if count != 0 {
			t.Fatalf("findings remaining after target cascade = %d", count)
		}
	})
}
