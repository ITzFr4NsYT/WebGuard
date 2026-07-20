package scan

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/rules"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/redirects"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

type targetStoreFunc func(context.Context, uuid.UUID) (target.Target, error)

func (function targetStoreFunc) GetByPublicID(ctx context.Context, id uuid.UUID) (target.Target, error) {
	return function(ctx, id)
}

type followerFunc func(context.Context, string, string) (redirects.Chain, error)

func (function followerFunc) Follow(ctx context.Context, method, rawURL string) (redirects.Chain, error) {
	return function(ctx, method, rawURL)
}

type ruleExecutorFunc func(context.Context, rules.EvaluationContext) ([]findings.Finding, error)

func (function ruleExecutorFunc) Execute(
	ctx context.Context,
	input rules.EvaluationContext,
) ([]findings.Finding, error) {
	return function(ctx, input)
}

type scanSampleRule struct{}

func (scanSampleRule) Metadata() rules.Metadata {
	return rules.Metadata{
		ID: "test.sample", Version: "1.0.0", Title: "Test sample rule", Category: "test",
		DefaultSeverity: findings.SeverityMedium,
		Description:     "Produces a sample finding for scan service tests.",
		Remediation:     "No production remediation is required.",
		References:      []string{"https://example.com/rule"},
		Enabled:         true,
	}
}

func (scanSampleRule) Evaluate(_ context.Context, input rules.EvaluationContext) ([]findings.Draft, error) {
	transaction := input.Transactions[0]
	return []findings.Draft{{
		Title: "Sample finding", Category: "sample", Severity: findings.SeverityMedium,
		Confidence: findings.ConfidenceHigh, AffectedURL: transaction.RequestURL,
		Evidence: map[string]string{
			"observation": transaction.ResponseHeaders["Cookie"][0],
			"status":      http.StatusText(transaction.ResponseStatus),
		},
		Explanation: "The sample rule observed a response.",
		Impact:      "This finding exists only in tests.",
		Remediation: "No production remediation is required.",
		References:  []string{"https://example.com/reference?tracking=removed"},
	}}, nil
}

type scanStoreStub struct {
	create func(context.Context, target.Target) (Scan, error)
	finish func(context.Context, int64, Outcome) error
	get    func(context.Context, uuid.UUID) (Scan, error)
}

func (stub scanStoreStub) Create(ctx context.Context, item target.Target) (Scan, error) {
	return stub.create(ctx, item)
}

func (stub scanStoreStub) Finish(ctx context.Context, id int64, outcome Outcome) error {
	return stub.finish(ctx, id, outcome)
}

func (stub scanStoreStub) GetByPublicID(ctx context.Context, id uuid.UUID) (Scan, error) {
	return stub.get(ctx, id)
}

func TestNewServiceRejectsInvalidDependencies(t *testing.T) {
	validTargetStore := targetStoreFunc(func(context.Context, uuid.UUID) (target.Target, error) {
		return target.Target{}, nil
	})
	validScanStore := defaultScanStoreStub()
	validFollower := followerFunc(func(context.Context, string, string) (redirects.Chain, error) {
		return redirects.Chain{}, nil
	})
	validRules := emptyRuleExecutor()

	tests := []struct {
		name       string
		targets    targetStore
		scans      scanStore
		follower   redirectFollower
		rules      ruleExecutor
		timeout    time.Duration
		concurrent int
	}{
		{"nil target store", nil, validScanStore, validFollower, validRules, time.Second, 1},
		{"nil scan store", validTargetStore, nil, validFollower, validRules, time.Second, 1},
		{"nil follower", validTargetStore, validScanStore, nil, validRules, time.Second, 1},
		{"nil rules", validTargetStore, validScanStore, validFollower, nil, time.Second, 1},
		{"zero timeout", validTargetStore, validScanStore, validFollower, validRules, 0, 1},
		{"zero capacity", validTargetStore, validScanStore, validFollower, validRules, time.Second, 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewService(test.targets, test.scans, test.follower, test.rules, test.timeout, test.concurrent); !errors.Is(err, ErrInvalid) {
				t.Fatalf("NewService() error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestServiceRunCompletesAndPersistsSanitisedHops(t *testing.T) {
	targetID := uuid.New()
	scanID := uuid.New()
	item := authorisedTarget(targetID)
	address := netip.MustParseAddr("203.0.113.10")
	longName := strings.Repeat("N", 300)
	longValue := strings.Repeat("v", 4100)
	longLocation := strings.Repeat("界", 2050)
	chain := redirects.Chain{
		FinalURL: "https://example.com/final",
		Hops: []redirects.Hop{
			{
				Sequence:         0,
				RequestURL:       item.NormalisedURL,
				Method:           http.MethodGet,
				ResolvedIP:       address,
				StatusCode:       http.StatusFound,
				Headers:          http.Header{"Set-Cookie": {"[REDACTED]"}, "X-\nSafe": {"ok\r\n", longValue}, longName: {"value"}},
				RedirectLocation: longLocation,
				Duration:         12 * time.Millisecond,
				TLSUsed:          true,
				CrossHost:        true,
				HTTPSDowngrade:   true,
			},
			{
				Sequence:   1,
				RequestURL: chainURL("final"),
				Method:     http.MethodGet,
				ResolvedIP: address,
				StatusCode: http.StatusNoContent,
				Headers:    http.Header{},
			},
		},
	}

	var persisted Outcome
	store := defaultScanStoreStub()
	store.create = func(_ context.Context, got target.Target) (Scan, error) {
		if got.PublicID != targetID {
			t.Fatalf("Create() target = %s, want %s", got.PublicID, targetID)
		}
		return Scan{ID: 17, PublicID: scanID, TargetPublicID: targetID, Status: StatusRunning}, nil
	}
	store.finish = func(ctx context.Context, id int64, outcome Outcome) error {
		if id != 17 || ctx.Err() != nil {
			t.Fatalf("Finish() id = %d, context error = %v", id, ctx.Err())
		}
		persisted = outcome
		return nil
	}
	completed := Scan{ID: 17, PublicID: scanID, TargetPublicID: targetID, Status: StatusCompleted}
	store.get = func(ctx context.Context, id uuid.UUID) (Scan, error) {
		if id != scanID || ctx.Err() != nil {
			t.Fatalf("GetByPublicID() id = %s, context error = %v", id, ctx.Err())
		}
		return completed, nil
	}
	follower := followerFunc(func(_ context.Context, method, rawURL string) (redirects.Chain, error) {
		if method != http.MethodGet || rawURL != item.NormalisedURL {
			t.Fatalf("Follow(%q, %q)", method, rawURL)
		}
		return chain, nil
	})
	service := mustService(t, item, store, follower, time.Second, 1)

	result, err := service.Run(context.Background(), targetID)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result != completed {
		t.Fatalf("Run() = %#v, want %#v", result, completed)
	}
	if persisted.Status != StatusCompleted || persisted.FinalURL != chain.FinalURL ||
		persisted.FinalHTTPStatus != http.StatusNoContent || persisted.ResolvedIP != address {
		t.Fatalf("persisted outcome = %#v", persisted)
	}
	if len(persisted.Transactions) != 2 {
		t.Fatalf("transactions = %d, want 2", len(persisted.Transactions))
	}
	first := persisted.Transactions[0]
	if first.ResponseHeaders.Get("Set-Cookie") != "[REDACTED]" {
		t.Fatalf("sensitive header = %q", first.ResponseHeaders.Get("Set-Cookie"))
	}
	if _, exists := first.ResponseHeaders["X-Safe"]; !exists {
		t.Fatalf("control characters were not removed from header name: %#v", first.ResponseHeaders)
	}
	if strings.ContainsAny(first.ResponseHeaders["X-Safe"][0], "\r\n") ||
		len([]rune(first.ResponseHeaders["X-Safe"][1])) != 4096 {
		t.Fatalf("header values were not sanitised: %#v", first.ResponseHeaders["X-Safe"])
	}
	if _, exists := first.ResponseHeaders[strings.Repeat("N", 256)]; !exists {
		t.Fatalf("header name was not limited: %#v", first.ResponseHeaders)
	}
	if len([]rune(first.RedirectLocation)) != 2048 {
		t.Fatalf("redirect location length = %d", len([]rune(first.RedirectLocation)))
	}
	if first.ResponseTimestamp.IsZero() || !first.TLSUsed || !first.CrossHost || !first.HTTPSDowngrade {
		t.Fatalf("hop metadata was not preserved: %#v", first)
	}
}

func TestServiceRunExecutesRulesAgainstSanitisedOutcome(t *testing.T) {
	item := authorisedTarget(uuid.New())
	item.NormalisedURL = "https://example.com/start?token=secret#fragment"
	store, captured := capturingScanStore(uuid.New())
	registry, err := rules.NewRegistry(scanSampleRule{})
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	executor, err := rules.NewExecutor(registry)
	if err != nil {
		t.Fatalf("NewExecutor() error = %v", err)
	}
	service := mustServiceUsingEngine(
		t,
		item,
		store,
		followerFunc(func(context.Context, string, string) (redirects.Chain, error) {
			return redirects.Chain{FinalURL: item.NormalisedURL, Hops: []redirects.Hop{{
				Sequence: 0, RequestURL: item.NormalisedURL, Method: http.MethodGet,
				StatusCode: http.StatusOK, Headers: http.Header{"Cookie": {"session=secret"}},
			}}}, nil
		}),
		executor,
		time.Second,
		1,
	)
	if _, err := service.Run(context.Background(), item.PublicID); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	outcome := captured()
	if len(outcome.Findings) != 1 {
		t.Fatalf("findings = %#v", outcome.Findings)
	}
	finding := outcome.Findings[0]
	if finding.RuleID != "test.sample" || finding.RuleVersion != "1.0.0" ||
		finding.AffectedURL != "https://example.com/start" ||
		finding.Evidence["observation"] != "[REDACTED]" {
		t.Fatalf("finding was not bounded and sanitised: %#v", finding)
	}
}

func TestServiceRunPersistsPartialAndSanitisedFailure(t *testing.T) {
	item := authorisedTarget(uuid.New())
	store, outcome := capturingScanStore(uuid.New())
	follower := followerFunc(func(context.Context, string, string) (redirects.Chain, error) {
		return redirects.Chain{
			FinalURL: item.NormalisedURL,
			Hops: []redirects.Hop{{
				Sequence:   0,
				RequestURL: item.NormalisedURL,
				Method:     http.MethodGet,
				StatusCode: http.StatusFound,
			}},
		}, &redirects.RedirectError{Code: redirects.ErrorDestination}
	})
	service := mustService(t, item, store, follower, time.Second, 1)

	if _, err := service.Run(context.Background(), item.PublicID); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := outcome()
	if got.Status != StatusFailed || got.ErrorCode != string(redirects.ErrorDestination) ||
		got.ErrorMessage != "redirect destination is not permitted" || len(got.Transactions) != 1 {
		t.Fatalf("outcome = %#v", got)
	}
}

func TestServiceRunRecoversFollowerPanic(t *testing.T) {
	item := authorisedTarget(uuid.New())
	store, outcome := capturingScanStore(uuid.New())
	service := mustService(t, item, store, followerFunc(func(context.Context, string, string) (redirects.Chain, error) {
		panic("database password=secret")
	}), time.Second, 1)

	if _, err := service.Run(context.Background(), item.PublicID); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := outcome()
	if got.Status != StatusFailed || got.ErrorCode != "SCAN_FAILED" ||
		got.ErrorMessage != "Scan could not be completed safely" {
		t.Fatalf("panic outcome = %#v", got)
	}
	if strings.Contains(got.ErrorMessage, "password") || strings.Contains(got.ErrorMessage, "secret") {
		t.Fatalf("panic details leaked: %#v", got)
	}
}

func TestServiceRunPersistsDeadline(t *testing.T) {
	item := authorisedTarget(uuid.New())
	store, outcome := capturingScanStore(uuid.New())
	follower := followerFunc(func(ctx context.Context, _, _ string) (redirects.Chain, error) {
		<-ctx.Done()
		return redirects.Chain{}, ctx.Err()
	})
	service := mustService(t, item, store, follower, 20*time.Millisecond, 1)

	if _, err := service.Run(context.Background(), item.PublicID); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := outcome()
	if got.Status != StatusFailed || got.ErrorCode != "SCAN_DEADLINE_EXCEEDED" ||
		got.ErrorMessage != "Scan exceeded its deadline" {
		t.Fatalf("outcome = %#v", got)
	}
}

func TestServiceRunPersistsCancellationAfterCreation(t *testing.T) {
	item := authorisedTarget(uuid.New())
	store, outcome := capturingScanStore(uuid.New())
	started := make(chan struct{})
	follower := followerFunc(func(ctx context.Context, _, _ string) (redirects.Chain, error) {
		close(started)
		<-ctx.Done()
		return redirects.Chain{}, ctx.Err()
	})
	service := mustService(t, item, store, follower, time.Second, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := service.Run(ctx, item.PublicID)
		done <- err
	}()
	<-started
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := outcome()
	if got.Status != StatusCancelled || got.ErrorCode != "SCAN_CANCELLED" {
		t.Fatalf("outcome = %#v", got)
	}
}

func TestServiceRunEnforcesAuthorisationAndPropagatesStoreFailures(t *testing.T) {
	targetID := uuid.New()
	t.Run("backend authorisation", func(t *testing.T) {
		item := authorisedTarget(targetID)
		item.AuthorisationConfirmed = false
		createCalled := false
		store := defaultScanStoreStub()
		store.create = func(context.Context, target.Target) (Scan, error) {
			createCalled = true
			return Scan{}, nil
		}
		service := mustService(t, item, store, followerFunc(func(context.Context, string, string) (redirects.Chain, error) {
			t.Fatal("follower called")
			return redirects.Chain{}, nil
		}), time.Second, 1)
		if _, err := service.Run(context.Background(), targetID); !errors.Is(err, ErrNotAuthorised) {
			t.Fatalf("Run() error = %v, want ErrNotAuthorised", err)
		}
		if createCalled {
			t.Fatal("scan was created for an unauthorised target")
		}
	})

	for _, test := range []struct {
		name string
		edit func(*scanStoreStub)
		want string
	}{
		{"create", func(store *scanStoreStub) {
			store.create = func(context.Context, target.Target) (Scan, error) { return Scan{}, errors.New("create failed") }
		}, "create failed"},
		{"finish", func(store *scanStoreStub) {
			store.finish = func(context.Context, int64, Outcome) error { return errors.New("finish failed") }
		}, "persist scan outcome"},
		{"retrieve", func(store *scanStoreStub) {
			store.get = func(context.Context, uuid.UUID) (Scan, error) { return Scan{}, errors.New("get failed") }
		}, "retrieve completed scan"},
	} {
		t.Run(test.name+" failure", func(t *testing.T) {
			item := authorisedTarget(targetID)
			store := defaultScanStoreStub()
			test.edit(&store)
			service := mustService(t, item, store, followerFunc(func(context.Context, string, string) (redirects.Chain, error) {
				return redirects.Chain{}, nil
			}), time.Second, 1)
			if _, err := service.Run(context.Background(), targetID); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Run() error = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestServiceRunHonoursSemaphoreCapacityAndReleasesSlot(t *testing.T) {
	item := authorisedTarget(uuid.New())
	var (
		mu      sync.Mutex
		nextID  int64
		results = make(map[uuid.UUID]Scan)
	)
	store := scanStoreStub{
		create: func(context.Context, target.Target) (Scan, error) {
			mu.Lock()
			defer mu.Unlock()
			nextID++
			result := Scan{ID: nextID, PublicID: uuid.New(), TargetPublicID: item.PublicID, Status: StatusRunning}
			results[result.PublicID] = result
			return result, nil
		},
		finish: func(context.Context, int64, Outcome) error { return nil },
		get: func(_ context.Context, id uuid.UUID) (Scan, error) {
			mu.Lock()
			defer mu.Unlock()
			result := results[id]
			result.Status = StatusCompleted
			return result, nil
		},
	}
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls int
	var callsMu sync.Mutex
	follower := followerFunc(func(context.Context, string, string) (redirects.Chain, error) {
		callsMu.Lock()
		calls++
		call := calls
		callsMu.Unlock()
		if call == 1 {
			entered <- struct{}{}
			<-release
		}
		return redirects.Chain{}, nil
	})
	service := mustService(t, item, store, follower, time.Second, 1)

	firstDone := make(chan error, 1)
	go func() {
		_, err := service.Run(context.Background(), item.PublicID)
		firstDone <- err
	}()
	<-entered

	waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := service.Run(waitCtx, item.PublicID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("capacity-limited Run() error = %v, want ErrUnavailable", err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first Run() error = %v", err)
	}
	if _, err := service.Run(context.Background(), item.PublicID); err != nil {
		t.Fatalf("Run() after release error = %v", err)
	}
}

func TestServiceRunRejectsInvalidInput(t *testing.T) {
	item := authorisedTarget(uuid.New())
	service := mustService(t, item, defaultScanStoreStub(), followerFunc(func(context.Context, string, string) (redirects.Chain, error) {
		return redirects.Chain{}, nil
	}), time.Second, 1)
	if _, err := service.Run(nil, item.PublicID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Run(nil) error = %v, want ErrInvalid", err)
	}
	if _, err := service.Run(context.Background(), uuid.Nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Run(nil UUID) error = %v, want ErrInvalid", err)
	}
}

func authorisedTarget(id uuid.UUID) target.Target {
	return target.Target{
		ID:                     11,
		PublicID:               id,
		NormalisedURL:          "https://example.com/start",
		AuthorisationConfirmed: true,
	}
}

func defaultScanStoreStub() scanStoreStub {
	publicID := uuid.New()
	return scanStoreStub{
		create: func(context.Context, target.Target) (Scan, error) {
			return Scan{ID: 1, PublicID: publicID, Status: StatusRunning}, nil
		},
		finish: func(context.Context, int64, Outcome) error { return nil },
		get: func(context.Context, uuid.UUID) (Scan, error) {
			return Scan{ID: 1, PublicID: publicID, Status: StatusCompleted}, nil
		},
	}
}

func capturingScanStore(publicID uuid.UUID) (scanStoreStub, func() Outcome) {
	var (
		mu      sync.Mutex
		outcome Outcome
	)
	store := scanStoreStub{
		create: func(context.Context, target.Target) (Scan, error) {
			return Scan{ID: 23, PublicID: publicID, Status: StatusRunning}, nil
		},
		finish: func(_ context.Context, _ int64, got Outcome) error {
			mu.Lock()
			defer mu.Unlock()
			outcome = got
			return nil
		},
		get: func(context.Context, uuid.UUID) (Scan, error) {
			return Scan{ID: 23, PublicID: publicID, Status: StatusCompleted}, nil
		},
	}
	return store, func() Outcome {
		mu.Lock()
		defer mu.Unlock()
		return outcome
	}
}

func mustService(
	t *testing.T,
	item target.Target,
	store scanStore,
	follower redirectFollower,
	timeout time.Duration,
	capacity int,
) *Service {
	t.Helper()
	return mustServiceUsingEngine(t, item, store, follower, emptyRuleExecutor(), timeout, capacity)
}

func mustServiceUsingEngine(
	t *testing.T,
	item target.Target,
	store scanStore,
	follower redirectFollower,
	engine ruleExecutor,
	timeout time.Duration,
	capacity int,
) *Service {
	t.Helper()
	service, err := NewService(
		targetStoreFunc(func(_ context.Context, id uuid.UUID) (target.Target, error) {
			if id != item.PublicID {
				t.Fatalf("GetByPublicID() id = %s, want %s", id, item.PublicID)
			}
			return item, nil
		}),
		store,
		follower,
		engine,
		timeout,
		capacity,
	)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return service
}

func emptyRuleExecutor() ruleExecutor {
	return ruleExecutorFunc(func(context.Context, rules.EvaluationContext) ([]findings.Finding, error) {
		return []findings.Finding{}, nil
	})
}

func chainURL(path string) string {
	return "https://example.com/" + path
}
