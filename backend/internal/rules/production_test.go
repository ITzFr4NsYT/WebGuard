package rules

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

func TestProductionRulesAreDeterministicAndValid(t *testing.T) {
	first := ProductionRules()
	second := ProductionRules()
	firstIDs := ruleIDs(first)
	secondIDs := ruleIDs(second)
	if len(firstIDs) != 23 {
		t.Fatalf("ProductionRules() count = %d, want 23", len(firstIDs))
	}
	if !reflect.DeepEqual(firstIDs, secondIDs) || !slices.IsSorted(firstIDs) {
		t.Fatalf("ProductionRules() IDs are not deterministic and sorted: %v / %v", firstIDs, secondIDs)
	}
	registry, err := NewRegistry(first...)
	if err != nil {
		t.Fatalf("NewRegistry(ProductionRules()) error = %v", err)
	}
	for _, metadata := range registry.Metadata() {
		if !metadata.Enabled || metadata.ID != strings.ToLower(metadata.ID) || !strings.Contains(metadata.ID, ".") {
			t.Fatalf("invalid production metadata: %#v", metadata)
		}
	}
}

func TestProductionTransportRules(t *testing.T) {
	tests := []struct {
		name         string
		ruleID       string
		input        EvaluationContext
		wantCount    int
		wantSeverity findings.Severity
		wantEvidence map[string]string
	}{
		{
			name: "HTTPS final response is strong", ruleID: "transport.https_enforcement",
			input: productionContext(Transaction{RequestURL: "https://example.com/", TLSUsed: true}),
		},
		{
			name: "HTTP final response", ruleID: "transport.https_enforcement",
			input:     productionContext(Transaction{RequestURL: "http://example.com/", TLSUsed: false}),
			wantCount: 1, wantSeverity: findings.SeverityMedium,
			wantEvidence: map[string]string{"tls_used": "false"},
		},
		{
			name: "missing transaction is inconclusive", ruleID: "transport.https_enforcement",
			input: EvaluationContext{InitialURL: "http://example.com/", FinalURL: "http://example.com/"},
		},
		{
			name: "normal redirect chain", ruleID: "transport.https_downgrade",
			input: productionContext(
				Transaction{Sequence: 0, RequestURL: "http://example.com/", RedirectLocation: "https://example.com/", ResponseStatus: 301},
				Transaction{Sequence: 1, RequestURL: "https://example.com/", TLSUsed: true, ResponseStatus: 200},
			),
		},
		{
			name: "downgrade in intermediate hop", ruleID: "transport.https_downgrade",
			input: productionContext(
				Transaction{Sequence: 0, RequestURL: "https://example.com/", RedirectLocation: "http://example.com/next?secret=no", ResponseStatus: 302, TLSUsed: true, HTTPSDowngrade: true},
				Transaction{Sequence: 1, RequestURL: "http://example.com/next", TLSUsed: false, ResponseStatus: 200},
			),
			wantCount: 1, wantSeverity: findings.SeverityHigh,
			wantEvidence: map[string]string{"sequence": "0", "status": "302", "redirect_location": "http://example.com/next"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := evaluateProductionRule(t, test.ruleID, test.input)
			assertProductionResult(t, got, test.wantCount, test.wantSeverity, test.wantEvidence)
		})
	}
}

func TestHSTSProductionRules(t *testing.T) {
	tests := []struct {
		name         string
		ruleID       string
		headers      map[string][]string
		tls          bool
		wantCount    int
		wantSeverity findings.Severity
		evidenceKey  string
		evidenceWant string
	}{
		{"strong policy", "headers.hsts_max_age", map[string][]string{"strict-transport-security": {"max-age=31536000; includeSubDomains"}}, true, 0, "", "", ""},
		{"weak policy", "headers.hsts_max_age", map[string][]string{"Strict-Transport-Security": {"max-age=60"}}, true, 1, findings.SeverityLow, "max_age_seconds", "60"},
		{"missing policy", "headers.hsts_presence", map[string][]string{}, true, 1, findings.SeverityMedium, "header_present", "false"},
		{"present policy", "headers.hsts_presence", map[string][]string{"STRICT-TRANSPORT-SECURITY": {"max-age=31536000"}}, true, 0, "", "", ""},
		{"not applicable on HTTP", "headers.hsts_presence", map[string][]string{}, false, 0, "", "", ""},
		{"missing max age", "headers.hsts_syntax", map[string][]string{"Strict-Transport-Security": {"includeSubDomains"}}, true, 1, findings.SeverityMedium, "observed_values", `["includeSubDomains"]`},
		{"negative max age", "headers.hsts_syntax", map[string][]string{"Strict-Transport-Security": {"max-age=-1"}}, true, 1, findings.SeverityMedium, "observed_values", `["max-age=-1"]`},
		{"duplicate directive", "headers.hsts_syntax", map[string][]string{"Strict-Transport-Security": {"max-age=1; MAX-AGE=2"}}, true, 1, findings.SeverityMedium, "observed_values", `["max-age=1; MAX-AGE=2"]`},
		{"conflicting fields", "headers.hsts_syntax", map[string][]string{"Strict-Transport-Security": {"max-age=31536000", "max-age=0"}}, true, 1, findings.SeverityMedium, "observed_values", `["max-age=31536000","max-age=0"]`},
		{"empty value", "headers.hsts_syntax", map[string][]string{"Strict-Transport-Security": {""}}, true, 1, findings.SeverityMedium, "observed_values", `[""]`},
		{"valid extension", "headers.hsts_syntax", map[string][]string{"Strict-Transport-Security": {"max-age=31536000; custom=value"}}, true, 0, "", "", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scheme := "https"
			if !test.tls {
				scheme = "http"
			}
			input := productionContext(Transaction{
				RequestURL: scheme + "://example.com/", TLSUsed: test.tls, ResponseHeaders: test.headers,
			})
			got := evaluateProductionRule(t, test.ruleID, input)
			assertProductionResult(t, got, test.wantCount, test.wantSeverity, nil)
			if test.wantCount > 0 && got[0].Evidence[test.evidenceKey] != test.evidenceWant {
				t.Fatalf("evidence[%q] = %q, want %q; all=%v", test.evidenceKey, got[0].Evidence[test.evidenceKey], test.evidenceWant, got[0].Evidence)
			}
		})
	}
}

func TestFinalResponseHeaderRules(t *testing.T) {
	tests := []struct {
		name         string
		ruleID       string
		headers      map[string][]string
		wantCount    int
		wantSeverity findings.Severity
		evidenceKey  string
		evidenceWant string
	}{
		{"nosniff strong", "headers.content_type_options", map[string][]string{"x-content-type-options": {" NoSnIfF "}}, 0, "", "", ""},
		{"nosniff missing", "headers.content_type_options", nil, 1, findings.SeverityLow, "header_present", "false"},
		{"nosniff malformed", "headers.content_type_options", map[string][]string{"X-Content-Type-Options": {"sniff"}}, 1, findings.SeverityLow, "observed_values", `["sniff"]`},
		{"nosniff conflicting", "headers.content_type_options", map[string][]string{"X-Content-Type-Options": {"nosniff", "sniff"}}, 1, findings.SeverityLow, "observed_values", `["nosniff","sniff"]`},
		{"referrer strong", "headers.referrer_policy", map[string][]string{"Referrer-Policy": {"strict-origin-when-cross-origin"}}, 0, "", "", ""},
		{"referrer missing", "headers.referrer_policy", nil, 1, findings.SeverityLow, "header_present", "false"},
		{"referrer malformed", "headers.referrer_policy", map[string][]string{"Referrer-Policy": {"not-a-policy"}}, 1, findings.SeverityLow, "observed_values", `["not-a-policy"]`},
		{"referrer weak", "headers.referrer_policy", map[string][]string{"Referrer-Policy": {"origin"}}, 1, findings.SeverityLow, "effective_policy", "origin"},
		{"referrer fallback resolves weak", "headers.referrer_policy", map[string][]string{"Referrer-Policy": {"no-referrer, unsafe-url"}}, 1, findings.SeverityLow, "effective_policy", "unsafe-url"},
		{"frame deny", "headers.x_frame_options", map[string][]string{"x-frame-options": {"deny"}}, 0, "", "", ""},
		{"frame sameorigin", "headers.x_frame_options", map[string][]string{"X-Frame-Options": {"SAMEORIGIN"}}, 0, "", "", ""},
		{"frame missing", "headers.x_frame_options", nil, 1, findings.SeverityLow, "header_present", "false"},
		{"frame malformed", "headers.x_frame_options", map[string][]string{"X-Frame-Options": {"ALLOW-FROM https://example.net"}}, 1, findings.SeverityLow, "observed_values", `["ALLOW-FROM https://example.net"]`},
		{"frame conflicting", "headers.x_frame_options", map[string][]string{"X-Frame-Options": {"DENY", "SAMEORIGIN"}}, 1, findings.SeverityMedium, "observed_values", `["DENY","SAMEORIGIN"]`},
		{"server absent", "headers.server_disclosure", nil, 0, "", "", ""},
		{"server disclosed", "headers.server_disclosure", map[string][]string{"sErVeR": {"nginx/1.25"}}, 1, findings.SeverityInfo, "observed_values", `["nginx/1.25"]`},
		{"powered by absent", "headers.x_powered_by_disclosure", nil, 0, "", "", ""},
		{"powered by disclosed", "headers.x_powered_by_disclosure", map[string][]string{"X-Powered-By": {"Express"}}, 1, findings.SeverityInfo, "observed_values", `["Express"]`},
		{"sensitive disclosure redacted", "headers.server_disclosure", map[string][]string{"Server": {"token=should-not-leak"}}, 1, findings.SeverityInfo, "observed_values", `["[REDACTED]"]`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := productionContext(Transaction{
				RequestURL: "https://example.com/final?private=value", TLSUsed: true, ResponseHeaders: test.headers,
			})
			got := evaluateProductionRule(t, test.ruleID, input)
			assertProductionResult(t, got, test.wantCount, test.wantSeverity, nil)
			if test.wantCount > 0 && got[0].Evidence[test.evidenceKey] != test.evidenceWant {
				t.Fatalf("evidence[%q] = %q, want %q; all=%v", test.evidenceKey, got[0].Evidence[test.evidenceKey], test.evidenceWant, got[0].Evidence)
			}
			if len(got) > 0 && strings.Contains(got[0].AffectedURL, "?") {
				t.Fatalf("affected URL retained query: %q", got[0].AffectedURL)
			}
		})
	}
}

func TestHeaderRulesUseOnlyFinalTransactionAndBoundMalformedInput(t *testing.T) {
	input := productionContext(
		Transaction{
			Sequence: 0, RequestURL: "https://example.com/start", TLSUsed: true,
			ResponseHeaders: map[string][]string{
				"X-Content-Type-Options": {"bad"},
				"Server":                 {"intermediate"},
			},
		},
		Transaction{
			Sequence: 1, RequestURL: "https://example.com/final", TLSUsed: true,
			ResponseHeaders: map[string][]string{
				"X-Content-Type-Options": {"nosniff"},
			},
		},
	)
	if got := evaluateProductionRule(t, "headers.content_type_options", input); len(got) != 0 {
		t.Fatalf("final response rule inspected intermediate header: %#v", got)
	}
	if got := evaluateProductionRule(t, "headers.server_disclosure", input); len(got) != 0 {
		t.Fatalf("disclosure rule inspected intermediate header: %#v", got)
	}

	oversized := strings.Repeat("x", maxHeaderValueRunes+100)
	malformed := productionContext(Transaction{
		RequestURL: "https://example.com/", TLSUsed: true,
		ResponseHeaders: map[string][]string{
			"Strict-Transport-Security": append([]string{oversized}, make([]string, maxHeaderValues+10)...),
		},
	})
	got := evaluateProductionRule(t, "headers.hsts_syntax", malformed)
	if len(got) != 1 || got[0].Evidence["observation_limited"] != "true" ||
		len([]rune(got[0].Evidence["observed_values"])) > findings.MaxEvidenceValueLength {
		t.Fatalf("unbounded malformed-header result: %#v", got)
	}

	for _, rule := range ProductionRules() {
		if drafts, err := rule.Evaluate(context.Background(), EvaluationContext{
			InitialURL: "://", FinalURL: "\x00", Transactions: []Transaction{{ResponseHeaders: map[string][]string{"": nil}}},
		}); err != nil || len(drafts) != 0 {
			t.Fatalf("%s malformed partial input = %#v, %v; want no finding", rule.Metadata().ID, drafts, err)
		}
	}
}

func productionContext(transactions ...Transaction) EvaluationContext {
	input := EvaluationContext{
		InitialURL: "https://example.com/",
		FinalURL:   "https://example.com/final",
	}
	input.Transactions = append(input.Transactions, transactions...)
	if len(transactions) > 0 && strings.HasPrefix(transactions[len(transactions)-1].RequestURL, "http://") {
		input.FinalURL = transactions[len(transactions)-1].RequestURL
	}
	return input
}

func evaluateProductionRule(t *testing.T, id string, input EvaluationContext) []findings.Finding {
	t.Helper()
	var selected Rule
	for _, rule := range ProductionRules() {
		if rule.Metadata().ID == id {
			selected = rule
			break
		}
	}
	if selected == nil {
		t.Fatalf("production rule %q not found", id)
	}
	registry, err := NewRegistry(selected)
	if err != nil {
		t.Fatalf("NewRegistry(%s) error = %v", id, err)
	}
	executor, err := NewExecutor(registry)
	if err != nil {
		t.Fatalf("NewExecutor(%s) error = %v", id, err)
	}
	results, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("Execute(%s) error = %v", id, err)
	}
	return results
}

func assertProductionResult(t *testing.T, got []findings.Finding, wantCount int, wantSeverity findings.Severity, wantEvidence map[string]string) {
	t.Helper()
	if len(got) != wantCount {
		t.Fatalf("finding count = %d, want %d: %#v", len(got), wantCount, got)
	}
	if wantCount == 0 {
		return
	}
	if got[0].Severity != wantSeverity {
		t.Fatalf("severity = %q, want %q", got[0].Severity, wantSeverity)
	}
	for key, value := range wantEvidence {
		if got[0].Evidence[key] != value {
			t.Fatalf("evidence[%q] = %q, want %q; all=%v", key, got[0].Evidence[key], value, got[0].Evidence)
		}
	}
}

func ruleIDs(configured []Rule) []string {
	result := make([]string, 0, len(configured))
	for _, rule := range configured {
		result = append(result, rule.Metadata().ID)
	}
	return result
}
