package rules

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/csp"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

func TestCSPPresenceAndMissingDirectiveRules(t *testing.T) {
	complete := "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
	tests := []struct {
		name    string
		ruleID  string
		headers map[string][]string
		want    int
	}{
		{"missing enforcement", "csp.missing_enforced_policy", nil, 1},
		{"enforced present", "csp.missing_enforced_policy", cspHeaders(complete, nil), 0},
		{"report only is not enforcement", "csp.missing_enforced_policy", cspHeaders("", []string{complete}), 1},
		{"report only dedicated finding", "csp.report_only_without_enforcement", cspHeaders("", []string{complete}), 1},
		{"report only alongside enforcement", "csp.report_only_without_enforcement", cspHeaders(complete, []string{"default-src *"}), 0},
		{"complete default src", "csp.missing_default_src", cspHeaders(complete, nil), 0},
		{"missing default src", "csp.missing_default_src", cspHeaders("object-src 'none'; base-uri 'self'; frame-ancestors 'none'", nil), 1},
		{"missing object src", "csp.missing_object_src", cspHeaders("default-src 'self'; base-uri 'self'; frame-ancestors 'none'", nil), 1},
		{"missing base uri", "csp.missing_base_uri", cspHeaders("default-src 'self'; object-src 'none'; frame-ancestors 'none'", nil), 1},
		{"missing frame ancestors", "csp.missing_frame_ancestors", cspHeaders("default-src 'self'; object-src 'none'; base-uri 'self'", nil), 1},
		{
			"multiple enforced policies complement directives",
			"csp.missing_frame_ancestors",
			map[string][]string{csp.EnforcedHeader: {
				"default-src 'self'; object-src 'none'; base-uri 'self'",
				"frame-ancestors 'none'",
			}},
			0,
		},
		{
			"unreliable oversized policy is inconclusive",
			"csp.missing_default_src",
			map[string][]string{csp.EnforcedHeader: {strings.Repeat("x", csp.MaxHeaderBytes+1)}},
			0,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := evaluateProductionRule(t, test.ruleID, cspContext(test.headers))
			if len(got) != test.want {
				t.Fatalf("%s findings = %#v, want %d", test.ruleID, got, test.want)
			}
			if len(got) > 0 && strings.Contains(strings.ToLower(got[0].Impact), "proves xss") {
				t.Fatalf("finding overclaims XSS: %#v", got[0])
			}
		})
	}
}

func TestCSPSourceRules(t *testing.T) {
	tests := []struct {
		name   string
		ruleID string
		policy string
		want   int
		source string
	}{
		{"unsafe inline", "csp.unsafe_inline", "script-src 'self' 'unsafe-inline'", 1, "'unsafe-inline'"},
		{"unsafe inline irrelevant to images", "csp.unsafe_inline", "img-src 'unsafe-inline'", 0, ""},
		{"unsafe eval", "csp.unsafe_eval", "script-src 'unsafe-eval'", 1, "'unsafe-eval'"},
		{"unsafe eval irrelevant to styles", "csp.unsafe_eval", "style-src 'unsafe-eval'", 0, ""},
		{"wasm unsafe eval", "csp.unsafe_eval", "script-src 'wasm-unsafe-eval'", 1, "'wasm-unsafe-eval'"},
		{"star wildcard", "csp.wildcard_source", "default-src *", 1, "*"},
		{"host wildcard", "csp.wildcard_source", "img-src https://*.example.test", 1, "https://*.example.test"},
		{"plain HTTP URL", "csp.plain_http_source", "img-src http://images.example.test/path?q=private", 1, "http://images.example.test/path"},
		{"plain HTTP scheme", "csp.plain_http_source", "connect-src http:", 1, "http:"},
		{"broad HTTPS scheme", "csp.broad_scheme_source", "script-src https:", 1, "https:"},
		{"broad data scheme", "csp.broad_scheme_source", "img-src data:", 1, "data:"},
		{"broad blob scheme", "csp.broad_scheme_source", "worker-src blob:", 1, "blob:"},
		{"context excludes data base URI", "csp.broad_scheme_source", "base-uri data:", 0, ""},
		{"self is not broad", "csp.broad_scheme_source", "default-src 'self'", 0, ""},
		{"report-only sources are identified", "csp.unsafe_inline", "", 1, "'unsafe-inline'"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			headers := cspHeaders(test.policy, nil)
			if test.name == "report-only sources are identified" {
				headers = cspHeaders("", []string{"style-src 'unsafe-inline'"})
			}
			got := evaluateProductionRule(t, test.ruleID, cspContext(headers))
			if len(got) != test.want {
				t.Fatalf("findings = %#v, want %d", got, test.want)
			}
			if test.want > 0 {
				if got[0].Evidence["source"] != test.source {
					t.Fatalf("source evidence = %q, want %q; all=%v", got[0].Evidence["source"], test.source, got[0].Evidence)
				}
				if got[0].Evidence["directive"] == "" || got[0].Evidence["observed_directive"] == "" {
					t.Fatalf("missing directive-level evidence: %v", got[0].Evidence)
				}
			}
		})
	}
}

func TestCSPDuplicateSyntaxBoundsAndRedaction(t *testing.T) {
	duplicate := evaluateProductionRule(t, "csp.duplicate_directive", cspContext(cspHeaders(
		"script-src 'self'; SCRIPT-SRC *; object-src 'none'", nil,
	)))
	if len(duplicate) != 1 ||
		duplicate[0].Evidence["effective_directive"] != "script-src 'self'" ||
		duplicate[0].Evidence["observed_fragment"] != "SCRIPT-SRC *" {
		t.Fatalf("duplicate finding = %#v", duplicate)
	}

	syntaxCases := []string{
		"default-src 'self'; ; object-src 'none'",
		"script-src 'unsafe-inline",
		"script_src 'self'",
		strings.Repeat("x", csp.MaxHeaderBytes+1),
	}
	for _, policy := range syntaxCases {
		got := evaluateProductionRule(t, "csp.invalid_syntax", cspContext(cspHeaders(policy, nil)))
		if len(got) == 0 {
			t.Fatalf("no syntax finding for %q", policy[:min(len(policy), 80)])
		}
		for _, finding := range got {
			for _, value := range finding.Evidence {
				if len([]rune(value)) > findings.MaxEvidenceValueLength {
					t.Fatalf("unbounded evidence: %#v", finding.Evidence)
				}
			}
		}
	}

	redacted := evaluateProductionRule(t, "csp.unsafe_inline", cspContext(cspHeaders(
		"script-src https://cdn.example/path?token=do-not-store 'unsafe-inline' 'nonce-do-not-store'", nil,
	)))
	if len(redacted) != 1 ||
		strings.Contains(redacted[0].Evidence["observed_directive"], "do-not-store") ||
		strings.Contains(redacted[0].Evidence["observed_directive"], "?") {
		t.Fatalf("sensitive CSP evidence was retained: %#v", redacted)
	}
}

func TestCSPRulesDeterminismCancellationAndAdversarialInput(t *testing.T) {
	input := cspContext(map[string][]string{
		csp.EnforcedHeader: {
			"default-src *; script-src 'unsafe-inline'; script-src http:; ; base-uri data:",
			"object-src 'none'; frame-ancestors https:",
		},
		csp.ReportOnlyHeader: {"default-src data:; script-src 'unsafe-eval'"},
	})
	registry, err := NewRegistry(ProductionRules()...)
	if err != nil {
		t.Fatal(err)
	}
	executor, _ := NewExecutor(registry)
	first, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("non-deterministic CSP findings:\n%#v\n%#v", first, second)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, rule := range cspProductionRules() {
		if drafts, err := rule.Evaluate(cancelled, input); !errors.Is(err, context.Canceled) || drafts != nil {
			t.Fatalf("%s cancellation = %#v, %v", rule.Metadata().ID, drafts, err)
		}
	}

	adversarial := cspContext(map[string][]string{
		csp.EnforcedHeader: append(
			[]string{strings.Repeat(";\x00'", csp.MaxHeaderBytes)},
			make([]string, csp.MaxHeaders+20)...,
		),
	})
	for _, rule := range cspProductionRules() {
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("%s panicked: %v", rule.Metadata().ID, recovered)
				}
			}()
			_, _ = rule.Evaluate(context.Background(), adversarial)
		}()
	}
}

func cspHeaders(enforced string, reportOnly []string) map[string][]string {
	headers := make(map[string][]string)
	if enforced != "" {
		headers[csp.EnforcedHeader] = []string{enforced}
	}
	if reportOnly != nil {
		headers[csp.ReportOnlyHeader] = append([]string(nil), reportOnly...)
	}
	return headers
}

func cspContext(headers map[string][]string) EvaluationContext {
	return productionContext(Transaction{
		RequestURL: "https://example.com/final?private=value",
		TLSUsed:    true, ResponseHeaders: headers,
	})
}
