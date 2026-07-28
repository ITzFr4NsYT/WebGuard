package rules

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/cookie"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

func TestCookieProductionRules(t *testing.T) {
	now := time.Date(2026, 7, 20, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name           string
		ruleID         string
		observations   []cookie.Observation
		wantCount      int
		wantSeverity   findings.Severity
		wantConfidence findings.Confidence
	}{
		{"secure present", "cookie.missing_secure", []cookie.Observation{cookieObservation("id", true, true, "lax")}, 0, "", ""},
		{"secure missing", "cookie.missing_secure", []cookie.Observation{cookieObservation("id", false, true, "lax")}, 1, findings.SeverityMedium, findings.ConfidenceHigh},
		{"http only missing", "cookie.missing_http_only", []cookie.Observation{cookieObservation("id", true, false, "lax")}, 1, findings.SeverityLow, findings.ConfidenceMedium},
		{"same site missing", "cookie.missing_same_site", []cookie.Observation{{Name: "id", SourceURL: "https://example.com/app", Secure: true, HTTPOnly: true}}, 1, findings.SeverityLow, findings.ConfidenceMedium},
		{"same site none secure", "cookie.same_site_none_without_secure", []cookie.Observation{cookieObservation("id", true, true, "none")}, 0, "", ""},
		{"same site none insecure", "cookie.same_site_none_without_secure", []cookie.Observation{cookieObservation("id", false, true, "none")}, 1, findings.SeverityMedium, findings.ConfidenceHigh},
		{"host only", "cookie.broad_domain", []cookie.Observation{cookieObservation("id", true, true, "lax")}, 0, "", ""},
		{"explicit domain", "cookie.broad_domain", []cookie.Observation{withDomain(cookieObservation("id", true, true, "lax"), ".example.com")}, 1, findings.SeverityLow, findings.ConfidenceMedium},
		{"narrow path", "cookie.root_path", []cookie.Observation{withPath(cookieObservation("id", true, true, "lax"), "/app")}, 0, "", ""},
		{"root path", "cookie.root_path", []cookie.Observation{withPath(cookieObservation("id", true, true, "lax"), "/")}, 1, findings.SeverityInfo, findings.ConfidenceMedium},
		{"valid secure prefix", "cookie.secure_prefix_violation", []cookie.Observation{cookieObservation("__Secure-id", true, true, "lax")}, 0, "", ""},
		{"secure prefix missing secure", "cookie.secure_prefix_violation", []cookie.Observation{cookieObservation("__Secure-id", false, true, "lax")}, 1, findings.SeverityMedium, findings.ConfidenceHigh},
		{"secure prefix on HTTP", "cookie.secure_prefix_violation", []cookie.Observation{withSource(cookieObservation("__Secure-id", true, true, "lax"), "http://example.com/app")}, 1, findings.SeverityMedium, findings.ConfidenceHigh},
		{"valid host prefix", "cookie.host_prefix_violation", []cookie.Observation{withPath(cookieObservation("__Host-id", true, true, "lax"), "/")}, 0, "", ""},
		{"host prefix has domain", "cookie.host_prefix_violation", []cookie.Observation{withDomain(withPath(cookieObservation("__Host-id", true, true, "lax"), "/"), "example.com")}, 1, findings.SeverityMedium, findings.ConfidenceHigh},
		{"host prefix lacks explicit root", "cookie.host_prefix_violation", []cookie.Observation{cookieObservation("__Host-id", true, true, "lax")}, 1, findings.SeverityMedium, findings.ConfidenceHigh},
		{"short sensitive max age", "cookie.long_lived_sensitive", []cookie.Observation{withMaxAge(cookieObservation("session_id", true, true, "lax"), 3600)}, 0, "", ""},
		{"long sensitive max age", "cookie.long_lived_sensitive", []cookie.Observation{withMaxAge(cookieObservation("session_id", true, true, "lax"), longLivedCookieSeconds+1)}, 1, findings.SeverityLow, findings.ConfidenceMedium},
		{"long non-sensitive max age", "cookie.long_lived_sensitive", []cookie.Observation{withMaxAge(cookieObservation("theme", true, true, "lax"), longLivedCookieSeconds+1)}, 0, "", ""},
		{"long sensitive expiry", "cookie.long_lived_sensitive", []cookie.Observation{withExpiry(cookieObservation("auth_id", true, true, "lax"), now.Add(31*24*time.Hour))}, 1, findings.SeverityLow, findings.ConfidenceMedium},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := cookieContext(now, test.observations...)
			got := evaluateProductionRule(t, test.ruleID, input)
			assertProductionResult(t, got, test.wantCount, test.wantSeverity, nil)
			if test.wantCount == 0 {
				return
			}
			if got[0].Confidence != test.wantConfidence {
				t.Fatalf("confidence = %q, want %q", got[0].Confidence, test.wantConfidence)
			}
			if got[0].Category != "cookie" || strings.ContainsAny(got[0].Evidence["source_url"], "?#") ||
				got[0].Evidence["source_url"] == "" || got[0].Evidence["name"] == "" {
				t.Fatalf("unsafe or incomplete cookie finding: %#v", got[0])
			}
		})
	}
}

func TestCookieConflictingScopeRule(t *testing.T) {
	now := time.Date(2026, 7, 20, 0, 0, 0, 0, time.UTC)
	sameScope := []cookie.Observation{
		withPath(cookieObservation("session", true, true, "lax"), "/app"),
		withPath(cookieObservation("session", true, true, "lax"), "/app"),
	}
	if got := evaluateProductionRule(t, "cookie.conflicting_scope", cookieContext(now, sameScope...)); len(got) != 0 {
		t.Fatalf("equivalent scope produced findings: %#v", got)
	}

	conflicting := append(sameScope,
		withDomain(withPath(cookieObservation("session", true, true, "lax"), "/"), "example.com"),
	)
	got := evaluateProductionRule(t, "cookie.conflicting_scope", cookieContext(now, conflicting...))
	if len(got) != 1 || got[0].Confidence != findings.ConfidenceHigh ||
		got[0].Evidence["scope_count"] != "2" ||
		got[0].Evidence["scope_a"] != "domain:example.com|path:/" ||
		got[0].Evidence["scope_b"] != "host:example.com|path:/app" {
		t.Fatalf("conflicting scope finding = %#v", got)
	}
}

func TestCookieRulesAreBoundedDeterministicAndValueFree(t *testing.T) {
	const sentinel = "COOKIE_RULE_SENTINEL_91d7"
	now := time.Date(2026, 7, 20, 0, 0, 0, 0, time.UTC)
	observations := make([]cookie.Observation, 0, maxCookieFindingsPerRule+20)
	for index := maxCookieFindingsPerRule + 19; index >= 0; index-- {
		observations = append(observations, cookie.Parse(
			fmt.Sprintf("session_%03d=%s; HttpOnly; SameSite=Lax", index, sentinel),
			fmt.Sprintf("https://example.com/path/%03d?value=%s#fragment", index, sentinel),
		))
	}
	input := cookieContext(now, observations...)
	rule := productionRuleByID(t, "cookie.missing_secure")
	registry, err := NewRegistry(rule)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	executor, err := NewExecutor(registry)
	if err != nil {
		t.Fatalf("NewExecutor() error = %v", err)
	}
	first, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	second, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("Execute() second error = %v", err)
	}
	if len(first) != maxCookieFindingsPerRule {
		t.Fatalf("findings = %d, want cap %d", len(first), maxCookieFindingsPerRule)
	}
	firstJSON, _ := json.Marshal(first)
	secondJSON, _ := json.Marshal(second)
	if string(firstJSON) != string(secondJSON) {
		t.Fatal("cookie findings were not deterministic")
	}
	if strings.Contains(string(firstJSON), sentinel) || strings.Contains(string(firstJSON), "?") ||
		strings.Contains(string(firstJSON), "#") {
		t.Fatalf("cookie value or URL secret reached findings: %s", firstJSON)
	}
}

func TestCookieRulesIgnoreMalformedPartialObservations(t *testing.T) {
	input := cookieContext(time.Time{},
		cookie.Observation{Name: "", SourceURL: "https://example.com/"},
		cookie.Observation{Name: "session", SourceURL: "://invalid", MaxAgePresent: true, MaxAge: longLivedCookieSeconds + 1},
	)
	for _, rule := range cookieProductionRules() {
		drafts, err := rule.Evaluate(context.Background(), input)
		if err != nil || len(drafts) != 0 {
			t.Fatalf("%s malformed input = %#v, %v", rule.Metadata().ID, drafts, err)
		}
	}
}

func cookieObservation(name string, secure, httpOnly bool, sameSite string) cookie.Observation {
	return cookie.Observation{
		Name: name, SourceURL: "https://example.com/app?private=value#fragment",
		Secure: secure, HTTPOnly: httpOnly, SameSitePresent: true, SameSite: sameSite,
	}
}

func withSource(observation cookie.Observation, source string) cookie.Observation {
	observation.SourceURL = source
	return observation
}

func withDomain(observation cookie.Observation, domain string) cookie.Observation {
	observation.DomainPresent = true
	observation.Domain = domain
	return observation
}

func withPath(observation cookie.Observation, path string) cookie.Observation {
	observation.PathPresent = true
	observation.Path = path
	return observation
}

func withMaxAge(observation cookie.Observation, maxAge int64) cookie.Observation {
	observation.MaxAgePresent = true
	observation.MaxAge = maxAge
	return observation
}

func withExpiry(observation cookie.Observation, expiry time.Time) cookie.Observation {
	observation.ExpiresPresent = true
	observation.Expires = expiry
	return observation
}

func cookieContext(timestamp time.Time, observations ...cookie.Observation) EvaluationContext {
	return EvaluationContext{
		InitialURL: "https://example.com/",
		FinalURL:   "https://example.com/app",
		Transactions: []Transaction{{
			RequestURL: "https://example.com/app", TLSUsed: true,
			ResponseTimestamp: timestamp, Cookies: observations,
		}},
	}
}

func productionRuleByID(t *testing.T, id string) Rule {
	t.Helper()
	for _, rule := range ProductionRules() {
		if rule.Metadata().ID == id {
			return rule
		}
	}
	t.Fatalf("production rule %q not found", id)
	return nil
}
