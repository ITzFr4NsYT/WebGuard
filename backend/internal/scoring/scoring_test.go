package scoring

import (
	"reflect"
	"testing"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

func TestCalculateMapsAndDeduplicatesRootIssues(t *testing.T) {
	result := Calculate([]findings.Finding{
		{RuleID: "headers.hsts_max_age", Category: "headers", Severity: findings.SeverityLow, AffectedURL: "https://b.example/"},
		{RuleID: "headers.hsts_presence", Category: "headers", Severity: findings.SeverityMedium, AffectedURL: "https://a.example/"},
		{RuleID: "headers.server_disclosure", Category: "headers", Severity: findings.SeverityInfo, AffectedURL: "https://a.example/"},
		{RuleID: "csp.unsafe_inline", Category: "csp", Severity: findings.SeverityMedium, AffectedURL: "https://a.example/"},
		{RuleID: "cors.credentials_enabled", Category: "cors", Severity: findings.SeverityHigh, AffectedURL: "https://a.example/"},
		{RuleID: "cors.attacker_origin_reflection", Category: "cors", Severity: findings.SeverityMedium, AffectedURL: "https://a.example/"},
	})
	if result.ModelVersion != 1 || result.OverallScore != 69 {
		t.Fatalf("result = %#v", result)
	}
	if len(result.Deductions) != 4 {
		t.Fatalf("deductions = %#v", result.Deductions)
	}
	hsts := result.Deductions[3]
	if hsts.RootIssue != "transport.hsts" || hsts.Category != TransportSecurity ||
		hsts.Points != 8 || hsts.Severity != findings.SeverityMedium ||
		!reflect.DeepEqual(hsts.RuleIDs, []string{"headers.hsts_max_age", "headers.hsts_presence"}) ||
		!reflect.DeepEqual(hsts.AffectedURLs, []string{"https://a.example/", "https://b.example/"}) {
		t.Fatalf("HSTS deduction = %#v", hsts)
	}
}

func TestCalculateClampsAndOrdersCategories(t *testing.T) {
	input := make([]findings.Finding, 0, 8)
	for index := 0; index < 8; index++ {
		input = append(input, findings.Finding{
			RuleID:   "tls.issue_" + string(rune('a'+index)),
			Category: "tls", Severity: findings.SeverityCritical,
		})
	}
	result := Calculate(input)
	if result.OverallScore != 0 || len(result.CategoryScores) != 6 {
		t.Fatalf("result = %#v", result)
	}
	for index, category := range Categories {
		if result.CategoryScores[index].Category != category {
			t.Fatalf("category order = %#v", result.CategoryScores)
		}
	}
	if result.CategoryScores[5].Score != 0 || result.CategoryScores[0].Score != 100 {
		t.Fatalf("category scores = %#v", result.CategoryScores)
	}
}

func TestCalculateUsesExplicitSplitHeaderMappings(t *testing.T) {
	tests := []struct {
		ruleID   string
		category string
		want     Category
	}{
		{"headers.hsts_presence", "headers", TransportSecurity},
		{"headers.content_type_options", "headers", BrowserProtections},
		{"headers.referrer_policy", "headers", BrowserProtections},
		{"headers.x_frame_options", "headers", BrowserProtections},
		{"headers.server_disclosure", "headers", InformationExposure},
		{"headers.x_powered_by_disclosure", "headers", InformationExposure},
		{"csp.unsafe_eval", "csp", BrowserProtections},
		{"cookie.missing_http_only", "cookie", CookieSecurity},
		{"cors.wildcard_origin", "cors", CrossOriginSecurity},
		{"tls.expired", "tls", TLSConfiguration},
		{"transport.https_downgrade", "transport", TransportSecurity},
	}
	for _, test := range tests {
		t.Run(test.ruleID, func(t *testing.T) {
			result := Calculate([]findings.Finding{{
				RuleID: test.ruleID, Category: test.category, Severity: findings.SeverityLow,
			}})
			if len(result.Deductions) != 1 || result.Deductions[0].Category != test.want {
				t.Fatalf("deductions = %#v, want category %s", result.Deductions, test.want)
			}
		})
	}
}
