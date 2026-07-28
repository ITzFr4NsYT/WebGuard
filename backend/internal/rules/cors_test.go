package rules

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/cors"
)

func TestCORSPublicWildcardIsContextual(t *testing.T) {
	input := corsRuleContext(
		map[string][]string{"Access-Control-Allow-Origin": {"*"}},
		cors.Probe{
			Method: http.MethodGet, StatusCode: http.StatusOK,
			Response: cors.ResponseMetadata{AllowOrigin: []string{"*"}},
		},
		cors.Probe{
			Method: http.MethodOptions, StatusCode: http.StatusNoContent,
			Response: cors.ResponseMetadata{
				AllowOrigin:  []string{"*"},
				AllowMethods: []string{"GET"},
				AllowHeaders: []string{"Content-Type"},
			},
		},
	)

	got := evaluateProductionRule(t, "cors.wildcard_origin", input)
	assertProductionResult(t, got, 1, findings.SeverityInfo, map[string]string{
		"probe_method": http.MethodGet,
		"probe_origin": cors.AttackerOrigin,
	})
	if !strings.Contains(got[0].Explanation, "credential-free and unauthenticated") ||
		!strings.Contains(got[0].Explanation, "GET with Origin: "+cors.AttackerOrigin) {
		t.Fatalf("wildcard finding overstates or omits context: %#v", got[0])
	}

	for _, ruleID := range []string{
		"cors.attacker_origin_reflection",
		"cors.credentials_enabled",
		"cors.missing_vary_origin",
		"cors.broad_allowed_methods",
		"cors.broad_allowed_headers",
		"cors.inconsistent_preflight",
	} {
		if result := evaluateProductionRule(t, ruleID, input); len(result) != 0 {
			t.Fatalf("%s produced false positive for intentional public CORS: %#v", ruleID, result)
		}
	}
}

func TestCORSCredentialedReflectionRaisesSeverityWithoutClaimingProof(t *testing.T) {
	reflected := cors.ResponseMetadata{
		AllowOrigin:      []string{cors.AttackerOrigin},
		AllowCredentials: []string{"true"},
		Vary:             []string{"Accept-Encoding, Origin"},
	}
	input := corsRuleContext(
		nil,
		cors.Probe{Method: http.MethodGet, StatusCode: http.StatusOK, Response: reflected},
		cors.Probe{
			Method: http.MethodOptions, StatusCode: http.StatusNoContent,
			Response: cors.ResponseMetadata{
				AllowOrigin:      reflected.AllowOrigin,
				AllowCredentials: reflected.AllowCredentials,
				AllowMethods:     []string{"GET, POST, DELETE"},
				AllowHeaders:     []string{"Content-Type, Authorization"},
				Vary:             reflected.Vary,
			},
		},
	)

	for _, test := range []struct {
		id       string
		severity findings.Severity
		key      string
		value    string
	}{
		{"cors.attacker_origin_reflection", findings.SeverityHigh, "probe_method", http.MethodGet},
		{"cors.credentials_enabled", findings.SeverityHigh, "probe_method", http.MethodGet},
		{"cors.broad_allowed_methods", findings.SeverityMedium, "broad_methods", "POST,DELETE"},
		{"cors.broad_allowed_headers", findings.SeverityMedium, "broad_headers", "AUTHORIZATION"},
	} {
		got := evaluateProductionRule(t, test.id, input)
		assertProductionResult(t, got, 1, test.severity, map[string]string{test.key: test.value})
		rendered := got[0].Explanation + " " + got[0].Impact
		if !strings.Contains(rendered, cors.AttackerOrigin) ||
			!strings.Contains(rendered, "credential") ||
			!strings.Contains(rendered, "route") {
			t.Fatalf("%s finding lacks probe limitations: %#v", test.id, got[0])
		}
	}
	if got := evaluateProductionRule(t, "cors.missing_vary_origin", input); len(got) != 0 {
		t.Fatalf("Vary: Origin was not honored: %#v", got)
	}
	if got := evaluateProductionRule(t, "cors.inconsistent_preflight", input); len(got) != 0 {
		t.Fatalf("consistent credentialed responses were flagged: %#v", got)
	}
}

func TestCORSWildcardCredentialsNotesBrowserRejection(t *testing.T) {
	input := corsRuleContext(nil, cors.Probe{
		Method: http.MethodGet, StatusCode: http.StatusOK,
		Response: cors.ResponseMetadata{
			AllowOrigin:      []string{"*"},
			AllowCredentials: []string{"true"},
		},
	})
	for _, id := range []string{"cors.wildcard_origin", "cors.credentials_enabled"} {
		got := evaluateProductionRule(t, id, input)
		assertProductionResult(t, got, 1, findings.SeverityLow, nil)
		rendered := strings.ToLower(got[0].Explanation + " " + got[0].Impact)
		if !strings.Contains(rendered, "browsers reject") ||
			strings.Contains(rendered, "credentialed data exposure.") && !strings.Contains(rendered, "not evidence") {
			t.Fatalf("%s made a false credentialed-exposure claim: %#v", id, got[0])
		}
		if got[0].Severity == findings.SeverityCritical {
			t.Fatalf("%s wildcard combination was critical", id)
		}
	}
}

func TestCORSMissingVaryComparesBaselineAndGET(t *testing.T) {
	input := corsRuleContext(nil, cors.Probe{
		Method: http.MethodGet, StatusCode: http.StatusOK,
		Response: cors.ResponseMetadata{
			AllowOrigin:      []string{cors.AttackerOrigin},
			AllowCredentials: []string{"true"},
		},
	})
	got := evaluateProductionRule(t, "cors.missing_vary_origin", input)
	assertProductionResult(t, got, 1, findings.SeverityMedium, map[string]string{
		"baseline_method": http.MethodGet,
		"baseline_origin": "(none)",
		"probe_method":    http.MethodGet,
		"probe_origin":    cors.AttackerOrigin,
		"vary_origin":     "false",
	})
	if !strings.Contains(got[0].Explanation, "no-Origin final response") {
		t.Fatalf("missing baseline comparison: %#v", got[0])
	}
}

func TestCORSInconsistentPreflightRequiresBothProbes(t *testing.T) {
	complete := corsRuleContext(
		nil,
		cors.Probe{
			Method: http.MethodGet, StatusCode: http.StatusOK,
			Response: cors.ResponseMetadata{
				AllowOrigin:      []string{cors.AttackerOrigin},
				AllowCredentials: []string{"true"},
			},
		},
		cors.Probe{
			Method: http.MethodOptions, StatusCode: http.StatusForbidden,
			Response: cors.ResponseMetadata{},
		},
	)
	got := evaluateProductionRule(t, "cors.inconsistent_preflight", complete)
	assertProductionResult(t, got, 1, findings.SeverityLow, map[string]string{
		"probe_method":           http.MethodOptions,
		"probe_origin":           cors.AttackerOrigin,
		"origin_consistent":      "false",
		"credentials_consistent": "false",
	})
	if !strings.Contains(got[0].Explanation, "requested method GET and header Content-Type") {
		t.Fatalf("preflight finding omitted exact request: %#v", got[0])
	}

	partial := complete
	partial.CORS.Availability = cors.AvailabilityPartial
	partial.CORS.Probes = partial.CORS.Probes[:1]
	if got := evaluateProductionRule(t, "cors.inconsistent_preflight", partial); len(got) != 0 {
		t.Fatalf("missing OPTIONS probe was treated as evidence: %#v", got)
	}
}

func TestCORSRulesSafelySkipUnavailableOrRequiredMissingObservations(t *testing.T) {
	input := corsRuleContext(nil)
	input.CORS = cors.Observation{
		Availability:      cors.AvailabilityUnavailable,
		RequestsAttempted: cors.MaximumRequests,
		Probes: []cors.Probe{{
			Method: http.MethodGet,
			Response: cors.ResponseMetadata{
				AllowOrigin:      []string{cors.AttackerOrigin},
				AllowCredentials: []string{"true"},
			},
		}},
	}
	for _, rule := range corsProductionRules() {
		got := evaluateProductionRule(t, rule.Metadata().ID, input)
		if len(got) != 0 {
			t.Fatalf("%s used unavailable probe data: %#v", rule.Metadata().ID, got)
		}
	}

	partial := corsRuleContext(nil, cors.Probe{
		Method: http.MethodOptions, StatusCode: http.StatusNoContent,
		Response: cors.ResponseMetadata{AllowMethods: []string{"DELETE"}},
	})
	partial.CORS.Availability = cors.AvailabilityPartial
	if got := evaluateProductionRule(t, "cors.broad_allowed_methods", partial); len(got) != 1 {
		t.Fatalf("available OPTIONS-only check was skipped: %#v", got)
	}
	if got := evaluateProductionRule(t, "cors.missing_vary_origin", partial); len(got) != 0 {
		t.Fatalf("GET-dependent check ran without GET: %#v", got)
	}
}

func TestCORSRulesBoundHostileValuesAndRemainDeterministic(t *testing.T) {
	hostile := strings.Repeat("DELETE,\r\nAuthorization=SECRET,", 200)
	values := make([]string, cors.MaximumHeaderValues+20)
	for index := range values {
		values[index] = hostile
	}
	input := corsRuleContext(
		map[string][]string{
			"Access-Control-Allow-Origin":      values,
			"Access-Control-Allow-Credentials": values,
			"Vary":                             values,
		},
		cors.Probe{
			Method: http.MethodGet, StatusCode: 999,
			Response: cors.ResponseMetadata{
				AllowOrigin:      values,
				AllowCredentials: values,
				Vary:             values,
			},
		},
		cors.Probe{
			Method: http.MethodOptions, StatusCode: -1,
			Response: cors.ResponseMetadata{
				AllowOrigin:  values,
				AllowMethods: values,
				AllowHeaders: values,
			},
		},
	)

	registry, err := NewRegistry(corsProductionRules()...)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	executor, err := NewExecutor(registry)
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	first, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("first Execute: %v", err)
	}
	second, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("second Execute: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("hostile input produced non-deterministic results: %#v / %#v", first, second)
	}
	encoded := ""
	for _, finding := range first {
		for key, value := range finding.Evidence {
			encoded += key + value
			if len([]rune(value)) > findings.MaxEvidenceValueLength {
				t.Fatalf("unbounded evidence in %s: %d runes", finding.RuleID, len([]rune(value)))
			}
		}
	}
	if strings.Contains(encoded, "SECRET") || strings.ContainsAny(encoded, "\r\n") {
		t.Fatalf("hostile header data reached evidence: %q", encoded)
	}
}

func TestCORSRuleEvaluationHonoursCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, rule := range corsProductionRules() {
		if drafts, err := rule.Evaluate(ctx, corsRuleContext(nil)); err == nil || drafts != nil {
			t.Fatalf("%s cancelled evaluation = %#v, %v", rule.Metadata().ID, drafts, err)
		}
	}
}

func TestCORSProductionMetadataAndResultsNeverUseCriticalSeverity(t *testing.T) {
	input := corsRuleContext(
		map[string][]string{
			"Access-Control-Allow-Origin":      {"*"},
			"Access-Control-Allow-Credentials": {"true"},
		},
		cors.Probe{
			Method: http.MethodGet, StatusCode: http.StatusOK,
			Response: cors.ResponseMetadata{
				AllowOrigin:      []string{cors.AttackerOrigin},
				AllowCredentials: []string{"true"},
			},
		},
		cors.Probe{
			Method: http.MethodOptions, StatusCode: http.StatusNoContent,
			Response: cors.ResponseMetadata{
				AllowOrigin:      []string{cors.AttackerOrigin},
				AllowCredentials: []string{"true"},
				AllowMethods:     []string{"*"},
				AllowHeaders:     []string{"*"},
			},
		},
	)
	for _, rule := range corsProductionRules() {
		if rule.Metadata().DefaultSeverity == findings.SeverityCritical {
			t.Fatalf("%s has critical default severity", rule.Metadata().ID)
		}
		for _, finding := range evaluateProductionRule(t, rule.Metadata().ID, input) {
			if finding.Severity == findings.SeverityCritical {
				t.Fatalf("%s emitted critical severity: %#v", rule.Metadata().ID, finding)
			}
		}
	}
}

func corsRuleContext(baselineHeaders map[string][]string, probes ...cors.Probe) EvaluationContext {
	availability := cors.AvailabilityComplete
	if len(probes) < cors.MaximumRequests {
		availability = cors.AvailabilityPartial
	}
	return EvaluationContext{
		InitialURL: "https://example.com/start",
		FinalURL:   "https://example.com/api/resource?private=removed",
		Transactions: []Transaction{{
			Sequence:        0,
			RequestURL:      "https://example.com/api/resource?private=removed",
			Method:          http.MethodGet,
			ResponseStatus:  http.StatusOK,
			ResponseHeaders: baselineHeaders,
			TLSUsed:         true,
		}},
		CORS: cors.Observation{
			Availability:      availability,
			RequestsAttempted: len(probes),
			Probes:            probes,
		},
	}
}
