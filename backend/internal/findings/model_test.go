package findings

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNewSanitisesBoundedFinding(t *testing.T) {
	item, err := New("headers.csp", "1.2.0", validDraft())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if item.AffectedURL != "https://example.com/path" {
		t.Fatalf("affected URL = %q", item.AffectedURL)
	}
	if item.Evidence["Set-Cookie"] != "[REDACTED]" ||
		item.Evidence["detail"] != "[REDACTED]" {
		t.Fatalf("evidence was not redacted: %#v", item.Evidence)
	}
	if item.Title != "Missing CSP" || item.Explanation != "Lineone" {
		t.Fatalf("control characters were not removed: %#v", item)
	}
	if len(item.References) != 1 || item.References[0] != "https://owasp.org/reference" {
		t.Fatalf("references = %#v", item.References)
	}
}

func TestNewRedactsCookieValueAtFindingBoundary(t *testing.T) {
	const sentinel = "COOKIE_FINDING_SENTINEL_b61a"
	draft := validDraft()
	draft.Evidence = map[string]string{
		"set_cookie":   "session=" + sentinel,
		"name":         "session",
		"source_url":   "https://example.com/path",
		"secure":       "false",
		"http_only":    "true",
		"same_site":    "lax",
		"path_scope":   "/",
		"domain_scope": "host-only",
	}
	item, err := New("cookie.missing_secure", "1.0.0", draft)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	if strings.Contains(string(encoded), sentinel) || item.Evidence["set_cookie"] != "[REDACTED]" ||
		item.Evidence["source_url"] != "https://example.com/path" {
		t.Fatalf("finding boundary did not redact cookie value safely: %s", encoded)
	}
}

func TestNewRejectsMalformedOrAbsentFields(t *testing.T) {
	tests := []struct {
		name    string
		ruleID  string
		version string
		mutate  func(*Draft)
	}{
		{"rule ID", "Bad ID", "1", func(*Draft) {}},
		{"version", "good-id", "bad version", func(*Draft) {}},
		{"title", "good-id", "1", func(draft *Draft) { draft.Title = "\r\n" }},
		{"category", "good-id", "1", func(draft *Draft) { draft.Category = "bad category" }},
		{"severity", "good-id", "1", func(draft *Draft) { draft.Severity = "urgent" }},
		{"confidence", "good-id", "1", func(draft *Draft) { draft.Confidence = "certain" }},
		{"URL", "good-id", "1", func(draft *Draft) { draft.AffectedURL = "/relative" }},
		{"evidence", "good-id", "1", func(draft *Draft) { draft.Evidence = nil }},
		{"explanation", "good-id", "1", func(draft *Draft) { draft.Explanation = "" }},
		{"impact", "good-id", "1", func(draft *Draft) { draft.Impact = "" }},
		{"remediation", "good-id", "1", func(draft *Draft) { draft.Remediation = "" }},
		{"references", "good-id", "1", func(draft *Draft) { draft.References = nil }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			draft := validDraft()
			test.mutate(&draft)
			if _, err := New(test.ruleID, test.version, draft); !errors.Is(err, ErrInvalid) {
				t.Fatalf("New() error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestNewEnforcesLimits(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Draft)
	}{
		{"title", func(draft *Draft) { draft.Title = strings.Repeat("界", MaxTitleLength+1) }},
		{"evidence count", func(draft *Draft) {
			draft.Evidence = make(map[string]string, MaxEvidenceItems+1)
			for index := 0; index <= MaxEvidenceItems; index++ {
				draft.Evidence[string(rune('a'+index))] = "value"
			}
		}},
		{"evidence value", func(draft *Draft) {
			draft.Evidence = map[string]string{"value": strings.Repeat("v", MaxEvidenceValueLength+1)}
		}},
		{"narrative", func(draft *Draft) { draft.Impact = strings.Repeat("i", MaxNarrativeLength+1) }},
		{"references", func(draft *Draft) {
			draft.References = make([]string, MaxReferences+1)
			for index := range draft.References {
				draft.References[index] = "https://example.com/" + strings.Repeat("x", index+1)
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			draft := validDraft()
			test.mutate(&draft)
			if _, err := New("test.rule", "1", draft); !errors.Is(err, ErrInvalid) {
				t.Fatalf("New() error = %v, want ErrInvalid", err)
			}
		})
	}
}

func validDraft() Draft {
	return Draft{
		Title: " Missing CSP ", Category: "headers", Severity: SeverityHigh, Confidence: ConfidenceHigh,
		AffectedURL: "https://example.com/path?session=secret#fragment",
		Evidence: map[string]string{
			"Set-Cookie": "session=secret",
			"detail":     "authorization: bearer-secret safe",
		},
		Explanation: "Line\r\none", Impact: "Browser protections are reduced.",
		Remediation: "Set a restrictive policy.",
		References: []string{
			"https://owasp.org/reference?tracking=value#section",
			"https://owasp.org/reference",
		},
	}
}
