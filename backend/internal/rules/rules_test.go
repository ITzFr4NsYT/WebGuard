package rules

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/cookie"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

type sampleRule struct {
	metadata Metadata
	drafts   []findings.Draft
	err      error
	calls    *int
}

func (rule sampleRule) Metadata() Metadata {
	return rule.metadata
}

func (rule sampleRule) Evaluate(_ context.Context, input EvaluationContext) ([]findings.Draft, error) {
	if rule.calls != nil {
		*rule.calls++
	}
	if len(input.Transactions) > 0 {
		input.Transactions[0].ResponseHeaders["Mutated"] = []string{"only local copy"}
		if len(input.Transactions[0].Cookies) > 0 {
			input.Transactions[0].Cookies[0].Name = "mutated"
			if len(input.Transactions[0].Cookies[0].ConflictingAttributes) > 0 {
				input.Transactions[0].Cookies[0].ConflictingAttributes[0] = "mutated"
			}
		}
	}
	if len(input.CertificateObservations) > 0 {
		input.CertificateObservations[0].Subject = "mutated"
		if len(input.CertificateObservations[0].DNSNames) > 0 {
			input.CertificateObservations[0].DNSNames[0] = "mutated.example"
		}
	}
	return append([]findings.Draft(nil), rule.drafts...), rule.err
}

func TestRegistryRejectsInvalidAndDuplicateMetadata(t *testing.T) {
	validMetadata := sampleMetadata("sample.rule", "1.0.0")
	valid := sampleRule{metadata: validMetadata}
	invalid := func(change func(*Metadata)) Rule {
		metadata := sampleMetadata("sample.rule", "1.0.0")
		change(&metadata)
		return sampleRule{metadata: metadata}
	}
	tests := []struct {
		name  string
		rules []Rule
		want  error
	}{
		{"nil rule", []Rule{nil}, ErrInvalid},
		{"missing ID", []Rule{invalid(func(metadata *Metadata) { metadata.ID = "" })}, ErrInvalid},
		{"missing version", []Rule{invalid(func(metadata *Metadata) { metadata.Version = "" })}, ErrInvalid},
		{"missing title", []Rule{invalid(func(metadata *Metadata) { metadata.Title = "" })}, ErrInvalid},
		{"missing category", []Rule{invalid(func(metadata *Metadata) { metadata.Category = "" })}, ErrInvalid},
		{"missing severity", []Rule{invalid(func(metadata *Metadata) { metadata.DefaultSeverity = "" })}, ErrInvalid},
		{"missing description", []Rule{invalid(func(metadata *Metadata) { metadata.Description = "" })}, ErrInvalid},
		{"missing remediation", []Rule{invalid(func(metadata *Metadata) { metadata.Remediation = "" })}, ErrInvalid},
		{"missing references", []Rule{invalid(func(metadata *Metadata) { metadata.References = nil })}, ErrInvalid},
		{"malformed ID", []Rule{invalid(func(metadata *Metadata) { metadata.ID = "Sample Rule" })}, ErrInvalid},
		{"malformed category", []Rule{invalid(func(metadata *Metadata) { metadata.Category = "not valid" })}, ErrInvalid},
		{"malformed reference", []Rule{invalid(func(metadata *Metadata) { metadata.References = []string{"file:///private"} })}, ErrInvalid},
		{"oversized title", []Rule{invalid(func(metadata *Metadata) { metadata.Title = strings.Repeat("x", findings.MaxTitleLength+1) })}, ErrInvalid},
		{"duplicate setting", []Rule{invalid(func(metadata *Metadata) {
			metadata.EvaluationConfiguration = EvaluationConfiguration{{Name: "threshold", Value: "1"}, {Name: "threshold", Value: "2"}}
		})}, ErrInvalid},
		{"control in setting", []Rule{invalid(func(metadata *Metadata) {
			metadata.EvaluationConfiguration = EvaluationConfiguration{{Name: "threshold", Value: "1\n2"}}
		})}, ErrInvalid},
		{"secret setting name", []Rule{invalid(func(metadata *Metadata) {
			metadata.EvaluationConfiguration = EvaluationConfiguration{{Name: "api_key", Value: "do-not-store"}}
		})}, ErrInvalid},
		{"inline secret setting", []Rule{invalid(func(metadata *Metadata) {
			metadata.EvaluationConfiguration = EvaluationConfiguration{{Name: "header", Value: "token=do-not-store"}}
		})}, ErrInvalid},
		{"duplicate", []Rule{valid, valid}, ErrDuplicate},
		{
			"multiple active versions",
			[]Rule{valid, sampleRule{metadata: sampleMetadata("sample.rule", "2.0.0")}},
			ErrDuplicate,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewRegistry(test.rules...); !errors.Is(err, test.want) {
				t.Fatalf("NewRegistry() error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestRegistrySnapshotsAndClonesMetadata(t *testing.T) {
	metadata := sampleMetadata("sample.rule", "1.0.0")
	metadata.Title = " Sample title\n"
	metadata.Category = "Sample"
	metadata.EvaluationConfiguration = EvaluationConfiguration{
		{Name: "z-last", Value: " 2 "},
		{Name: "a-first", Value: " 1 "},
	}
	rule := &mutableMetadataRule{
		metadata: &metadata,
		drafts:   []findings.Draft{sampleDraft("Snapshot", "https://example.com/")},
	}
	registry, err := NewRegistry(rule)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}

	metadata.References[0] = "https://attacker.invalid/"
	metadata.EvaluationConfiguration[0].Value = "changed"
	metadata.Title = "Changed"
	metadata.ID = "changed.rule"
	metadata.Version = "9"
	first := registry.Metadata()
	if len(first) != 1 || first[0].Title != "Sample title" ||
		first[0].References[0] != "https://example.com/rule" ||
		first[0].EvaluationConfiguration[0] != (EvaluationSetting{Name: "a-first", Value: "1"}) ||
		first[0].EvaluationConfiguration[1] != (EvaluationSetting{Name: "z-last", Value: "2"}) {
		t.Fatalf("metadata snapshot = %#v", first)
	}

	first[0].References[0] = "https://mutated.invalid/"
	first[0].EvaluationConfiguration[0].Value = "mutated"
	second := registry.Metadata()
	if second[0].References[0] != "https://example.com/rule" ||
		second[0].EvaluationConfiguration[0].Value != "1" {
		t.Fatalf("registry metadata was mutated through accessor: %#v", second)
	}

	executor, _ := NewExecutor(registry)
	results, err := executor.Execute(context.Background(), EvaluationContext{})
	if err != nil || len(results) != 1 ||
		results[0].RuleID != "sample.rule" || results[0].RuleVersion != "1.0.0" {
		t.Fatalf("Execute() used mutable rule metadata: %#v, %v", results, err)
	}
}

type mutableMetadataRule struct {
	metadata *Metadata
	drafts   []findings.Draft
}

func (rule *mutableMetadataRule) Metadata() Metadata {
	return *rule.metadata
}

func (rule *mutableMetadataRule) Evaluate(context.Context, EvaluationContext) ([]findings.Draft, error) {
	return append([]findings.Draft(nil), rule.drafts...), nil
}

func TestExecutorIsDeterministicAndRequiresEvidence(t *testing.T) {
	later := sampleRule{
		metadata: sampleMetadata("z.rule", "2"),
		drafts:   []findings.Draft{sampleDraft("Z result", "https://example.com/z")},
	}
	earlierDrafts := []findings.Draft{
		sampleDraft("Second", "https://example.com/b"),
		sampleDraft("First", "https://example.com/a"),
	}
	earlier := sampleRule{metadata: sampleMetadata("a.rule", "1"), drafts: earlierDrafts}
	registry, err := NewRegistry(later, earlier)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	executor, err := NewExecutor(registry)
	if err != nil {
		t.Fatalf("NewExecutor() error = %v", err)
	}
	input := EvaluationContext{Transactions: []Transaction{{
		ResponseHeaders: map[string][]string{"Original": {"value"}},
		Cookies: []cookie.Observation{{
			Name: "session", ConflictingAttributes: []string{"domain"},
		}},
	}}, CertificateObservations: []certificate.Observation{{
		Subject: "CN=example.com", DNSNames: []string{"example.com"},
	}}}
	first, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	second, err := executor.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("Execute() repeat error = %v", err)
	}
	if len(first) != 3 || first[0].RuleID != "a.rule" || first[0].Title != "First" ||
		first[1].Title != "Second" || first[2].RuleID != "z.rule" {
		t.Fatalf("finding order = %#v", first)
	}
	for index := range first {
		if first[index].Sequence != index || first[index].RuleID != second[index].RuleID ||
			first[index].Title != second[index].Title {
			t.Fatalf("non-deterministic results: first=%#v second=%#v", first, second)
		}
	}
	if _, mutated := input.Transactions[0].ResponseHeaders["Mutated"]; mutated {
		t.Fatal("rule mutated the caller's evaluation context")
	}
	if input.Transactions[0].Cookies[0].Name != "session" ||
		input.Transactions[0].Cookies[0].ConflictingAttributes[0] != "domain" {
		t.Fatal("rule mutated the caller's cookie observations")
	}
	if input.CertificateObservations[0].Subject != "CN=example.com" ||
		input.CertificateObservations[0].DNSNames[0] != "example.com" {
		t.Fatal("rule mutated the caller's TLS certificate observations")
	}

	noEvidence := sampleRule{
		metadata: sampleMetadata("bad.rule", "1"),
		drafts:   []findings.Draft{sampleDraft("Bad", "https://example.com/")},
	}
	noEvidence.drafts[0].Evidence = nil
	badRegistry, _ := NewRegistry(noEvidence)
	badExecutor, _ := NewExecutor(badRegistry)
	if _, err := badExecutor.Execute(context.Background(), EvaluationContext{}); !errors.Is(err, ErrEvaluate) {
		t.Fatalf("Execute(no evidence) error = %v, want ErrEvaluate", err)
	}
}

func TestExecutorSkipsDisabledRules(t *testing.T) {
	enabledCalls := 0
	disabledCalls := 0
	enabled := sampleRule{
		metadata: sampleMetadata("same.rule", "2"),
		drafts:   []findings.Draft{sampleDraft("Enabled", "https://example.com/")},
		calls:    &enabledCalls,
	}
	disabledMetadata := sampleMetadata("same.rule", "1")
	disabledMetadata.Enabled = false
	disabled := sampleRule{
		metadata: disabledMetadata,
		drafts:   []findings.Draft{sampleDraft("Disabled", "https://example.com/")},
		calls:    &disabledCalls,
	}
	registry, err := NewRegistry(disabled, enabled)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	executor, _ := NewExecutor(registry)
	results, err := executor.Execute(context.Background(), EvaluationContext{})
	if err != nil || len(results) != 1 || results[0].Title != "Enabled" {
		t.Fatalf("Execute() = %#v, %v", results, err)
	}
	if enabledCalls != 1 || disabledCalls != 0 {
		t.Fatalf("evaluation calls enabled=%d disabled=%d", enabledCalls, disabledCalls)
	}
}

func TestExecutorHandlesEmptyRegistryAndRuleFailures(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	executor, _ := NewExecutor(registry)
	results, err := executor.Execute(context.Background(), EvaluationContext{})
	if err != nil || results == nil || len(results) != 0 {
		t.Fatalf("Execute(empty) = %#v, %v", results, err)
	}

	failing, _ := NewRegistry(sampleRule{
		metadata: sampleMetadata("failing.rule", "1"),
		err:      errors.New("cookie=session-secret"),
	})
	failingExecutor, _ := NewExecutor(failing)
	if _, err := failingExecutor.Execute(context.Background(), EvaluationContext{}); !errors.Is(err, ErrEvaluate) ||
		err.Error() != "rule evaluation failed: failing.rule@1" {
		t.Fatalf("safe failure = %v", err)
	}
}

func sampleMetadata(id, version string) Metadata {
	return Metadata{
		ID: id, Version: version, Title: "Sample rule", Category: "sample",
		DefaultSeverity: findings.SeverityMedium,
		Description:     "Detects a sample condition.",
		EvaluationConfiguration: EvaluationConfiguration{
			{Name: "threshold", Value: "1"},
		},
		Remediation: "Resolve the sample condition.",
		References:  []string{"https://example.com/rule?tracking=removed"},
		Enabled:     true,
	}
}

func sampleDraft(title, affectedURL string) findings.Draft {
	return findings.Draft{
		Title: title, Category: "sample", Severity: findings.SeverityMedium,
		Confidence: findings.ConfidenceHigh, AffectedURL: affectedURL,
		Evidence: map[string]string{"observation": title}, Explanation: "A sample explanation.",
		Impact: "A sample impact.", Remediation: "A sample remediation.",
		References: []string{"https://example.com/reference"},
	}
}
