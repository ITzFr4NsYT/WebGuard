package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/cookie"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/cors"
)

var (
	ErrInvalid   = errors.New("invalid rule")
	ErrDuplicate = errors.New("duplicate rule metadata")
	ErrEvaluate  = errors.New("rule evaluation failed")

	configurationNamePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)
	inlineSecretPattern      = regexp.MustCompile(`(?i)\b(cookie|authorization|token|api[-_ ]?key|secret|password)\s*[:=]\s*[^\s,;]+`)
)

const (
	MaxEvaluationSettings    = 32
	MaxEvaluationNameLength  = 64
	MaxEvaluationValueLength = 1024
	MaxEvaluationJSONBytes   = 16384
)

type EvaluationSetting struct {
	Name  string
	Value string
}

type EvaluationConfiguration []EvaluationSetting

type Metadata struct {
	ID                      string
	Version                 string
	Title                   string
	Category                string
	DefaultSeverity         findings.Severity
	Description             string
	EvaluationConfiguration EvaluationConfiguration
	Remediation             string
	References              []string
	Enabled                 bool
}

type Transaction struct {
	Sequence          int
	RequestURL        string
	Method            string
	ResolvedIP        netip.Addr
	ResponseStatus    int
	ResponseHeaders   map[string][]string
	Cookies           []cookie.Observation
	ResponseTimestamp time.Time
	RedirectLocation  string
	Duration          time.Duration
	TLSUsed           bool
	CrossHost         bool
	HTTPSDowngrade    bool
}

type EvaluationContext struct {
	InitialURL              string
	FinalURL                string
	Transactions            []Transaction
	CertificateObservations []certificate.Observation
	CORS                    cors.Observation
}

type Rule interface {
	Metadata() Metadata
	Evaluate(context.Context, EvaluationContext) ([]findings.Draft, error)
}

type Registry struct {
	entries []registeredRule
}

type registeredRule struct {
	metadata Metadata
	rule     Rule
}

func NewRegistry(configured ...Rule) (*Registry, error) {
	registry := &Registry{entries: make([]registeredRule, 0, len(configured))}
	seen := make(map[string]struct{}, len(configured))
	for _, rule := range configured {
		if rule == nil {
			return nil, ErrInvalid
		}
		metadata, ok := cleanMetadata(rule.Metadata())
		if !ok {
			return nil, ErrInvalid
		}
		if metadata.Enabled {
			if _, exists := seen[metadata.ID]; exists {
				return nil, ErrDuplicate
			}
			seen[metadata.ID] = struct{}{}
		}
		registry.entries = append(registry.entries, registeredRule{metadata: metadata, rule: rule})
	}
	slices.SortStableFunc(registry.entries, func(left, right registeredRule) int {
		if compared := strings.Compare(left.metadata.ID, right.metadata.ID); compared != 0 {
			return compared
		}
		return strings.Compare(left.metadata.Version, right.metadata.Version)
	})
	return registry, nil
}

func (registry *Registry) Rules() []Rule {
	if registry == nil {
		return nil
	}
	result := make([]Rule, 0, len(registry.entries))
	for _, entry := range registry.entries {
		result = append(result, entry.rule)
	}
	return result
}

func (registry *Registry) Metadata() []Metadata {
	if registry == nil {
		return nil
	}
	result := make([]Metadata, 0, len(registry.entries))
	for _, entry := range registry.entries {
		result = append(result, cloneMetadata(entry.metadata))
	}
	return result
}

type Executor struct {
	registry *Registry
}

func NewExecutor(registry *Registry) (*Executor, error) {
	if registry == nil {
		return nil, ErrInvalid
	}
	return &Executor{registry: registry}, nil
}

func (executor *Executor) Execute(ctx context.Context, input EvaluationContext) ([]findings.Finding, error) {
	if executor == nil || executor.registry == nil || ctx == nil {
		return nil, ErrInvalid
	}
	results := make([]findings.Finding, 0)
	for _, entry := range executor.registry.entries {
		if !entry.metadata.Enabled {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		metadata := entry.metadata
		drafts, err := safelyEvaluate(entry.rule, ctx, cloneContext(input))
		if err != nil {
			return nil, fmt.Errorf("%w: %s@%s", ErrEvaluate, metadata.ID, metadata.Version)
		}
		ruleFindings := make([]findings.Finding, 0, len(drafts))
		for _, draft := range drafts {
			item, err := findings.New(metadata.ID, metadata.Version, draft)
			if err != nil {
				return nil, fmt.Errorf("%w: %s@%s: %w", ErrEvaluate, metadata.ID, metadata.Version, err)
			}
			ruleFindings = append(ruleFindings, item)
		}
		slices.SortStableFunc(ruleFindings, compareFindings)
		results = append(results, ruleFindings...)
	}
	for index := range results {
		results[index].Sequence = index
	}
	return results, nil
}

func safelyEvaluate(rule Rule, ctx context.Context, input EvaluationContext) (drafts []findings.Draft, err error) {
	defer func() {
		if recover() != nil {
			err = ErrEvaluate
		}
	}()
	return rule.Evaluate(ctx, input)
}

func cloneContext(input EvaluationContext) EvaluationContext {
	result := EvaluationContext{
		InitialURL:              input.InitialURL,
		FinalURL:                input.FinalURL,
		Transactions:            make([]Transaction, len(input.Transactions)),
		CertificateObservations: certificate.CloneObservations(input.CertificateObservations),
		CORS:                    cors.CloneObservation(input.CORS),
	}
	for index, transaction := range input.Transactions {
		result.Transactions[index] = transaction
		result.Transactions[index].ResponseHeaders = make(map[string][]string, len(transaction.ResponseHeaders))
		for name, values := range transaction.ResponseHeaders {
			result.Transactions[index].ResponseHeaders[name] = append([]string(nil), values...)
		}
		result.Transactions[index].Cookies = cookie.CloneObservations(transaction.Cookies)
	}
	return result
}

func compareFindings(left, right findings.Finding) int {
	for _, compared := range []int{
		strings.Compare(left.AffectedURL, right.AffectedURL),
		strings.Compare(left.Title, right.Title),
		strings.Compare(left.Category, right.Category),
		strings.Compare(string(left.Severity), string(right.Severity)),
		strings.Compare(string(left.Confidence), string(right.Confidence)),
		strings.Compare(left.Explanation, right.Explanation),
		strings.Compare(left.Impact, right.Impact),
		strings.Compare(left.Remediation, right.Remediation),
	} {
		if compared != 0 {
			return compared
		}
	}
	leftEvidence, _ := json.Marshal(left.Evidence)
	rightEvidence, _ := json.Marshal(right.Evidence)
	if compared := strings.Compare(string(leftEvidence), string(rightEvidence)); compared != 0 {
		return compared
	}
	leftReferences, _ := json.Marshal(left.References)
	rightReferences, _ := json.Marshal(right.References)
	return strings.Compare(string(leftReferences), string(rightReferences))
}

func cleanMetadata(metadata Metadata) (Metadata, bool) {
	placeholder := findings.Draft{
		Title: metadata.Title, Category: metadata.Category, Severity: metadata.DefaultSeverity,
		Confidence: findings.ConfidenceHigh, AffectedURL: "https://example.invalid/",
		Evidence: map[string]string{"metadata": "validated"}, Explanation: metadata.Description,
		Impact: metadata.Description, Remediation: metadata.Remediation, References: metadata.References,
	}
	validated, err := findings.New(metadata.ID, metadata.Version, placeholder)
	if err != nil {
		return Metadata{}, false
	}
	configuration, ok := cleanEvaluationConfiguration(metadata.EvaluationConfiguration)
	if !ok {
		return Metadata{}, false
	}
	return Metadata{
		ID:                      validated.RuleID,
		Version:                 validated.RuleVersion,
		Title:                   validated.Title,
		Category:                validated.Category,
		DefaultSeverity:         validated.Severity,
		Description:             validated.Explanation,
		EvaluationConfiguration: configuration,
		Remediation:             validated.Remediation,
		References:              append([]string(nil), validated.References...),
		Enabled:                 metadata.Enabled,
	}, true
}

func cleanEvaluationConfiguration(input EvaluationConfiguration) (EvaluationConfiguration, bool) {
	if len(input) > MaxEvaluationSettings {
		return nil, false
	}
	result := make(EvaluationConfiguration, 0, len(input))
	seen := make(map[string]struct{}, len(input))
	for _, setting := range input {
		name := strings.TrimSpace(setting.Name)
		value := strings.TrimSpace(setting.Value)
		if len([]rune(name)) == 0 || len([]rune(name)) > MaxEvaluationNameLength ||
			len([]rune(value)) == 0 || len([]rune(value)) > MaxEvaluationValueLength ||
			!configurationNamePattern.MatchString(name) || containsControl(value) ||
			sensitiveConfigurationName(name) || inlineSecretPattern.MatchString(value) {
			return nil, false
		}
		if _, duplicate := seen[name]; duplicate {
			return nil, false
		}
		seen[name] = struct{}{}
		result = append(result, EvaluationSetting{Name: name, Value: value})
	}
	slices.SortFunc(result, func(left, right EvaluationSetting) int {
		return strings.Compare(left.Name, right.Name)
	})
	encoded, err := json.Marshal(result)
	return result, err == nil && len(encoded) <= MaxEvaluationJSONBytes
}

func containsControl(value string) bool {
	return strings.IndexFunc(value, unicode.IsControl) >= 0
}

func sensitiveConfigurationName(value string) bool {
	canonical := strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(value))
	for _, fragment := range []string{"cookie", "authorization", "token", "apikey", "secret", "password"} {
		if strings.Contains(canonical, fragment) {
			return true
		}
	}
	return false
}

func cloneMetadata(input Metadata) Metadata {
	result := input
	result.EvaluationConfiguration = append(EvaluationConfiguration(nil), input.EvaluationConfiguration...)
	result.References = append([]string(nil), input.References...)
	return result
}
