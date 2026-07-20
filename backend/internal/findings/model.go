package findings

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

const (
	MaxRuleIDLength        = 128
	MaxRuleVersionLength   = 64
	MaxTitleLength         = 200
	MaxCategoryLength      = 64
	MaxURLLength           = 2048
	MaxEvidenceItems       = 32
	MaxEvidenceKeyLength   = 64
	MaxEvidenceValueLength = 4096
	MaxEvidenceJSONBytes   = 16384
	MaxNarrativeLength     = 4000
	MaxReferences          = 16
	MaxReferencesJSONBytes = 32768
)

var (
	ErrInvalid          = errors.New("invalid finding")
	identifierPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	versionPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	inlineSecretPattern = regexp.MustCompile(`(?i)\b(cookie|set-cookie|authorization|proxy-authorization|token|api[-_ ]?key|secret|password)\s*[:=]\s*[^\s,;]+`)
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

type Draft struct {
	Title       string
	Category    string
	Severity    Severity
	Confidence  Confidence
	AffectedURL string
	Evidence    map[string]string
	Explanation string
	Impact      string
	Remediation string
	References  []string
}

type Finding struct {
	ID          int64
	PublicID    uuid.UUID
	ScanID      int64
	Sequence    int
	RuleID      string
	RuleVersion string
	Title       string
	Category    string
	Severity    Severity
	Confidence  Confidence
	AffectedURL string
	Evidence    map[string]string
	Explanation string
	Impact      string
	Remediation string
	References  []string
	CreatedAt   time.Time
}

func New(ruleID, ruleVersion string, draft Draft) (Finding, error) {
	ruleID = strings.TrimSpace(ruleID)
	ruleVersion = strings.TrimSpace(ruleVersion)
	if !validIdentifier(ruleID, MaxRuleIDLength, identifierPattern) ||
		!validIdentifier(ruleVersion, MaxRuleVersionLength, versionPattern) {
		return Finding{}, ErrInvalid
	}

	title, ok := cleanRequired(draft.Title, MaxTitleLength)
	if !ok {
		return Finding{}, ErrInvalid
	}
	category, ok := cleanRequired(draft.Category, MaxCategoryLength)
	if !ok || !identifierPattern.MatchString(strings.ToLower(category)) {
		return Finding{}, ErrInvalid
	}
	affectedURL, ok := minimiseURL(draft.AffectedURL)
	if !ok {
		return Finding{}, ErrInvalid
	}
	explanation, ok := cleanRequired(draft.Explanation, MaxNarrativeLength)
	if !ok {
		return Finding{}, ErrInvalid
	}
	impact, ok := cleanRequired(draft.Impact, MaxNarrativeLength)
	if !ok {
		return Finding{}, ErrInvalid
	}
	remediation, ok := cleanRequired(draft.Remediation, MaxNarrativeLength)
	if !ok {
		return Finding{}, ErrInvalid
	}
	if !validSeverity(draft.Severity) || !validConfidence(draft.Confidence) {
		return Finding{}, ErrInvalid
	}

	evidence, ok := cleanEvidence(draft.Evidence)
	if !ok {
		return Finding{}, ErrInvalid
	}
	references, ok := cleanReferences(draft.References)
	if !ok {
		return Finding{}, ErrInvalid
	}

	return Finding{
		RuleID: ruleID, RuleVersion: ruleVersion, Title: title, Category: strings.ToLower(category),
		Severity: draft.Severity, Confidence: draft.Confidence, AffectedURL: affectedURL,
		Evidence: evidence, Explanation: explanation, Impact: impact, Remediation: remediation,
		References: references,
	}, nil
}

func validIdentifier(value string, maximum int, pattern *regexp.Regexp) bool {
	return value != "" && len([]rune(value)) <= maximum && pattern.MatchString(value)
}

func cleanRequired(value string, maximum int) (string, bool) {
	value = strings.TrimSpace(strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, value))
	return value, value != "" && len([]rune(value)) <= maximum
}

func cleanEvidence(input map[string]string) (map[string]string, bool) {
	if len(input) == 0 || len(input) > MaxEvidenceItems {
		return nil, false
	}
	result := make(map[string]string, len(input))
	for key, value := range input {
		cleanKey, ok := cleanRequired(key, MaxEvidenceKeyLength)
		if !ok {
			return nil, false
		}
		cleanValue, ok := cleanRequired(value, MaxEvidenceValueLength)
		if !ok {
			return nil, false
		}
		if sensitiveKey(cleanKey) {
			cleanValue = "[REDACTED]"
		} else if inlineSecretPattern.MatchString(cleanValue) {
			cleanValue = "[REDACTED]"
		}
		if _, duplicate := result[cleanKey]; duplicate {
			return nil, false
		}
		result[cleanKey] = cleanValue
	}
	encoded, err := json.Marshal(result)
	return result, err == nil && len(encoded) <= MaxEvidenceJSONBytes
}

func sensitiveKey(value string) bool {
	canonical := strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(value))
	for _, fragment := range []string{"cookie", "authorization", "token", "apikey", "secret", "password"} {
		if strings.Contains(canonical, fragment) {
			return true
		}
	}
	return false
}

func cleanReferences(input []string) ([]string, bool) {
	if len(input) == 0 || len(input) > MaxReferences {
		return nil, false
	}
	result := make([]string, 0, len(input))
	seen := make(map[string]struct{}, len(input))
	for _, reference := range input {
		clean, ok := minimiseURL(reference)
		if !ok {
			return nil, false
		}
		if _, duplicate := seen[clean]; duplicate {
			continue
		}
		seen[clean] = struct{}{}
		result = append(result, clean)
	}
	slices.Sort(result)
	encoded, err := json.Marshal(result)
	return result, len(result) > 0 && err == nil && len(encoded) <= MaxReferencesJSONBytes
}

func minimiseURL(value string) (string, bool) {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", false
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	result := parsed.String()
	return result, len([]rune(result)) > 0 && len([]rune(result)) <= MaxURLLength
}

func validSeverity(value Severity) bool {
	return value == SeverityInfo || value == SeverityLow || value == SeverityMedium ||
		value == SeverityHigh || value == SeverityCritical
}

func validConfidence(value Confidence) bool {
	return value == ConfidenceLow || value == ConfidenceMedium || value == ConfidenceHigh
}
