// Package scoring calculates deterministic, versioned posture scores.
package scoring

import (
	"slices"
	"strings"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

const ModelVersion = 1

type Category string

const (
	TransportSecurity   Category = "transport_security"
	BrowserProtections  Category = "browser_protections"
	CookieSecurity      Category = "cookie_security"
	CrossOriginSecurity Category = "cross_origin_security"
	InformationExposure Category = "information_exposure"
	TLSConfiguration    Category = "tls_configuration"
)

var Categories = []Category{
	TransportSecurity,
	BrowserProtections,
	CookieSecurity,
	CrossOriginSecurity,
	InformationExposure,
	TLSConfiguration,
}

type CategoryScore struct {
	Category Category
	Score    int
}

type Deduction struct {
	RootIssue    string
	Category     Category
	Points       int
	Severity     findings.Severity
	RuleIDs      []string
	AffectedURLs []string
}

type Result struct {
	ModelVersion   int
	OverallScore   int
	CategoryScores []CategoryScore
	Deductions     []Deduction
}

type mapping struct {
	category Category
	root     string
}

var explicitMappings = map[string]mapping{
	"transport.https_enforcement":          {TransportSecurity, "transport.https_encryption"},
	"transport.https_downgrade":            {TransportSecurity, "transport.https_encryption"},
	"headers.hsts_presence":                {TransportSecurity, "transport.hsts"},
	"headers.hsts_syntax":                  {TransportSecurity, "transport.hsts"},
	"headers.hsts_max_age":                 {TransportSecurity, "transport.hsts"},
	"headers.content_type_options":         {BrowserProtections, "browser.content_type_protection"},
	"headers.referrer_policy":              {BrowserProtections, "browser.referrer_policy"},
	"headers.x_frame_options":              {BrowserProtections, "browser.framing_protection"},
	"csp.missing_frame_ancestors":          {BrowserProtections, "browser.framing_protection"},
	"headers.server_disclosure":            {InformationExposure, "information.server_header"},
	"headers.x_powered_by_disclosure":      {InformationExposure, "information.powered_by_header"},
	"cors.attacker_origin_reflection":      {CrossOriginSecurity, "cross_origin.attacker_origin_access"},
	"cors.credentials_enabled":             {CrossOriginSecurity, "cross_origin.attacker_origin_access"},
	"cookie.missing_secure":                {CookieSecurity, "cookie.transport_attribute"},
	"cookie.same_site_none_without_secure": {CookieSecurity, "cookie.transport_attribute"},
	"cookie.secure_prefix_violation":       {CookieSecurity, "cookie.transport_attribute"},
	"cookie.host_prefix_violation":         {CookieSecurity, "cookie.host_prefix_integrity"},
}

type aggregate struct {
	deduction Deduction
	rules     map[string]struct{}
	urls      map[string]struct{}
}

// Calculate produces a snapshot solely from the findings recorded by the scan.
func Calculate(input []findings.Finding) Result {
	groups := make(map[string]*aggregate)
	for _, finding := range input {
		mapped := mapFinding(finding)
		points := severityPoints(finding.Severity)
		current := groups[mapped.root]
		if current == nil {
			current = &aggregate{
				deduction: Deduction{RootIssue: mapped.root, Category: mapped.category},
				rules:     make(map[string]struct{}),
				urls:      make(map[string]struct{}),
			}
			groups[mapped.root] = current
		}
		current.rules[finding.RuleID] = struct{}{}
		if finding.AffectedURL != "" {
			current.urls[finding.AffectedURL] = struct{}{}
		}
		if points > current.deduction.Points ||
			(points == current.deduction.Points && severityRank(finding.Severity) > severityRank(current.deduction.Severity)) {
			current.deduction.Points = points
			current.deduction.Severity = finding.Severity
		}
	}

	result := Result{ModelVersion: ModelVersion, OverallScore: 100}
	categoryScores := make(map[Category]int, len(Categories))
	for _, category := range Categories {
		categoryScores[category] = 100
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		current := groups[key]
		current.deduction.RuleIDs = sortedKeys(current.rules)
		current.deduction.AffectedURLs = sortedKeys(current.urls)
		result.Deductions = append(result.Deductions, current.deduction)
		result.OverallScore -= current.deduction.Points
		categoryScores[current.deduction.Category] -= current.deduction.Points
	}
	result.OverallScore = clamp(result.OverallScore)
	for _, category := range Categories {
		result.CategoryScores = append(result.CategoryScores, CategoryScore{
			Category: category,
			Score:    clamp(categoryScores[category]),
		})
	}
	return result
}

func mapFinding(finding findings.Finding) mapping {
	if result, ok := explicitMappings[finding.RuleID]; ok {
		return result
	}
	prefix := strings.SplitN(finding.RuleID, ".", 2)[0]
	switch prefix {
	case "transport":
		return mapping{TransportSecurity, finding.RuleID}
	case "csp":
		return mapping{BrowserProtections, finding.RuleID}
	case "cookie":
		return mapping{CookieSecurity, finding.RuleID}
	case "cors":
		return mapping{CrossOriginSecurity, finding.RuleID}
	case "tls":
		return mapping{TLSConfiguration, finding.RuleID}
	}
	switch finding.Category {
	case "transport":
		return mapping{TransportSecurity, finding.RuleID}
	case "csp", "browser":
		return mapping{BrowserProtections, finding.RuleID}
	case "cookie":
		return mapping{CookieSecurity, finding.RuleID}
	case "cors":
		return mapping{CrossOriginSecurity, finding.RuleID}
	case "tls":
		return mapping{TLSConfiguration, finding.RuleID}
	default:
		return mapping{InformationExposure, finding.RuleID}
	}
}

func severityPoints(severity findings.Severity) int {
	switch severity {
	case findings.SeverityCritical:
		return 25
	case findings.SeverityHigh:
		return 15
	case findings.SeverityMedium:
		return 8
	case findings.SeverityLow:
		return 3
	default:
		return 0
	}
}

func severityRank(severity findings.Severity) int {
	switch severity {
	case findings.SeverityCritical:
		return 5
	case findings.SeverityHigh:
		return 4
	case findings.SeverityMedium:
		return 3
	case findings.SeverityLow:
		return 2
	case findings.SeverityInfo:
		return 1
	default:
		return 0
	}
}

func sortedKeys(input map[string]struct{}) []string {
	result := make([]string, 0, len(input))
	for value := range input {
		result = append(result, value)
	}
	slices.Sort(result)
	return result
}

func clamp(value int) int {
	return max(0, min(100, value))
}
