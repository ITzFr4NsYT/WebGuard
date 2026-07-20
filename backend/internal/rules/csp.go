package rules

import (
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/csp"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

const (
	cspReference          = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP"
	maxCSPFindingsPerRule = 64
)

func cspProductionRules() []Rule {
	return []Rule{
		newCSPMissingEnforcedRule(),
		newCSPReportOnlyRule(),
		newCSPMissingDirectiveRule("csp.missing_default_src", "default-src"),
		newCSPMissingDirectiveRule("csp.missing_object_src", "object-src"),
		newCSPMissingDirectiveRule("csp.missing_base_uri", "base-uri"),
		newCSPMissingDirectiveRule("csp.missing_frame_ancestors", "frame-ancestors"),
		newCSPSourceRule("csp.unsafe_inline", "CSP permits unsafe inline execution", findings.SeverityMedium,
			func(directive, source string) bool {
				return inlineDirective(directive) && strings.EqualFold(source, "'unsafe-inline'")
			},
			"Remove 'unsafe-inline' and use nonces or hashes for necessary inline content."),
		newCSPSourceRule("csp.unsafe_eval", "CSP permits unsafe dynamic evaluation", findings.SeverityMedium,
			func(directive, source string) bool {
				return evaluationDirective(directive) &&
					(strings.EqualFold(source, "'unsafe-eval'") || strings.EqualFold(source, "'wasm-unsafe-eval'"))
			},
			"Remove unsafe evaluation keywords and refactor code that requires string-to-code evaluation."),
		newCSPSourceRule("csp.wildcard_source", "CSP contains a wildcard source", findings.SeverityMedium,
			func(_ string, source string) bool {
				lower := strings.ToLower(source)
				return lower == "*" || strings.Contains(lower, "://*.") || strings.HasPrefix(lower, "*.")
			},
			"Replace wildcard sources with the smallest explicit set of trusted origins."),
		newCSPSourceRule("csp.plain_http_source", "CSP permits a plain HTTP source", findings.SeverityMedium,
			func(_ string, source string) bool {
				lower := strings.ToLower(source)
				return lower == "http:" || strings.HasPrefix(lower, "http://")
			},
			"Use HTTPS source expressions and remove plain HTTP sources."),
		newCSPSourceRule("csp.broad_scheme_source", "CSP contains an overly broad scheme source", findings.SeverityLow,
			broadSchemeSource,
			"Replace broad scheme sources with explicit trusted origins; avoid data:, blob:, and filesystem: unless narrowly required."),
		newCSPDuplicateDirectiveRule(),
		newCSPSyntaxRule(),
	}
}

func cspInput(input EvaluationContext) (csp.Result, string, bool) {
	transaction, ok := finalTransaction(input)
	if !ok {
		return csp.Result{}, "", false
	}
	affected := validAffectedURL(input.FinalURL, transaction.RequestURL, input.InitialURL)
	if affected == "" {
		return csp.Result{}, "", false
	}
	return csp.ParseHeaders(transaction.ResponseHeaders), affected, true
}

func newCSPMissingEnforcedRule() Rule {
	metadata := baseMetadata(
		"csp.missing_enforced_policy", "Enforced Content Security Policy is missing", "csp",
		findings.SeverityMedium,
		"Reports final responses without an enforced Content-Security-Policy header.",
		"Send a restrictive Content-Security-Policy header. Validate it in report-only mode before enforcement where appropriate.",
		cspReference,
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		parsed, affected, ok := cspInput(input)
		if !ok || len(parsed.Enforced) != 0 {
			return nil
		}
		return []findings.Draft{draft(metadata, affected, findings.SeverityMedium, findings.ConfidenceHigh,
			map[string]string{"enforced_policy_count": "0", "report_only_policy_count": strconv.Itoa(len(parsed.ReportOnly))},
			"The final response did not provide an enforced Content Security Policy.",
			"CSP is a defence-in-depth control; without enforcement, the browser has one fewer layer limiting unintended content execution and loading.",
		)}
	}}
}

func newCSPReportOnlyRule() Rule {
	metadata := baseMetadata(
		"csp.report_only_without_enforcement", "CSP is report-only without enforcement", "csp",
		findings.SeverityLow,
		"Reports report-only CSP policies when no enforced policy is present.",
		"After validating reports, deploy an enforced Content-Security-Policy while retaining report-only policy testing if needed.",
		cspReference,
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		parsed, affected, ok := cspInput(input)
		if !ok || len(parsed.Enforced) != 0 || len(parsed.ReportOnly) == 0 {
			return nil
		}
		return []findings.Draft{draft(metadata, affected, findings.SeverityLow, findings.ConfidenceHigh,
			map[string]string{"enforced_policy_count": "0", "report_only_policy_count": strconv.Itoa(len(parsed.ReportOnly))},
			"The final response supplied CSP only in report-only mode, which does not block policy violations.",
			"Report-only CSP provides telemetry but does not enforce this defence-in-depth browser control.",
		)}
	}}
}

func newCSPMissingDirectiveRule(id, directiveName string) Rule {
	title := "Enforced CSP is missing " + directiveName
	metadata := baseMetadata(
		id, title, "csp", findings.SeverityLow,
		"Reports an enforced CSP that does not explicitly define "+directiveName+".",
		"Add a restrictive "+directiveName+" directive to an enforced Content-Security-Policy.",
		cspReference,
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		parsed, affected, ok := cspInput(input)
		if !ok || len(parsed.Enforced) == 0 {
			return nil
		}
		reliable := false
		for _, policy := range parsed.Enforced {
			reliable = reliable || policy.Reliable
			if _, exists := policy.Directive(directiveName); exists {
				return nil
			}
		}
		if !reliable {
			return nil
		}
		return []findings.Draft{draft(metadata, affected, findings.SeverityLow, findings.ConfidenceHigh,
			map[string]string{
				"directive": directiveName, "enforced_policy_count": strconv.Itoa(len(parsed.Enforced)),
				"directive_present": "false",
			},
			"No enforced CSP policy explicitly defined "+directiveName+".",
			"An explicit restrictive "+directiveName+" strengthens CSP as a defence-in-depth control.",
		)}
	}}
}

type cspSourceMatcher func(directive, source string) bool

func newCSPSourceRule(id, title string, severity findings.Severity, matches cspSourceMatcher, remediation string) Rule {
	metadata := baseMetadata(
		id, title, "csp", severity,
		"Reports a CSP source expression that materially broadens the policy.",
		remediation,
		cspReference,
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		parsed, affected, ok := cspInput(input)
		if !ok {
			return nil
		}
		results := make([]findings.Draft, 0)
		sourceLimitReached := false
		for _, policy := range allCSPPolicies(parsed) {
			for _, directive := range policy.Directives {
				if !sourceListDirective(directive.Name) {
					continue
				}
				for _, source := range directive.Sources {
					if !matches(directive.Name, source) {
						continue
					}
					evidence := cspDirectiveEvidence(policy, directive)
					evidence["source"] = safeCSPToken(source)
					results = append(results, draft(metadata, affected, severity, findings.ConfidenceHigh,
						evidence,
						"The "+directive.Name+" directive in a "+string(policy.Kind)+" policy contains the observed broad source expression.",
						"A broad CSP source weakens this defence-in-depth restriction but does not by itself demonstrate an exploitable script injection.",
					))
					if len(results) >= maxCSPFindingsPerRule {
						sourceLimitReached = true
						break
					}
				}
				if sourceLimitReached {
					break
				}
			}
			if sourceLimitReached {
				break
			}
		}
		return results
	}}
}

func newCSPDuplicateDirectiveRule() Rule {
	metadata := baseMetadata(
		"csp.duplicate_directive", "CSP contains a duplicate directive", "csp",
		findings.SeverityLow,
		"Reports duplicate CSP directives; browsers apply only the first occurrence in a policy.",
		"Remove duplicate directives and combine intended source expressions into the first directive.",
		cspReference,
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		parsed, affected, ok := cspInput(input)
		if !ok {
			return nil
		}
		results := make([]findings.Draft, 0)
		for _, diagnostic := range parsed.Diagnostics {
			if diagnostic.Code != "duplicate_directive" {
				continue
			}
			evidence := diagnosticEvidence(diagnostic)
			if first, exists := findPolicy(parsed, diagnostic.Kind, diagnostic.HeaderIndex); exists {
				if directive, exists := first.Directive(diagnostic.Directive); exists {
					evidence["effective_directive"] = safeCSPDirective(directive)
				}
			}
			results = append(results, draft(metadata, affected, findings.SeverityLow, findings.ConfidenceHigh,
				evidence,
				"The "+diagnostic.Directive+" directive was repeated; CSP semantics use its first occurrence and ignore the duplicate.",
				"Ambiguous policy text can hide configuration mistakes even though the first directive remains effective.",
			))
			if len(results) >= maxCSPFindingsPerRule {
				break
			}
		}
		return results
	}}
}

func newCSPSyntaxRule() Rule {
	metadata := baseMetadata(
		"csp.invalid_syntax", "CSP contains invalid or suspicious syntax", "csp",
		findings.SeverityLow,
		"Reports malformed, suspicious, or parser-bound CSP input without aborting the scan.",
		"Correct the reported CSP syntax and keep each policy within practical header, directive, and source limits.",
		cspReference,
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		parsed, affected, ok := cspInput(input)
		if !ok {
			return nil
		}
		results := make([]findings.Draft, 0)
		for _, diagnostic := range parsed.Diagnostics {
			if diagnostic.Code == "duplicate_directive" {
				continue
			}
			results = append(results, draft(metadata, affected, findings.SeverityLow, findings.ConfidenceHigh,
				diagnosticEvidence(diagnostic),
				"The "+string(diagnostic.Kind)+" CSP policy produced the safe parser diagnostic "+diagnostic.Code+".",
				"Malformed or ambiguous policy text may cause browsers to ignore some intended restrictions; CSP remains a defence-in-depth control.",
			))
			if len(results) >= maxCSPFindingsPerRule {
				break
			}
		}
		return results
	}}
}

func allCSPPolicies(parsed csp.Result) []csp.Policy {
	result := make([]csp.Policy, 0, len(parsed.Enforced)+len(parsed.ReportOnly))
	result = append(result, parsed.Enforced...)
	result = append(result, parsed.ReportOnly...)
	return result
}

func findPolicy(parsed csp.Result, kind csp.Kind, index int) (csp.Policy, bool) {
	policies := parsed.Enforced
	if kind == csp.ReportOnly {
		policies = parsed.ReportOnly
	}
	for _, policy := range policies {
		if policy.HeaderIndex == index {
			return policy, true
		}
	}
	return csp.Policy{}, false
}

func cspDirectiveEvidence(policy csp.Policy, directive csp.Directive) map[string]string {
	return map[string]string{
		"policy_kind": string(policy.Kind), "header_index": strconv.Itoa(policy.HeaderIndex),
		"directive_index": strconv.Itoa(directive.Index), "directive": directive.Name,
		"observed_directive": safeCSPDirective(directive),
	}
}

func diagnosticEvidence(diagnostic csp.Diagnostic) map[string]string {
	evidence := map[string]string{
		"policy_kind": string(diagnostic.Kind), "header_index": strconv.Itoa(diagnostic.HeaderIndex),
		"directive_index": strconv.Itoa(diagnostic.DirectiveIndex), "diagnostic": diagnostic.Code,
	}
	if diagnostic.Directive != "" {
		evidence["directive"] = safeCSPText(diagnostic.Directive)
	}
	if diagnostic.Observed != "" {
		evidence["observed_fragment"] = safeCSPText(diagnostic.Observed)
	}
	return evidence
}

func safeCSPDirective(directive csp.Directive) string {
	parts := []string{directive.Name}
	for _, source := range directive.Sources {
		parts = append(parts, safeCSPToken(source))
	}
	return safeCSPText(strings.Join(parts, " "))
}

func safeCSPToken(value string) string {
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "'nonce-") {
		return "'nonce-[REDACTED]'"
	}
	for _, prefix := range []string{"'sha256-", "'sha384-", "'sha512-"} {
		if strings.HasPrefix(lower, prefix) {
			return prefix + "[REDACTED]'"
		}
	}
	if sensitiveEvidencePattern.MatchString(value) {
		return "[REDACTED]"
	}
	parsed, err := url.Parse(value)
	if err == nil && parsed.Host != "" {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		return safeCSPText(parsed.String())
	}
	return safeCSPText(value)
}

func safeCSPText(value string) string {
	value = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, value)
	if sensitiveEvidencePattern.MatchString(value) {
		return "[REDACTED]"
	}
	clean, _ := boundedText(value, 512)
	return clean
}

func sourceListDirective(name string) bool {
	switch name {
	case "default-src", "script-src", "script-src-elem", "script-src-attr",
		"style-src", "style-src-elem", "style-src-attr", "img-src", "font-src",
		"connect-src", "media-src", "object-src", "child-src", "frame-src",
		"worker-src", "manifest-src", "prefetch-src", "navigate-to",
		"form-action", "base-uri", "frame-ancestors":
		return true
	default:
		return false
	}
}

func inlineDirective(name string) bool {
	switch name {
	case "default-src", "script-src", "script-src-elem", "script-src-attr",
		"style-src", "style-src-elem", "style-src-attr":
		return true
	default:
		return false
	}
}

func evaluationDirective(name string) bool {
	return name == "default-src" || name == "script-src"
}

func broadSchemeSource(directive, source string) bool {
	lower := strings.ToLower(source)
	switch lower {
	case "https:":
		return true
	case "data:", "blob:", "filesystem:":
		switch directive {
		case "base-uri", "frame-ancestors", "form-action", "navigate-to":
			return false
		default:
			return true
		}
	default:
		return false
	}
}
