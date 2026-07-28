package rules

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

const (
	strongHSTSMaxAge    = int64(31536000)
	maxHeaderValues     = 32
	maxHeaderValueRunes = 512
	maxHeaderTotalRunes = 600
)

var sensitiveEvidencePattern = regexp.MustCompile(`(?i)\b(cookie|authorization|token|api[-_ ]?key|secret|password)\s*[:=]`)

type productionRule struct {
	metadata Metadata
	evaluate func(EvaluationContext) []findings.Draft
}

func (rule productionRule) Metadata() Metadata {
	return cloneMetadata(rule.metadata)
}

func (rule productionRule) Evaluate(ctx context.Context, input EvaluationContext) ([]findings.Draft, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rule.evaluate(input), nil
}

// ProductionRules returns a fresh, deterministic set of enabled production rules.
func ProductionRules() []Rule {
	result := []Rule{
		newHTTPSDowngradeRule(),
		newHTTPSEnforcementRule(),
		newContentTypeOptionsRule(),
		newHSTSMaxAgeRule(),
		newHSTSPresenceRule(),
		newHSTSSyntaxRule(),
		newReferrerPolicyRule(),
		newServerDisclosureRule(),
		newXFrameOptionsRule(),
		newXPoweredByDisclosureRule(),
	}
	result = append(result, cspProductionRules()...)
	result = append(result, cookieProductionRules()...)
	result = append(result, corsProductionRules()...)
	result = append(result, tlsProductionRules()...)
	slices.SortFunc(result, func(left, right Rule) int {
		return strings.Compare(left.Metadata().ID, right.Metadata().ID)
	})
	return result
}

type observedHeader struct {
	present   bool
	values    []string
	truncated bool
}

// headerValues performs a bounded, case-insensitive lookup without trusting map key casing.
func headerValues(headers map[string][]string, wanted string) observedHeader {
	if len(headers) == 0 {
		return observedHeader{}
	}
	keys := make([]string, 0)
	for name := range headers {
		if strings.EqualFold(strings.TrimSpace(name), wanted) {
			keys = append(keys, name)
		}
	}
	slices.Sort(keys)
	result := observedHeader{present: len(keys) > 0}
	totalRunes := 0
	for _, name := range keys {
		for _, value := range headers[name] {
			remaining := maxHeaderTotalRunes - totalRunes
			if len(result.values) >= maxHeaderValues || remaining <= 0 {
				result.truncated = true
				return result
			}
			limit := min(maxHeaderValueRunes, remaining)
			clean, shortened := boundedText(value, limit)
			result.values = append(result.values, clean)
			totalRunes += len([]rune(clean))
			result.truncated = result.truncated || shortened
			if shortened {
				return result
			}
		}
	}
	return result
}

func boundedText(value string, maximum int) (string, bool) {
	clean := strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, value)
	runes := []rune(clean)
	if len(runes) <= maximum {
		return clean, false
	}
	return string(runes[:maximum]), true
}

func headerEvidence(observed observedHeader) map[string]string {
	values := append([]string(nil), observed.values...)
	for index, value := range values {
		if sensitiveEvidencePattern.MatchString(value) {
			values[index] = "[REDACTED]"
		}
	}
	encoded, _ := json.Marshal(values)
	evidence := map[string]string{"observed_values": string(encoded)}
	if observed.truncated {
		evidence["observation_limited"] = "true"
	}
	return evidence
}

func finalTransaction(input EvaluationContext) (Transaction, bool) {
	if len(input.Transactions) == 0 {
		return Transaction{}, false
	}
	return input.Transactions[len(input.Transactions)-1], true
}

func validAffectedURL(candidates ...string) string {
	for _, candidate := range candidates {
		parsed, err := url.Parse(strings.TrimSpace(candidate))
		if err == nil && parsed.User == nil && parsed.Host != "" &&
			(parsed.Scheme == "http" || parsed.Scheme == "https") {
			parsed.RawQuery = ""
			parsed.ForceQuery = false
			parsed.Fragment = ""
			return parsed.String()
		}
	}
	return ""
}

func baseMetadata(id, title, category string, severity findings.Severity, description, remediation string, references ...string) Metadata {
	return Metadata{
		ID: id, Version: "1.0.0", Title: title, Category: category,
		DefaultSeverity: severity, Description: description, Remediation: remediation,
		References: append([]string(nil), references...), Enabled: true,
	}
}

func draft(metadata Metadata, affectedURL string, severity findings.Severity, confidence findings.Confidence, evidence map[string]string, explanation, impact string) findings.Draft {
	return findings.Draft{
		Title: metadata.Title, Category: metadata.Category, Severity: severity,
		Confidence: confidence, AffectedURL: affectedURL, Evidence: evidence,
		Explanation: explanation, Impact: impact, Remediation: metadata.Remediation,
		References: append([]string(nil), metadata.References...),
	}
}

func newHTTPSEnforcementRule() Rule {
	metadata := baseMetadata(
		"transport.https_enforcement", "Final response was not served over HTTPS", "transport",
		findings.SeverityMedium,
		"Reports a completed final transaction that did not use TLS.",
		"Serve the site over HTTPS and redirect HTTP requests to the equivalent HTTPS URL.",
		"https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Transport_Layer_Security",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		transaction, ok := finalTransaction(input)
		if !ok || transaction.TLSUsed {
			return nil
		}
		affected := validAffectedURL(input.FinalURL, transaction.RequestURL, input.InitialURL)
		if affected == "" {
			return nil
		}
		return []findings.Draft{draft(metadata, affected, findings.SeverityMedium, findings.ConfidenceHigh,
			map[string]string{"tls_used": "false"},
			"The recorded final HTTP transaction did not use TLS.",
			"Traffic served without TLS lacks transport confidentiality and integrity protections.",
		)}
	}}
}

func newHTTPSDowngradeRule() Rule {
	metadata := baseMetadata(
		"transport.https_downgrade", "HTTPS redirect downgraded to HTTP", "transport",
		findings.SeverityHigh,
		"Reports recorded redirect hops that move from HTTPS to HTTP.",
		"Remove HTTPS-to-HTTP redirects and keep every redirect target on HTTPS.",
		"https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Transport_Layer_Security",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		results := make([]findings.Draft, 0)
		for _, transaction := range input.Transactions {
			if !transaction.HTTPSDowngrade {
				continue
			}
			affected := validAffectedURL(transaction.RequestURL, input.FinalURL, input.InitialURL)
			if affected == "" {
				continue
			}
			evidence := map[string]string{
				"sequence": strconv.Itoa(transaction.Sequence),
				"status":   strconv.Itoa(transaction.ResponseStatus),
			}
			if location := validAffectedURL(transaction.RedirectLocation); location != "" {
				evidence["redirect_location"] = location
			}
			results = append(results, draft(metadata, affected, findings.SeverityHigh, findings.ConfidenceHigh,
				evidence,
				"The recorded redirect chain contains an HTTPS-to-HTTP transition.",
				"A downgrade leaves subsequent traffic without TLS transport protections.",
			))
		}
		return results
	}}
}

func finalHTTPS(input EvaluationContext) (Transaction, string, bool) {
	transaction, ok := finalTransaction(input)
	if !ok || !transaction.TLSUsed {
		return Transaction{}, "", false
	}
	affected := validAffectedURL(input.FinalURL, transaction.RequestURL, input.InitialURL)
	return transaction, affected, affected != ""
}

func newHSTSPresenceRule() Rule {
	metadata := baseMetadata(
		"headers.hsts_presence", "Strict-Transport-Security header is missing", "headers",
		findings.SeverityMedium,
		"Reports HTTPS final responses without Strict-Transport-Security.",
		"Send Strict-Transport-Security on HTTPS responses with an appropriate max-age.",
		"https://www.rfc-editor.org/rfc/rfc6797",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		transaction, affected, ok := finalHTTPS(input)
		if !ok || headerValues(transaction.ResponseHeaders, "Strict-Transport-Security").present {
			return nil
		}
		return []findings.Draft{draft(metadata, affected, findings.SeverityMedium, findings.ConfidenceHigh,
			map[string]string{"header_present": "false"},
			"The final HTTPS response did not include Strict-Transport-Security.",
			"Without HSTS, user agents are not instructed to require HTTPS for later requests.",
		)}
	}}
}

type hstsResult struct {
	valid  bool
	maxAge int64
	reason string
}

func parseHSTS(observed observedHeader) hstsResult {
	if !observed.present || len(observed.values) != 1 || observed.truncated {
		return hstsResult{reason: "the header must contain exactly one bounded field value"}
	}
	directives := strings.Split(observed.values[0], ";")
	seen := make(map[string]struct{}, len(directives))
	result := hstsResult{}
	for _, raw := range directives {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return hstsResult{reason: "an empty directive was present"}
		}
		parts := strings.SplitN(raw, "=", 2)
		name := strings.ToLower(strings.TrimSpace(parts[0]))
		if name == "" {
			return hstsResult{reason: "a directive name was empty"}
		}
		if _, duplicate := seen[name]; duplicate {
			return hstsResult{reason: "a directive was duplicated"}
		}
		seen[name] = struct{}{}
		switch name {
		case "max-age":
			if len(parts) != 2 {
				return hstsResult{reason: "max-age had no value"}
			}
			value := strings.TrimSpace(parts[1])
			if value == "" || strings.HasPrefix(value, "+") || strings.HasPrefix(value, "-") {
				return hstsResult{reason: "max-age was not a non-negative decimal integer"}
			}
			seconds, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return hstsResult{reason: "max-age was not a non-negative decimal integer"}
			}
			result.maxAge = seconds
		case "includesubdomains", "preload":
			if len(parts) != 1 {
				return hstsResult{reason: name + " must not have a value"}
			}
		default:
			// RFC 6797 allows unknown extension directives.
		}
	}
	if _, exists := seen["max-age"]; !exists {
		return hstsResult{reason: "max-age was missing"}
	}
	result.valid = true
	return result
}

func newHSTSSyntaxRule() Rule {
	metadata := baseMetadata(
		"headers.hsts_syntax", "Strict-Transport-Security header is malformed", "headers",
		findings.SeverityMedium,
		"Reports malformed, duplicated, conflicting, or unbounded Strict-Transport-Security values.",
		"Send one valid Strict-Transport-Security field containing one non-negative max-age directive.",
		"https://www.rfc-editor.org/rfc/rfc6797#section-6.1",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		transaction, affected, ok := finalHTTPS(input)
		if !ok {
			return nil
		}
		observed := headerValues(transaction.ResponseHeaders, "Strict-Transport-Security")
		if !observed.present {
			return nil
		}
		parsed := parseHSTS(observed)
		if parsed.valid {
			return nil
		}
		evidence := headerEvidence(observed)
		evidence["parse_result"] = parsed.reason
		return []findings.Draft{draft(metadata, affected, findings.SeverityMedium, findings.ConfidenceHigh,
			evidence,
			"The final HTTPS response included a Strict-Transport-Security value that could not be interpreted safely: "+parsed.reason+".",
			"User agents may ignore a malformed or ambiguous HSTS policy.",
		)}
	}}
}

func newHSTSMaxAgeRule() Rule {
	metadata := baseMetadata(
		"headers.hsts_max_age", "Strict-Transport-Security max-age is weak", "headers",
		findings.SeverityLow,
		"Reports valid HSTS policies with max-age below 31536000 seconds.",
		"Set the HSTS max-age to at least 31536000 seconds after validating HTTPS readiness.",
		"https://www.rfc-editor.org/rfc/rfc6797#section-6.1.1",
	)
	metadata.EvaluationConfiguration = EvaluationConfiguration{{Name: "strong-max-age-seconds", Value: strconv.FormatInt(strongHSTSMaxAge, 10)}}
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		transaction, affected, ok := finalHTTPS(input)
		if !ok {
			return nil
		}
		observed := headerValues(transaction.ResponseHeaders, "Strict-Transport-Security")
		parsed := parseHSTS(observed)
		if !parsed.valid || parsed.maxAge >= strongHSTSMaxAge {
			return nil
		}
		evidence := headerEvidence(observed)
		evidence["max_age_seconds"] = strconv.FormatInt(parsed.maxAge, 10)
		evidence["strong_threshold_seconds"] = strconv.FormatInt(strongHSTSMaxAge, 10)
		return []findings.Draft{draft(metadata, affected, findings.SeverityLow, findings.ConfidenceHigh,
			evidence,
			fmt.Sprintf("The valid HSTS policy uses max-age=%d, below the configured strong threshold of %d seconds.", parsed.maxAge, strongHSTSMaxAge),
			"A short HSTS lifetime provides a smaller period in which the user agent requires HTTPS.",
		)}
	}}
}

func newContentTypeOptionsRule() Rule {
	metadata := baseMetadata(
		"headers.content_type_options", "X-Content-Type-Options is missing or invalid", "headers",
		findings.SeverityLow,
		"Reports final responses without one unambiguous X-Content-Type-Options: nosniff value.",
		"Send exactly one X-Content-Type-Options header with the value nosniff.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		transaction, ok := finalTransaction(input)
		affected := validAffectedURL(input.FinalURL, transaction.RequestURL, input.InitialURL)
		if !ok || affected == "" {
			return nil
		}
		observed := headerValues(transaction.ResponseHeaders, "X-Content-Type-Options")
		if observed.present && !observed.truncated && len(observed.values) == 1 && strings.EqualFold(strings.TrimSpace(observed.values[0]), "nosniff") {
			return nil
		}
		evidence := map[string]string{"header_present": strconv.FormatBool(observed.present)}
		if observed.present {
			evidence = headerEvidence(observed)
		}
		return []findings.Draft{draft(metadata, affected, findings.SeverityLow, findings.ConfidenceHigh,
			evidence,
			"The final response did not contain exactly one valid X-Content-Type-Options: nosniff value.",
			"Without an unambiguous nosniff directive, browsers may perform MIME type sniffing.",
		)}
	}}
}

var validReferrerPolicies = map[string]bool{
	"no-referrer": true, "no-referrer-when-downgrade": true, "origin": true,
	"origin-when-cross-origin": true, "same-origin": true, "strict-origin": true,
	"strict-origin-when-cross-origin": true, "unsafe-url": true,
}

var weakReferrerPolicies = map[string]bool{
	"no-referrer-when-downgrade": true, "origin": true,
	"origin-when-cross-origin": true, "unsafe-url": true,
}

func newReferrerPolicyRule() Rule {
	metadata := baseMetadata(
		"headers.referrer_policy", "Referrer-Policy is missing, invalid, or weak", "headers",
		findings.SeverityLow,
		"Reports missing, malformed, or weak Referrer-Policy values on the final response.",
		"Send a valid restrictive policy such as no-referrer, same-origin, strict-origin, or strict-origin-when-cross-origin.",
		"https://www.w3.org/TR/referrer-policy/#referrer-policy-header-dfn",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		transaction, ok := finalTransaction(input)
		affected := validAffectedURL(input.FinalURL, transaction.RequestURL, input.InitialURL)
		if !ok || affected == "" {
			return nil
		}
		observed := headerValues(transaction.ResponseHeaders, "Referrer-Policy")
		tokens := make([]string, 0)
		invalid := observed.truncated
		for _, value := range observed.values {
			for _, token := range strings.Split(value, ",") {
				token = strings.ToLower(strings.TrimSpace(token))
				if token == "" || !validReferrerPolicies[token] {
					invalid = true
					continue
				}
				tokens = append(tokens, token)
			}
		}
		weak := len(tokens) > 0 && weakReferrerPolicies[tokens[len(tokens)-1]]
		if observed.present && !invalid && len(tokens) > 0 && !weak {
			return nil
		}
		evidence := map[string]string{"header_present": strconv.FormatBool(observed.present)}
		if observed.present {
			evidence = headerEvidence(observed)
			if len(tokens) > 0 {
				evidence["effective_policy"] = tokens[len(tokens)-1]
			}
		}
		reason := "missing"
		if invalid || (observed.present && len(tokens) == 0) {
			reason = "invalid or ambiguous"
		} else if weak {
			reason = "weak"
		}
		return []findings.Draft{draft(metadata, affected, findings.SeverityLow, findings.ConfidenceHigh,
			evidence,
			"The final response Referrer-Policy was "+reason+".",
			"A missing, invalid, or weak policy can disclose more referring URL information than intended.",
		)}
	}}
}

func newXFrameOptionsRule() Rule {
	metadata := baseMetadata(
		"headers.x_frame_options", "X-Frame-Options is missing or invalid", "headers",
		findings.SeverityMedium,
		"Reports final responses without one unambiguous DENY or SAMEORIGIN X-Frame-Options value.",
		"Send exactly one X-Frame-Options header with DENY or SAMEORIGIN.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		transaction, ok := finalTransaction(input)
		affected := validAffectedURL(input.FinalURL, transaction.RequestURL, input.InitialURL)
		if !ok || affected == "" {
			return nil
		}
		observed := headerValues(transaction.ResponseHeaders, "X-Frame-Options")
		valid := observed.present && !observed.truncated && len(observed.values) == 1
		if valid {
			value := strings.ToUpper(strings.TrimSpace(observed.values[0]))
			valid = value == "DENY" || value == "SAMEORIGIN"
		}
		if valid {
			return nil
		}
		evidence := map[string]string{"header_present": strconv.FormatBool(observed.present)}
		if observed.present {
			evidence = headerEvidence(observed)
		}
		severity := findings.SeverityLow
		if observed.present && len(observed.values) > 1 {
			severity = findings.SeverityMedium
		}
		return []findings.Draft{draft(metadata, affected, severity, findings.ConfidenceHigh,
			evidence,
			"The final response did not contain exactly one valid X-Frame-Options DENY or SAMEORIGIN value.",
			"Without an unambiguous framing policy, the response may be allowed to render in an embedding context.",
		)}
	}}
}

func disclosureRule(id, title, header string) Rule {
	metadata := baseMetadata(
		id, title, "headers", findings.SeverityInfo,
		"Reports technology-identifying response header values on the final response.",
		"Remove or minimize this response header when it is not operationally required.",
		"https://owasp.org/www-project-secure-headers/",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		transaction, ok := finalTransaction(input)
		affected := validAffectedURL(input.FinalURL, transaction.RequestURL, input.InitialURL)
		if !ok || affected == "" {
			return nil
		}
		observed := headerValues(transaction.ResponseHeaders, header)
		hasValue := false
		for _, value := range observed.values {
			hasValue = hasValue || strings.TrimSpace(value) != ""
		}
		if !observed.present || !hasValue {
			return nil
		}
		return []findings.Draft{draft(metadata, affected, findings.SeverityInfo, findings.ConfidenceHigh,
			headerEvidence(observed),
			"The final response disclosed a "+header+" value.",
			"Technology and version details can provide additional implementation information to an observer.",
		)}
	}}
}

func newServerDisclosureRule() Rule {
	return disclosureRule("headers.server_disclosure", "Server header discloses implementation details", "Server")
}

func newXPoweredByDisclosureRule() Rule {
	return disclosureRule("headers.x_powered_by_disclosure", "X-Powered-By header discloses implementation details", "X-Powered-By")
}
