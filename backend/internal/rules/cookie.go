package rules

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/cookie"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

const (
	cookieReference          = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"
	maxCookieFindingsPerRule = 64
	longLivedCookieSeconds   = int64(30 * 24 * 60 * 60)
)

var sensitiveCookieNamePattern = regexp.MustCompile(`(?i)(session|sess|sid|auth|token|jwt|credential|login|remember|csrf|xsrf)`)

type observedCookie struct {
	observation cookie.Observation
	timestamp   time.Time
}

func cookieProductionRules() []Rule {
	return []Rule{
		newCookieMissingSecureRule(),
		newCookieMissingHTTPOnlyRule(),
		newCookieMissingSameSiteRule(),
		newCookieSameSiteNoneWithoutSecureRule(),
		newCookieBroadDomainRule(),
		newCookieRootPathRule(),
		newCookieSecurePrefixRule(),
		newCookieHostPrefixRule(),
		newCookieConflictingScopeRule(),
		newCookieLongLivedSensitiveRule(),
	}
}

func sortedCookieObservations(input EvaluationContext) []observedCookie {
	result := make([]observedCookie, 0)
	for _, transaction := range input.Transactions {
		for _, observation := range transaction.Cookies {
			if observation.Name == "" || validAffectedURL(observation.SourceURL) == "" {
				continue
			}
			result = append(result, observedCookie{observation: observation, timestamp: transaction.ResponseTimestamp})
		}
	}
	slices.SortStableFunc(result, func(left, right observedCookie) int {
		leftObservation, rightObservation := left.observation, right.observation
		for _, compared := range []int{
			strings.Compare(leftObservation.SourceURL, rightObservation.SourceURL),
			strings.Compare(leftObservation.Name, rightObservation.Name),
			strings.Compare(leftObservation.Domain, rightObservation.Domain),
			strings.Compare(leftObservation.Path, rightObservation.Path),
			strings.Compare(leftObservation.SameSite, rightObservation.SameSite),
			strings.Compare(strconv.FormatBool(leftObservation.Secure), strconv.FormatBool(rightObservation.Secure)),
			strings.Compare(strconv.FormatBool(leftObservation.HTTPOnly), strconv.FormatBool(rightObservation.HTTPOnly)),
		} {
			if compared != 0 {
				return compared
			}
		}
		return left.timestamp.Compare(right.timestamp)
	})
	return result
}

func cookieEvidence(observation cookie.Observation) map[string]string {
	evidence := map[string]string{
		"name":         observation.Name,
		"source_url":   validAffectedURL(observation.SourceURL),
		"secure":       strconv.FormatBool(observation.Secure),
		"http_only":    strconv.FormatBool(observation.HTTPOnly),
		"same_site":    "absent",
		"domain_scope": "host-only",
		"path_scope":   "default",
	}
	if observation.SameSitePresent {
		evidence["same_site"] = observation.SameSite
	}
	if observation.DomainPresent {
		evidence["domain_scope"] = observation.Domain
	}
	if observation.PathPresent {
		evidence["path_scope"] = observation.Path
	}
	return evidence
}

func cookieObservationRule(
	metadata Metadata,
	severity findings.Severity,
	confidence findings.Confidence,
	matches func(cookie.Observation) bool,
	explanation string,
	impact string,
) Rule {
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		results := make([]findings.Draft, 0)
		for _, observed := range sortedCookieObservations(input) {
			if !matches(observed.observation) {
				continue
			}
			affected := validAffectedURL(observed.observation.SourceURL)
			results = append(results, draft(metadata, affected, severity, confidence,
				cookieEvidence(observed.observation), explanation, impact))
			if len(results) >= maxCookieFindingsPerRule {
				break
			}
		}
		return results
	}}
}

func newCookieMissingSecureRule() Rule {
	metadata := baseMetadata(
		"cookie.missing_secure", "Cookie is missing the Secure attribute", "cookie",
		findings.SeverityMedium,
		"Reports observed cookies that do not carry the Secure attribute.",
		"Add the Secure attribute and serve the cookie only over HTTPS.",
		cookieReference,
	)
	return cookieObservationRule(metadata, findings.SeverityMedium, findings.ConfidenceHigh,
		func(observation cookie.Observation) bool { return !observation.Secure },
		"The observed cookie metadata did not include the Secure attribute.",
		"Without Secure, a user agent may send the cookie over an unencrypted HTTP connection.",
	)
}

func newCookieMissingHTTPOnlyRule() Rule {
	metadata := baseMetadata(
		"cookie.missing_http_only", "Cookie is missing the HttpOnly attribute", "cookie",
		findings.SeverityLow,
		"Reports observed cookies that do not carry the HttpOnly attribute.",
		"Add HttpOnly when client-side scripts do not need to read the cookie.",
		cookieReference,
	)
	return cookieObservationRule(metadata, findings.SeverityLow, findings.ConfidenceMedium,
		func(observation cookie.Observation) bool { return !observation.HTTPOnly },
		"The observed cookie metadata did not include the HttpOnly attribute.",
		"Script access may increase the impact of a separate script-injection flaw, although some application cookies intentionally require JavaScript access.",
	)
}

func newCookieMissingSameSiteRule() Rule {
	metadata := baseMetadata(
		"cookie.missing_same_site", "Cookie is missing the SameSite attribute", "cookie",
		findings.SeverityLow,
		"Reports observed cookies without an explicit SameSite attribute.",
		"Set SameSite=Lax or SameSite=Strict unless cross-site use is explicitly required.",
		cookieReference,
	)
	return cookieObservationRule(metadata, findings.SeverityLow, findings.ConfidenceMedium,
		func(observation cookie.Observation) bool { return !observation.SameSitePresent },
		"The observed cookie metadata did not include an explicit SameSite attribute.",
		"Browser defaults vary and may not match the application's intended cross-site request protections.",
	)
}

func newCookieSameSiteNoneWithoutSecureRule() Rule {
	metadata := baseMetadata(
		"cookie.same_site_none_without_secure", "SameSite=None cookie is missing Secure", "cookie",
		findings.SeverityMedium,
		"Reports SameSite=None cookies that do not also carry Secure.",
		"Add Secure to every SameSite=None cookie and serve it only over HTTPS.",
		cookieReference,
	)
	return cookieObservationRule(metadata, findings.SeverityMedium, findings.ConfidenceHigh,
		func(observation cookie.Observation) bool {
			return observation.SameSitePresent && observation.SameSite == "none" && !observation.Secure
		},
		"The observed cookie declared SameSite=None without the required Secure attribute.",
		"Modern user agents may reject this cookie; older behavior can also expose it on unencrypted requests.",
	)
}

func newCookieBroadDomainRule() Rule {
	metadata := baseMetadata(
		"cookie.broad_domain", "Cookie uses an explicit broad Domain scope", "cookie",
		findings.SeverityLow,
		"Reports cookies with an explicit Domain attribute, which includes subdomains.",
		"Omit Domain to use a host-only cookie unless subdomain sharing is required.",
		cookieReference,
	)
	return cookieObservationRule(metadata, findings.SeverityLow, findings.ConfidenceMedium,
		func(observation cookie.Observation) bool { return observation.DomainPresent },
		"The observed cookie used an explicit Domain attribute instead of host-only scope.",
		"The cookie may be sent to a broader set of subdomains; whether that is unsafe depends on the domain's trust boundaries.",
	)
}

func newCookieRootPathRule() Rule {
	metadata := baseMetadata(
		"cookie.root_path", "Cookie uses the root Path scope", "cookie",
		findings.SeverityInfo,
		"Reports cookies explicitly scoped to Path=/.",
		"Use the narrowest practical Path when the cookie is needed by only part of the application.",
		cookieReference,
	)
	return cookieObservationRule(metadata, findings.SeverityInfo, findings.ConfidenceMedium,
		func(observation cookie.Observation) bool { return observation.PathPresent && observation.Path == "/" },
		"The observed cookie was explicitly scoped to the root path.",
		"The cookie is available to every path on the host, which may be broader than necessary.",
	)
}

func newCookieSecurePrefixRule() Rule {
	metadata := baseMetadata(
		"cookie.secure_prefix_violation", "__Secure- cookie prefix requirements are violated", "cookie",
		findings.SeverityMedium,
		"Reports __Secure- cookies missing Secure or originating from a non-HTTPS URL.",
		"Set __Secure- cookies from HTTPS responses and include the Secure attribute.",
		cookieReference,
	)
	return cookieObservationRule(metadata, findings.SeverityMedium, findings.ConfidenceHigh,
		func(observation cookie.Observation) bool {
			return strings.HasPrefix(observation.Name, "__Secure-") &&
				(!observation.Secure || sourceScheme(observation.SourceURL) != "https")
		},
		"The observed __Secure- cookie did not satisfy its required Secure attribute and HTTPS-origin constraints.",
		"User agents may reject the cookie, defeating the integrity guarantees intended by the prefix.",
	)
}

func newCookieHostPrefixRule() Rule {
	metadata := baseMetadata(
		"cookie.host_prefix_violation", "__Host- cookie prefix requirements are violated", "cookie",
		findings.SeverityMedium,
		"Reports __Host- cookies that are not Secure, are not set from HTTPS, include Domain, or do not explicitly use Path=/.",
		"Set __Host- cookies from HTTPS with Secure and Path=/, and omit Domain.",
		cookieReference,
	)
	return cookieObservationRule(metadata, findings.SeverityMedium, findings.ConfidenceHigh,
		func(observation cookie.Observation) bool {
			return strings.HasPrefix(observation.Name, "__Host-") &&
				(!observation.Secure || sourceScheme(observation.SourceURL) != "https" ||
					observation.DomainPresent || !observation.PathPresent || observation.Path != "/")
		},
		"The observed __Host- cookie did not satisfy all Secure, HTTPS-origin, host-only, and Path=/ constraints.",
		"User agents may reject the cookie, defeating the host-bound integrity guarantees intended by the prefix.",
	)
}

func sourceScheme(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Scheme)
}

func newCookieConflictingScopeRule() Rule {
	metadata := baseMetadata(
		"cookie.conflicting_scope", "Duplicate cookie name has conflicting scope", "cookie",
		findings.SeverityMedium,
		"Reports repeated cookie names observed with different domain or path scopes.",
		"Use distinct names or one unambiguous domain and path scope for each logical cookie.",
		cookieReference,
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		type group struct {
			first  cookie.Observation
			scopes map[string]struct{}
		}
		groups := make(map[string]*group)
		for _, observed := range sortedCookieObservations(input) {
			observation := observed.observation
			current := groups[observation.Name]
			if current == nil {
				current = &group{first: observation, scopes: make(map[string]struct{})}
				groups[observation.Name] = current
			}
			current.scopes[cookieScope(observation)] = struct{}{}
		}
		names := make([]string, 0, len(groups))
		for name, current := range groups {
			if len(current.scopes) > 1 {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		results := make([]findings.Draft, 0, min(len(names), maxCookieFindingsPerRule))
		for _, name := range names {
			current := groups[name]
			scopes := make([]string, 0, len(current.scopes))
			for scope := range current.scopes {
				scopes = append(scopes, scope)
			}
			slices.Sort(scopes)
			evidence := cookieEvidence(current.first)
			evidence["scope_count"] = strconv.Itoa(len(scopes))
			evidence["scope_a"] = scopes[0]
			evidence["scope_b"] = scopes[1]
			results = append(results, draft(metadata, validAffectedURL(current.first.SourceURL),
				findings.SeverityMedium, findings.ConfidenceHigh, evidence,
				"The same bounded cookie name was observed with conflicting domain or path scopes.",
				"Multiple same-named cookies can create ambiguous server and browser behavior and may cause a less restricted value to be used.",
			))
			if len(results) >= maxCookieFindingsPerRule {
				break
			}
		}
		return results
	}}
}

func cookieScope(observation cookie.Observation) string {
	domain := "host:" + sourceHost(observation.SourceURL)
	if observation.DomainPresent {
		domain = "domain:" + strings.ToLower(strings.TrimPrefix(observation.Domain, "."))
	}
	path := "default:" + defaultCookiePath(observation.SourceURL)
	if observation.PathPresent {
		path = "path:" + observation.Path
	}
	return domain + "|" + path
}

func sourceHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

func defaultCookiePath(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Path == "" || parsed.Path[0] != '/' || parsed.Path == "/" {
		return "/"
	}
	lastSlash := strings.LastIndex(parsed.Path, "/")
	if lastSlash <= 0 {
		return "/"
	}
	return parsed.Path[:lastSlash]
}

func newCookieLongLivedSensitiveRule() Rule {
	metadata := baseMetadata(
		"cookie.long_lived_sensitive", "Sensitive-looking cookie has a long lifetime", "cookie",
		findings.SeverityLow,
		"Reports cookies whose bounded name looks security-sensitive and whose Max-Age or Expires metadata exceeds 30 days.",
		"Use the shortest practical lifetime and rotate authentication or session cookies after security-sensitive events.",
		cookieReference,
	)
	metadata.EvaluationConfiguration = EvaluationConfiguration{{
		Name: "long-lived-threshold-seconds", Value: strconv.FormatInt(longLivedCookieSeconds, 10),
	}}
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		results := make([]findings.Draft, 0)
		for _, observed := range sortedCookieObservations(input) {
			observation := observed.observation
			if !sensitiveCookieNamePattern.MatchString(observation.Name) {
				continue
			}
			lifetime, basis, expiry, longLived := cookieLifetime(observation, observed.timestamp)
			if !longLived {
				continue
			}
			evidence := cookieEvidence(observation)
			evidence["lifetime_basis"] = basis
			evidence["lifetime_seconds"] = strconv.FormatInt(lifetime, 10)
			evidence["threshold_seconds"] = strconv.FormatInt(longLivedCookieSeconds, 10)
			if !expiry.IsZero() {
				evidence["expires_at"] = expiry.UTC().Format(time.RFC3339)
			}
			results = append(results, draft(metadata, validAffectedURL(observation.SourceURL),
				findings.SeverityLow, findings.ConfidenceMedium, evidence,
				"The bounded cookie name appears security-sensitive and its expiry metadata exceeds the configured 30-day threshold.",
				"A long-lived authentication or session cookie can extend the useful lifetime of a stolen credential, but sensitivity is inferred from the name only.",
			))
			if len(results) >= maxCookieFindingsPerRule {
				break
			}
		}
		return results
	}}
}

func cookieLifetime(observation cookie.Observation, timestamp time.Time) (int64, string, time.Time, bool) {
	if observation.MaxAgePresent {
		return observation.MaxAge, "max_age", time.Time{}, observation.MaxAge > longLivedCookieSeconds
	}
	if !observation.ExpiresPresent || timestamp.IsZero() || !observation.Expires.After(timestamp) {
		return 0, "", time.Time{}, false
	}
	seconds := int64(observation.Expires.Sub(timestamp) / time.Second)
	return seconds, "expires", observation.Expires, seconds > longLivedCookieSeconds
}
