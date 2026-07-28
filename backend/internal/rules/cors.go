package rules

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/cors"
)

const corsCategory = "cors"

const corsLimitExplanation = "The probes were credential-free and unauthenticated, so this route-specific observation does not establish access to authenticated or sensitive data."

type corsResponse struct {
	method           string
	origin           string
	status           int
	allowOrigin      observedHeader
	allowCredentials observedHeader
	allowMethods     observedHeader
	allowHeaders     observedHeader
	vary             observedHeader
}

func corsProductionRules() []Rule {
	return []Rule{
		newCORSAttackerReflectionRule(),
		newCORSBroadHeadersRule(),
		newCORSBroadMethodsRule(),
		newCORSCredentialsRule(),
		newCORSInconsistentPreflightRule(),
		newCORSMissingVaryRule(),
		newCORSWildcardOriginRule(),
	}
}

func corsResponses(input EvaluationContext) (corsResponse, bool, corsResponse, bool, corsResponse, bool) {
	var baseline corsResponse
	transaction, baselineOK := finalTransaction(input)
	if baselineOK {
		baseline = corsResponse{
			method:           transaction.Method,
			origin:           "(none)",
			status:           transaction.ResponseStatus,
			allowOrigin:      headerValues(transaction.ResponseHeaders, "Access-Control-Allow-Origin"),
			allowCredentials: headerValues(transaction.ResponseHeaders, "Access-Control-Allow-Credentials"),
			allowMethods:     headerValues(transaction.ResponseHeaders, "Access-Control-Allow-Methods"),
			allowHeaders:     headerValues(transaction.ResponseHeaders, "Access-Control-Allow-Headers"),
			vary:             headerValues(transaction.ResponseHeaders, "Vary"),
		}
		if baseline.method == "" {
			baseline.method = http.MethodGet
		}
	}

	observation := cors.CloneObservation(input.CORS)
	if observation.Availability == cors.AvailabilityUnavailable {
		return baseline, baselineOK, corsResponse{}, false, corsResponse{}, false
	}
	var get, options corsResponse
	var getOK, optionsOK bool
	for _, probe := range observation.Probes {
		response := corsResponse{
			method:           probe.Method,
			origin:           cors.AttackerOrigin,
			status:           probe.StatusCode,
			allowOrigin:      corsObserved(probe.Response.AllowOrigin),
			allowCredentials: corsObserved(probe.Response.AllowCredentials),
			allowMethods:     corsObserved(probe.Response.AllowMethods),
			allowHeaders:     corsObserved(probe.Response.AllowHeaders),
			vary:             corsObserved(probe.Response.Vary),
		}
		switch probe.Method {
		case http.MethodGet:
			if !getOK {
				get, getOK = response, true
			}
		case http.MethodOptions:
			if !optionsOK {
				options, optionsOK = response, true
			}
		}
	}
	return baseline, baselineOK, get, getOK, options, optionsOK
}

func corsObserved(values []string) observedHeader {
	result := observedHeader{present: len(values) > 0}
	totalRunes := 0
	for _, value := range values {
		remaining := maxHeaderTotalRunes - totalRunes
		if len(result.values) >= maxHeaderValues || remaining <= 0 {
			result.truncated = true
			break
		}
		clean, shortened := boundedText(value, min(maxHeaderValueRunes, remaining))
		result.values = append(result.values, clean)
		totalRunes += len([]rune(clean))
		result.truncated = result.truncated || shortened
		if shortened {
			break
		}
	}
	return result
}

func corsSingleValue(observed observedHeader) (string, bool) {
	if !observed.present || observed.truncated || len(observed.values) != 1 {
		return "", false
	}
	value := strings.TrimSpace(observed.values[0])
	return value, value != ""
}

func corsAllowsWildcard(response corsResponse) bool {
	value, ok := corsSingleValue(response.allowOrigin)
	return ok && value == "*"
}

func corsReflectsAttacker(response corsResponse) bool {
	value, ok := corsSingleValue(response.allowOrigin)
	return ok && value == cors.AttackerOrigin
}

func corsAllowsCredentials(response corsResponse) bool {
	value, ok := corsSingleValue(response.allowCredentials)
	return ok && value == "true"
}

func corsHasVaryOrigin(response corsResponse) bool {
	if response.vary.truncated {
		return false
	}
	for _, value := range response.vary.values {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "Origin") || strings.TrimSpace(token) == "*" {
				return true
			}
		}
	}
	return false
}

func corsTokens(observed observedHeader) ([]string, bool) {
	if !observed.present || observed.truncated {
		return nil, false
	}
	tokens := make([]string, 0)
	for _, value := range observed.values {
		for _, raw := range strings.Split(value, ",") {
			token := strings.ToUpper(strings.TrimSpace(raw))
			if token == "" {
				return nil, false
			}
			tokens = append(tokens, token)
			if len(tokens) > maxHeaderValues {
				return nil, false
			}
		}
	}
	return tokens, true
}

func corsContainsToken(observed observedHeader, wanted string) bool {
	tokens, ok := corsTokens(observed)
	if !ok {
		return false
	}
	for _, token := range tokens {
		if token == "*" || token == wanted {
			return true
		}
	}
	return false
}

func corsSuccessful(status int) bool {
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}

func corsEvidence(response corsResponse) map[string]string {
	return map[string]string{
		"probe_method": response.method,
		"probe_origin": response.origin,
		"status":       strconv.Itoa(response.status),
	}
}

func corsAffected(input EvaluationContext) string {
	transaction, _ := finalTransaction(input)
	return validAffectedURL(input.FinalURL, transaction.RequestURL, input.InitialURL)
}

func corsProbeExplanation(response corsResponse) string {
	return "The observation was made using " + response.method + " with Origin: " + response.origin + ". " + corsLimitExplanation
}

func newCORSWildcardOriginRule() Rule {
	metadata := baseMetadata(
		"cors.wildcard_origin", "CORS permits any origin", corsCategory, findings.SeverityInfo,
		"Reports an unambiguous Access-Control-Allow-Origin wildcard on the final route.",
		"Restrict Access-Control-Allow-Origin to explicitly trusted origins when cross-origin access is not intentionally public.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		baseline, baselineOK, get, getOK, options, optionsOK := corsResponses(input)
		for _, candidate := range []struct {
			response corsResponse
			ok       bool
		}{{get, getOK}, {options, optionsOK}, {baseline, baselineOK}} {
			if !candidate.ok || !corsAllowsWildcard(candidate.response) {
				continue
			}
			severity := findings.SeverityInfo
			explanation := "The response allowed any origin with Access-Control-Allow-Origin: *. "
			impact := "This route may be intentionally public; the wildcard allows browser scripts from any origin to read non-credentialed responses."
			if corsAllowsCredentials(candidate.response) {
				severity = findings.SeverityLow
				explanation += "It also sent Access-Control-Allow-Credentials: true, but browsers reject the wildcard-and-credentials combination rather than expose a credentialed response. "
				impact = "The contradictory policy is misleading and may cause failed CORS requests, but this observation is not evidence of credentialed cross-origin data exposure."
			}
			return []findings.Draft{draft(metadata, corsAffected(input), severity, findings.ConfidenceHigh,
				corsEvidence(candidate.response), explanation+corsProbeExplanation(candidate.response), impact)}
		}
		return nil
	}}
}

func newCORSAttackerReflectionRule() Rule {
	metadata := baseMetadata(
		"cors.attacker_origin_reflection", "CORS reflects an arbitrary origin", corsCategory, findings.SeverityMedium,
		"Reports the fixed attacker origin when it is reflected as the sole allowed origin.",
		"Validate Origin against an explicit allowlist and emit Access-Control-Allow-Origin only for trusted origins.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		_, _, get, getOK, options, optionsOK := corsResponses(input)
		for _, candidate := range []struct {
			response corsResponse
			ok       bool
		}{{get, getOK}, {options, optionsOK}} {
			if !candidate.ok || !corsReflectsAttacker(candidate.response) {
				continue
			}
			severity := findings.SeverityMedium
			impact := "Any web origin may be able to read this route's non-credentialed response if the reflection applies consistently."
			if corsAllowsCredentials(candidate.response) {
				severity = findings.SeverityHigh
				impact = "A browser could make credentialed cross-origin responses readable when the user has applicable credentials, but this unauthenticated probe did not verify sensitive content or credential delivery."
			}
			return []findings.Draft{draft(metadata, corsAffected(input), severity, findings.ConfidenceHigh,
				corsEvidence(candidate.response),
				"The response reflected the fixed attacker origin as its sole Access-Control-Allow-Origin value. "+corsProbeExplanation(candidate.response),
				impact)}
		}
		return nil
	}}
}

func newCORSCredentialsRule() Rule {
	metadata := baseMetadata(
		"cors.credentials_enabled", "CORS credentials are enabled", corsCategory, findings.SeverityInfo,
		"Reports Access-Control-Allow-Credentials: true with context from the corresponding allowed origin.",
		"Enable credentialed CORS only for explicitly trusted origins and routes that require it.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Credentials",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		baseline, baselineOK, get, getOK, options, optionsOK := corsResponses(input)
		for _, candidate := range []struct {
			response corsResponse
			ok       bool
		}{{get, getOK}, {options, optionsOK}, {baseline, baselineOK}} {
			response := candidate.response
			if !candidate.ok || !corsAllowsCredentials(response) {
				continue
			}
			severity := findings.SeverityInfo
			explanation := "The response enabled CORS credentials. "
			impact := "Credential support alone does not grant an origin access; a browser also requires a matching non-wildcard allowed origin."
			if corsReflectsAttacker(response) {
				severity = findings.SeverityHigh
				impact = "Together with attacker-origin reflection, credentialed cross-origin responses could be readable when a user has applicable credentials."
			} else if corsAllowsWildcard(response) {
				severity = findings.SeverityLow
				explanation += "Browsers reject credentials when Access-Control-Allow-Origin is *, so this combination is not a valid credentialed data exposure. "
				impact = "The contradictory policy can break intended cross-origin requests but is not evidence that browsers expose credentialed responses."
			}
			return []findings.Draft{draft(metadata, corsAffected(input), severity, findings.ConfidenceHigh,
				corsEvidence(response), explanation+corsProbeExplanation(response), impact)}
		}
		return nil
	}}
}

func newCORSMissingVaryRule() Rule {
	metadata := baseMetadata(
		"cors.missing_vary_origin", "Dynamic CORS response omits Vary: Origin", corsCategory, findings.SeverityLow,
		"Reports attacker-origin reflection without a corresponding Vary: Origin response token.",
		"Add Origin to Vary whenever Access-Control-Allow-Origin changes based on the request Origin.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin#cors_and_caching",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		baseline, baselineOK, get, getOK, _, _ := corsResponses(input)
		if !baselineOK || !getOK || !corsReflectsAttacker(get) || corsHasVaryOrigin(get) {
			return nil
		}
		baselineOrigin, baselineHasOrigin := corsSingleValue(baseline.allowOrigin)
		if baselineHasOrigin && baselineOrigin == cors.AttackerOrigin {
			return nil
		}
		severity := findings.SeverityLow
		if corsAllowsCredentials(get) {
			severity = findings.SeverityMedium
		}
		evidence := corsEvidence(get)
		evidence["baseline_method"] = baseline.method
		evidence["baseline_origin"] = baseline.origin
		evidence["vary_origin"] = "false"
		return []findings.Draft{draft(metadata, corsAffected(input), severity, findings.ConfidenceHigh, evidence,
			"The no-Origin final response differed from the GET probe that reflected Origin: "+cors.AttackerOrigin+", but that probe response did not include Vary: Origin. "+corsProbeExplanation(get),
			"Shared caches may reuse an origin-specific response for another origin; impact depends on this route's cacheability and intermediaries.")}
	}}
}

func newCORSBroadMethodsRule() Rule {
	metadata := baseMetadata(
		"cors.broad_allowed_methods", "CORS preflight permits broad methods", corsCategory, findings.SeverityLow,
		"Reports wildcard or state-changing methods in Access-Control-Allow-Methods.",
		"Allow only the cross-origin methods required by this route.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Methods",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		_, _, _, _, options, optionsOK := corsResponses(input)
		if !optionsOK {
			return nil
		}
		tokens, valid := corsTokens(options.allowMethods)
		if !valid {
			return nil
		}
		var broad []string
		for _, token := range tokens {
			switch token {
			case "*", http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				broad = append(broad, token)
			}
		}
		if len(broad) == 0 {
			return nil
		}
		severity := findings.SeverityLow
		if corsReflectsAttacker(options) && corsAllowsCredentials(options) {
			severity = findings.SeverityMedium
		}
		evidence := corsEvidence(options)
		evidence["broad_methods"] = strings.Join(broad, ",")
		return []findings.Draft{draft(metadata, corsAffected(input), severity, findings.ConfidenceHigh, evidence,
			"The OPTIONS preflight response advertised broad or state-changing methods: "+strings.Join(broad, ", ")+". "+corsProbeExplanation(options),
			"The policy may authorize more cross-origin request methods than this route needs; the probe requested only GET and did not attempt a state-changing operation.")}
	}}
}

func newCORSBroadHeadersRule() Rule {
	metadata := baseMetadata(
		"cors.broad_allowed_headers", "CORS preflight permits broad headers", corsCategory, findings.SeverityLow,
		"Reports wildcard or security-sensitive names in Access-Control-Allow-Headers.",
		"Allow only the cross-origin request headers required by this route.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Headers",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		_, _, _, _, options, optionsOK := corsResponses(input)
		if !optionsOK {
			return nil
		}
		tokens, valid := corsTokens(options.allowHeaders)
		if !valid {
			return nil
		}
		var broad []string
		for _, token := range tokens {
			switch token {
			case "*", "AUTHORIZATION", "PROXY-AUTHORIZATION":
				broad = append(broad, token)
			}
		}
		if len(broad) == 0 {
			return nil
		}
		severity := findings.SeverityLow
		if corsReflectsAttacker(options) && corsAllowsCredentials(options) {
			severity = findings.SeverityMedium
		}
		evidence := corsEvidence(options)
		evidence["broad_headers"] = strings.Join(broad, ",")
		return []findings.Draft{draft(metadata, corsAffected(input), severity, findings.ConfidenceHigh, evidence,
			"The OPTIONS preflight response advertised wildcard or security-sensitive request headers: "+strings.Join(broad, ", ")+". "+corsProbeExplanation(options),
			"The policy may authorize more cross-origin request headers than this route needs; the probe requested only Content-Type and sent no credentials.")}
	}}
}

func newCORSInconsistentPreflightRule() Rule {
	metadata := baseMetadata(
		"cors.inconsistent_preflight", "CORS GET and preflight responses are inconsistent", corsCategory, findings.SeverityLow,
		"Reports contradictory origin or credential decisions between the fixed GET and OPTIONS probes.",
		"Apply one consistent CORS policy to actual and preflight responses for this route.",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS#preflighted_requests",
	)
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		_, _, get, getOK, options, optionsOK := corsResponses(input)
		if !getOK || !optionsOK {
			return nil
		}
		getOrigin, getOriginOK := corsSingleValue(get.allowOrigin)
		optionsOrigin, optionsOriginOK := corsSingleValue(options.allowOrigin)
		originMismatch := getOriginOK != optionsOriginOK || (getOriginOK && getOrigin != optionsOrigin)
		credentialsMismatch := corsAllowsCredentials(get) != corsAllowsCredentials(options)
		getReady := corsSuccessful(get.status) && getOriginOK
		optionsReady := corsSuccessful(options.status) && optionsOriginOK &&
			corsContainsToken(options.allowMethods, cors.PreflightMethod) &&
			corsContainsToken(options.allowHeaders, strings.ToUpper(cors.PreflightHeader))
		preflightMismatch := getReady != optionsReady
		if !originMismatch && !credentialsMismatch && !preflightMismatch {
			return nil
		}
		evidence := map[string]string{
			"probe_method":           http.MethodOptions,
			"probe_origin":           cors.AttackerOrigin,
			"get_status":             strconv.Itoa(get.status),
			"options_status":         strconv.Itoa(options.status),
			"origin_consistent":      strconv.FormatBool(!originMismatch),
			"credentials_consistent": strconv.FormatBool(!credentialsMismatch),
			"preflight_consistent":   strconv.FormatBool(!preflightMismatch),
		}
		return []findings.Draft{draft(metadata, corsAffected(input), findings.SeverityLow, findings.ConfidenceHigh, evidence,
			"The GET and OPTIONS responses made different CORS origin or credential decisions for Origin: "+cors.AttackerOrigin+". Both probes were credential-free; the preflight requested method GET and header Content-Type. "+corsLimitExplanation,
			"Browsers may reject cross-origin requests or observe policy behavior that differs between preflight and the actual response.")}
	}}
}
