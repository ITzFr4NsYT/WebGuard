// Package csp provides bounded, deterministic parsing of Content Security Policy
// response headers. It deliberately returns diagnostics instead of parse errors so
// malformed remote input cannot abort a scan.
package csp

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	MaxHeaders             = 16
	MaxHeaderBytes         = 8192
	MaxTotalBytes          = 32768
	MaxDirectivesPerPolicy = 128
	MaxTokensPerDirective  = 256
	MaxTokenBytes          = 1024
	MaxDiagnostics         = 128
	MaxDiagnosticTextBytes = 256
)

const (
	EnforcedHeader   = "Content-Security-Policy"
	ReportOnlyHeader = "Content-Security-Policy-Report-Only"
)

type Kind string

const (
	Enforced   Kind = "enforced"
	ReportOnly Kind = "report-only"
)

type Directive struct {
	Name    string
	Sources []string
	Raw     string
	Index   int
}

type Policy struct {
	Kind        Kind
	HeaderIndex int
	Directives  []Directive
	Reliable    bool
}

func (policy Policy) Directive(name string) (Directive, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, directive := range policy.Directives {
		if directive.Name == name {
			return directive, true
		}
	}
	return Directive{}, false
}

type Diagnostic struct {
	Code           string
	Kind           Kind
	HeaderIndex    int
	DirectiveIndex int
	Directive      string
	Observed       string
}

type Result struct {
	Enforced    []Policy
	ReportOnly  []Policy
	Diagnostics []Diagnostic
}

// ParseHeaders locates CSP fields case-insensitively and parses each field value
// as a separate policy, as required by CSP's multiple-policy semantics.
func ParseHeaders(headers map[string][]string) Result {
	var result Result
	total := 0
	result.Enforced, total = collectAndParse(headers, EnforcedHeader, Enforced, total, &result.Diagnostics)
	result.ReportOnly, _ = collectAndParse(headers, ReportOnlyHeader, ReportOnly, total, &result.Diagnostics)
	sortDiagnostics(result.Diagnostics)
	if len(result.Diagnostics) > MaxDiagnostics {
		omitted := len(result.Diagnostics) - (MaxDiagnostics - 1)
		result.Diagnostics = append(result.Diagnostics[:MaxDiagnostics-1], Diagnostic{
			Code:           "diagnostic_count_exceeded",
			Kind:           Enforced,
			HeaderIndex:    -1,
			DirectiveIndex: -1,
			Observed:       strconv.Itoa(omitted),
		})
	}
	return result
}

func collectAndParse(headers map[string][]string, wanted string, kind Kind, total int, diagnostics *[]Diagnostic) ([]Policy, int) {
	keys := make([]string, 0)
	for key := range headers {
		if strings.EqualFold(strings.TrimSpace(key), wanted) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)

	policies := make([]Policy, 0)
	headerIndex := 0
	limited := false
	for _, key := range keys {
		for _, value := range headers[key] {
			if headerIndex >= MaxHeaders {
				limited = true
				continue
			}
			if len(value) > MaxHeaderBytes || total+len(value) > MaxTotalBytes {
				*diagnostics = append(*diagnostics, Diagnostic{
					Code: "input_limit_exceeded", Kind: kind, HeaderIndex: headerIndex,
					DirectiveIndex: -1, Observed: bounded(value),
				})
				policies = append(policies, Policy{Kind: kind, HeaderIndex: headerIndex, Reliable: false})
				total += min(len(value), MaxHeaderBytes)
				headerIndex++
				continue
			}
			total += len(value)
			policy := parsePolicy(value, kind, headerIndex, diagnostics)
			policies = append(policies, policy)
			headerIndex++
		}
	}
	if limited {
		*diagnostics = append(*diagnostics, Diagnostic{
			Code: "header_count_exceeded", Kind: kind, HeaderIndex: MaxHeaders,
			DirectiveIndex: -1, Observed: strconv.Itoa(MaxHeaders),
		})
	}
	return policies, total
}

func parsePolicy(value string, kind Kind, headerIndex int, diagnostics *[]Diagnostic) Policy {
	policy := Policy{Kind: kind, HeaderIndex: headerIndex, Directives: make([]Directive, 0), Reliable: true}
	if strings.IndexFunc(value, forbiddenCharacter) >= 0 {
		*diagnostics = append(*diagnostics, Diagnostic{
			Code: "invalid_character", Kind: kind, HeaderIndex: headerIndex,
			DirectiveIndex: -1, Observed: bounded(value),
		})
		policy.Reliable = false
	}

	parts := strings.Split(value, ";")
	seen := make(map[string]struct{}, min(len(parts), MaxDirectivesPerPolicy))
	for index, raw := range parts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			// A final semicolon is conventional and has no security meaning.
			if index != len(parts)-1 || strings.TrimSpace(value) == "" {
				*diagnostics = append(*diagnostics, Diagnostic{
					Code: "empty_directive", Kind: kind, HeaderIndex: headerIndex,
					DirectiveIndex: index, Observed: "",
				})
			}
			continue
		}
		if len(policy.Directives) >= MaxDirectivesPerPolicy {
			*diagnostics = append(*diagnostics, Diagnostic{
				Code: "directive_count_exceeded", Kind: kind, HeaderIndex: headerIndex,
				DirectiveIndex: index, Observed: bounded(trimmed),
			})
			policy.Reliable = false
			break
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if !validDirectiveName(name) {
			*diagnostics = append(*diagnostics, Diagnostic{
				Code: "invalid_directive_name", Kind: kind, HeaderIndex: headerIndex,
				DirectiveIndex: index, Directive: bounded(name), Observed: bounded(trimmed),
			})
			continue
		}
		if _, duplicate := seen[name]; duplicate {
			*diagnostics = append(*diagnostics, Diagnostic{
				Code: "duplicate_directive", Kind: kind, HeaderIndex: headerIndex,
				DirectiveIndex: index, Directive: name, Observed: bounded(trimmed),
			})
			continue
		}
		seen[name] = struct{}{}
		directive := Directive{Name: name, Raw: trimmed, Index: index, Sources: make([]string, 0)}
		for tokenIndex, token := range fields[1:] {
			if tokenIndex >= MaxTokensPerDirective {
				*diagnostics = append(*diagnostics, Diagnostic{
					Code: "token_count_exceeded", Kind: kind, HeaderIndex: headerIndex,
					DirectiveIndex: index, Directive: name, Observed: strconv.Itoa(MaxTokensPerDirective),
				})
				policy.Reliable = false
				break
			}
			if len(token) > MaxTokenBytes {
				*diagnostics = append(*diagnostics, Diagnostic{
					Code: "token_length_exceeded", Kind: kind, HeaderIndex: headerIndex,
					DirectiveIndex: index, Directive: name, Observed: bounded(token),
				})
				policy.Reliable = false
				continue
			}
			directive.Sources = append(directive.Sources, token)
			if suspiciousToken(token) {
				*diagnostics = append(*diagnostics, Diagnostic{
					Code: "suspicious_source_token", Kind: kind, HeaderIndex: headerIndex,
					DirectiveIndex: index, Directive: name, Observed: bounded(token),
				})
			}
		}
		policy.Directives = append(policy.Directives, directive)
	}
	return policy
}

func validDirectiveName(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || character == '-') {
			return false
		}
	}
	return true
}

func suspiciousToken(token string) bool {
	if strings.IndexFunc(token, forbiddenCharacter) >= 0 ||
		strings.ContainsAny(token, `";,`) {
		return true
	}
	if !strings.Contains(token, "'") {
		return false
	}
	lower := strings.ToLower(token)
	if len(lower) < 2 || lower[0] != '\'' || lower[len(lower)-1] != '\'' ||
		strings.Count(lower, "'") != 2 {
		return true
	}
	inner := lower[1 : len(lower)-1]
	switch inner {
	case "self", "none", "unsafe-inline", "unsafe-eval", "unsafe-hashes",
		"strict-dynamic", "report-sample", "wasm-unsafe-eval":
		return false
	}
	return !(strings.HasPrefix(inner, "nonce-") ||
		strings.HasPrefix(inner, "sha256-") ||
		strings.HasPrefix(inner, "sha384-") ||
		strings.HasPrefix(inner, "sha512-"))
}

func forbiddenCharacter(character rune) bool {
	return unicode.IsControl(character) || character == unicode.ReplacementChar
}

func bounded(value string) string {
	var builder strings.Builder
	builder.Grow(min(len(value), MaxDiagnosticTextBytes))
	for index, character := range value {
		if index >= MaxDiagnosticTextBytes*4 {
			break
		}
		if forbiddenCharacter(character) {
			continue
		}
		size := len(string(character))
		if builder.Len()+size > MaxDiagnosticTextBytes {
			break
		}
		builder.WriteRune(character)
	}
	return builder.String()
}

func sortDiagnostics(diagnostics []Diagnostic) {
	slices.SortStableFunc(diagnostics, func(left, right Diagnostic) int {
		if compared := strings.Compare(string(left.Kind), string(right.Kind)); compared != 0 {
			return compared
		}
		if left.HeaderIndex != right.HeaderIndex {
			return left.HeaderIndex - right.HeaderIndex
		}
		if left.DirectiveIndex != right.DirectiveIndex {
			return left.DirectiveIndex - right.DirectiveIndex
		}
		if compared := strings.Compare(left.Code, right.Code); compared != 0 {
			return compared
		}
		if compared := strings.Compare(left.Directive, right.Directive); compared != 0 {
			return compared
		}
		return strings.Compare(left.Observed, right.Observed)
	})
}
