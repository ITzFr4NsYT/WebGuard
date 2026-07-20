package csp

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseHeadersPoliciesAndFirstDirectiveWins(t *testing.T) {
	result := ParseHeaders(map[string][]string{
		"content-security-policy": {
			"default-src 'self'; script-src 'self' https://cdn.example",
			"default-src 'none'; frame-ancestors 'none'",
		},
		"Content-Security-Policy-Report-Only": {
			"default-src *; SCRIPT-SRC 'unsafe-inline'; script-src 'none'",
		},
	})
	if len(result.Enforced) != 2 || len(result.ReportOnly) != 1 {
		t.Fatalf("policy counts = enforced %d report-only %d", len(result.Enforced), len(result.ReportOnly))
	}
	directive, ok := result.ReportOnly[0].Directive("script-src")
	if !ok || !reflect.DeepEqual(directive.Sources, []string{"'unsafe-inline'"}) {
		t.Fatalf("first script-src did not win: %#v", directive)
	}
	if !hasDiagnostic(result, "duplicate_directive", ReportOnly) {
		t.Fatalf("duplicate directive not diagnosed: %#v", result.Diagnostics)
	}
}

func TestParseHeadersSyntaxDiagnostics(t *testing.T) {
	tests := []struct {
		name  string
		value string
		code  string
	}{
		{"empty policy", "", "empty_directive"},
		{"leading empty directive", "; default-src 'self'", "empty_directive"},
		{"middle empty directive", "default-src 'self'; ; object-src 'none'", "empty_directive"},
		{"invalid directive name", "script_src 'self'", "invalid_directive_name"},
		{"unclosed quote", "script-src 'unsafe-inline", "suspicious_source_token"},
		{"unknown quoted token", "script-src 'surprise'", "suspicious_source_token"},
		{"embedded quote", "script-src https://exam'ple.test", "suspicious_source_token"},
		{"comma ambiguity", "default-src 'self', script-src *", "suspicious_source_token"},
		{"control character", "default-src 'self'\nscript-src *", "invalid_character"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := ParseHeaders(map[string][]string{EnforcedHeader: {test.value}})
			if !hasDiagnostic(result, test.code, Enforced) {
				t.Fatalf("diagnostics = %#v, want %q", result.Diagnostics, test.code)
			}
		})
	}
}

func TestParseHeadersAcceptsRealisticSourceTokens(t *testing.T) {
	value := "default-src 'self'; script-src 'nonce-YWJjZA==' 'sha256-YWJjZA==' https://cdn.example:443; " +
		"img-src 'self' data: https://*.images.example; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
	result := ParseHeaders(map[string][]string{EnforcedHeader: {value}})
	if len(result.Enforced) != 1 || !result.Enforced[0].Reliable {
		t.Fatalf("policy = %#v", result.Enforced)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code != "suspicious_source_token" {
			t.Fatalf("unexpected diagnostic: %#v", diagnostic)
		}
	}
	if directive, ok := result.Enforced[0].Directive("img-src"); !ok || len(directive.Sources) != 3 {
		t.Fatalf("img-src = %#v, %v", directive, ok)
	}
}

func TestParseHeadersKeepsEmptySourceListDirective(t *testing.T) {
	result := ParseHeaders(map[string][]string{EnforcedHeader: {"default-src; object-src 'none'"}})
	directive, ok := result.Enforced[0].Directive("default-src")
	if !ok || len(directive.Sources) != 0 || len(result.Diagnostics) != 0 {
		t.Fatalf("empty source-list directive = %#v, diagnostics=%#v", directive, result.Diagnostics)
	}
}

func TestParseHeadersBounds(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string][]string
		code    string
	}{
		{
			"oversized header",
			map[string][]string{EnforcedHeader: {strings.Repeat("a", MaxHeaderBytes+1)}},
			"input_limit_exceeded",
		},
		{
			"excessive headers",
			map[string][]string{EnforcedHeader: make([]string, MaxHeaders+1)},
			"header_count_exceeded",
		},
		{
			"excessive directives",
			map[string][]string{EnforcedHeader: {repeatedDirectives(MaxDirectivesPerPolicy + 1)}},
			"directive_count_exceeded",
		},
		{
			"excessive tokens",
			map[string][]string{EnforcedHeader: {"script-src " + strings.Repeat("x ", MaxTokensPerDirective+1)}},
			"token_count_exceeded",
		},
		{
			"oversized token",
			map[string][]string{EnforcedHeader: {"script-src " + strings.Repeat("x", MaxTokenBytes+1)}},
			"token_length_exceeded",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := ParseHeaders(test.headers)
			if !hasDiagnostic(result, test.code, Enforced) {
				t.Fatalf("diagnostics = %#v, want %q", result.Diagnostics, test.code)
			}
			for _, diagnostic := range result.Diagnostics {
				if len(diagnostic.Observed) > MaxDiagnosticTextBytes {
					t.Fatalf("unbounded diagnostic: %#v", diagnostic)
				}
			}
			if len(result.Diagnostics) > MaxDiagnostics {
				t.Fatalf("diagnostic count = %d, max %d", len(result.Diagnostics), MaxDiagnostics)
			}
		})
	}
}

func TestParseHeadersBoundsDiagnostics(t *testing.T) {
	result := ParseHeaders(map[string][]string{
		EnforcedHeader: {strings.Repeat(";", MaxDiagnostics*4)},
	})
	if len(result.Diagnostics) != MaxDiagnostics ||
		result.Diagnostics[len(result.Diagnostics)-1].Code != "diagnostic_count_exceeded" {
		t.Fatalf("bounded diagnostics = %#v", result.Diagnostics)
	}
}

func TestParseHeadersDeterministicAcrossMapOrderAndNeverPanics(t *testing.T) {
	firstHeaders := map[string][]string{
		"content-security-policy": {"default-src 'self'; default-src *"},
		"Content-Security-Policy": {"object-src 'none'"},
	}
	secondHeaders := map[string][]string{
		"Content-Security-Policy": {"object-src 'none'"},
		"content-security-policy": {"default-src 'self'; default-src *"},
	}
	first := ParseHeaders(firstHeaders)
	second := ParseHeaders(secondHeaders)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("non-deterministic parse:\n%#v\n%#v", first, second)
	}

	adversarial := []map[string][]string{
		nil,
		{"": nil},
		{EnforcedHeader: nil},
		{EnforcedHeader: {strings.Repeat("\x00;", 1000)}},
		{EnforcedHeader: {strings.Repeat("';", 1000)}},
	}
	for _, headers := range adversarial {
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("ParseHeaders panicked for adversarial input: %v", recovered)
				}
			}()
			_ = ParseHeaders(headers)
		}()
	}
}

func hasDiagnostic(result Result, code string, kind Kind) bool {
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == code && diagnostic.Kind == kind {
			return true
		}
	}
	return false
}

func repeatedDirectives(count int) string {
	var builder strings.Builder
	for index := 0; index < count; index++ {
		if index > 0 {
			builder.WriteByte(';')
		}
		builder.WriteString("x")
		builder.WriteString(strings.Repeat("a", index/26))
		builder.WriteByte(byte('a' + index%26))
	}
	return builder.String()
}
