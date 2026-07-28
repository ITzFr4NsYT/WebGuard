package rules

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

func TestTLSProductionRules(t *testing.T) {
	now := time.Date(2026, 7, 28, 1, 2, 3, 0, time.UTC)
	base := certificate.Observation{
		Sequence: 0, SourceURL: "https://example.com/path?secret=removed",
		Subject: "CN=example.com", Issuer: "CN=issuer.example",
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		DNSNames: []string{"example.com"}, SignatureAlgorithm: "SHA256-RSA",
		PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048,
		HostnameVerified: true, ChainVerified: true,
		VerificationStatus: certificate.StatusVerified, ObservedAt: now,
	}
	tests := []struct {
		name         string
		ruleID       string
		change       func(*certificate.Observation)
		wantCount    int
		wantSeverity findings.Severity
		evidenceKey  string
		evidenceWant string
	}{
		{"valid certificate", "tls.expired", func(*certificate.Observation) {}, 0, "", "", ""},
		{"expired", "tls.expired", func(item *certificate.Observation) {
			item.NotAfter = now
			item.VerificationStatus = certificate.StatusFailed
			item.ChainVerified = false
			item.VerificationErrorCategory = certificate.ErrorExpired
		}, 1, findings.SeverityHigh, "not_after", now.Format(time.RFC3339)},
		{"not yet valid", "tls.not_yet_valid", func(item *certificate.Observation) {
			item.NotBefore = now.Add(time.Second)
			item.VerificationStatus = certificate.StatusFailed
			item.ChainVerified = false
			item.VerificationErrorCategory = certificate.ErrorNotYetValid
		}, 1, findings.SeverityHigh, "not_before", now.Add(time.Second).Format(time.RFC3339)},
		{"hostname mismatch", "tls.hostname_mismatch", func(item *certificate.Observation) {
			item.HostnameVerified = false
			item.ChainVerified = false
			item.VerificationStatus = certificate.StatusFailed
			item.VerificationErrorCategory = certificate.ErrorHostnameMismatch
		}, 1, findings.SeverityHigh, "hostname_verified", "false"},
		{"untrusted chain", "tls.untrusted_chain", func(item *certificate.Observation) {
			item.ChainVerified = false
			item.VerificationStatus = certificate.StatusFailed
			item.VerificationErrorCategory = certificate.ErrorUntrustedChain
		}, 1, findings.SeverityHigh, "chain_verified", "false"},
		{"self signed", "tls.self_signed", func(item *certificate.Observation) {
			item.SelfSigned = true
			item.ChainVerified = false
			item.VerificationStatus = certificate.StatusFailed
			item.VerificationErrorCategory = certificate.ErrorUntrustedChain
		}, 1, findings.SeverityMedium, "self_signed", "true"},
		{"self signed suppresses duplicate untrusted", "tls.untrusted_chain", func(item *certificate.Observation) {
			item.SelfSigned = true
			item.ChainVerified = false
			item.VerificationStatus = certificate.StatusFailed
			item.VerificationErrorCategory = certificate.ErrorUntrustedChain
		}, 0, "", "", ""},
		{"approaching expiry at boundary", "tls.approaching_expiry", func(item *certificate.Observation) {
			item.NotAfter = now.Add(30 * 24 * time.Hour)
		}, 1, findings.SeverityMedium, "remaining_days", "30"},
		{"outside expiry window", "tls.approaching_expiry", func(item *certificate.Observation) {
			item.NotAfter = now.Add(30*24*time.Hour + time.Second)
		}, 0, "", "", ""},
		{"expired excluded from approaching", "tls.approaching_expiry", func(item *certificate.Observation) {
			item.NotAfter = now
		}, 0, "", "", ""},
		{"SHA1 signature", "tls.weak_cryptography", func(item *certificate.Observation) {
			item.SignatureAlgorithm = "SHA1-RSA"
		}, 1, findings.SeverityMedium, "signature_algorithm", "SHA1-RSA"},
		{"weak RSA key", "tls.weak_cryptography", func(item *certificate.Observation) {
			item.PublicKeyBits = 1024
		}, 1, findings.SeverityMedium, "public_key_bits", "1024"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := base
			observation.DNSNames = append([]string(nil), base.DNSNames...)
			test.change(&observation)
			got := evaluateProductionRule(t, test.ruleID, EvaluationContext{
				InitialURL:              "https://example.com/",
				FinalURL:                "https://example.com/path",
				CertificateObservations: []certificate.Observation{observation},
			})
			assertProductionResult(t, got, test.wantCount, test.wantSeverity, nil)
			if test.wantCount > 0 {
				if got[0].Evidence[test.evidenceKey] != test.evidenceWant {
					t.Fatalf("evidence[%q] = %q, want %q; all=%#v", test.evidenceKey, got[0].Evidence[test.evidenceKey], test.evidenceWant, got[0].Evidence)
				}
				if strings.Contains(got[0].AffectedURL, "?") ||
					got[0].Evidence["sequence"] != "0" ||
					got[0].Evidence["verification_status"] == "" {
					t.Fatalf("finding was not minimised and contextualised: %#v", got[0])
				}
			}
		})
	}
}

func TestTLSRulesAreDeterministicBoundedAndCancellationSafe(t *testing.T) {
	now := time.Date(2026, 7, 28, 1, 2, 3, 0, time.UTC)
	observations := make([]certificate.Observation, certificate.MaxObservations+3)
	for index := range observations {
		observations[index] = certificate.Observation{
			Sequence: index, SourceURL: "https://example.com/",
			NotAfter: now.Add(-time.Hour), ObservedAt: now,
			VerificationStatus:        certificate.StatusFailed,
			VerificationErrorCategory: certificate.ErrorExpired,
			Subject:                   strings.Repeat("s", certificate.MaxDistinguishedName),
		}
	}
	input := EvaluationContext{CertificateObservations: observations}
	first := evaluateProductionRule(t, "tls.expired", input)
	second := evaluateProductionRule(t, "tls.expired", input)
	if len(first) != certificate.MaxObservations || len(second) != len(first) {
		t.Fatalf("finding counts = %d/%d, want %d", len(first), len(second), certificate.MaxObservations)
	}
	for index := range first {
		if first[index].Evidence["sequence"] != second[index].Evidence["sequence"] {
			t.Fatalf("non-deterministic output: %#v / %#v", first, second)
		}
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, rule := range tlsProductionRules() {
		if drafts, err := rule.Evaluate(cancelled, input); err == nil || drafts != nil {
			t.Fatalf("%s cancelled evaluation = %#v, %v", rule.Metadata().ID, drafts, err)
		}
	}
}
