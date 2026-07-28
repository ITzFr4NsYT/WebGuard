package rules

import (
	"strconv"
	"strings"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

const approachingExpiryWindow = 30 * 24 * time.Hour

func tlsProductionRules() []Rule {
	return []Rule{
		newTLSApproachingExpiryRule(),
		newTLSExpiredRule(),
		newTLSHostnameMismatchRule(),
		newTLSNotYetValidRule(),
		newTLSSelfSignedRule(),
		newTLSUntrustedChainRule(),
		newTLSWeakCryptographyRule(),
	}
}

func newTLSExpiredRule() Rule {
	metadata := baseMetadata(
		"tls.expired", "TLS certificate has expired", "tls", findings.SeverityHigh,
		"Reports an observed leaf certificate whose validity period has ended.",
		"Replace or renew the certificate and deploy the complete trusted chain.",
		"https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5",
	)
	return tlsRule(metadata, func(observation certificate.Observation) (findings.Draft, bool) {
		if observation.NotAfter.IsZero() || observation.ObservedAt.IsZero() ||
			observation.ObservedAt.Before(observation.NotAfter) {
			return findings.Draft{}, false
		}
		return tlsDraft(
			metadata,
			observation,
			findings.SeverityHigh,
			map[string]string{
				"not_after":   observation.NotAfter.UTC().Format(time.RFC3339),
				"observed_at": observation.ObservedAt.UTC().Format(time.RFC3339),
			},
			"The observed leaf certificate was outside its validity period at scan time.",
			"Standards-compliant clients reject expired certificates, preventing a trusted HTTPS connection.",
		)
	})
}

func newTLSNotYetValidRule() Rule {
	metadata := baseMetadata(
		"tls.not_yet_valid", "TLS certificate is not yet valid", "tls", findings.SeverityHigh,
		"Reports an observed leaf certificate whose validity period has not started.",
		"Deploy a certificate whose validity period includes the current time and verify system clock configuration.",
		"https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5",
	)
	return tlsRule(metadata, func(observation certificate.Observation) (findings.Draft, bool) {
		if observation.NotBefore.IsZero() || observation.ObservedAt.IsZero() ||
			!observation.ObservedAt.Before(observation.NotBefore) {
			return findings.Draft{}, false
		}
		return tlsDraft(
			metadata,
			observation,
			findings.SeverityHigh,
			map[string]string{
				"not_before":  observation.NotBefore.UTC().Format(time.RFC3339),
				"observed_at": observation.ObservedAt.UTC().Format(time.RFC3339),
			},
			"The observed leaf certificate was not valid yet at scan time.",
			"Standards-compliant clients reject certificates before their validity period begins.",
		)
	})
}

func newTLSHostnameMismatchRule() Rule {
	metadata := baseMetadata(
		"tls.hostname_mismatch", "TLS certificate does not match the requested hostname", "tls",
		findings.SeverityHigh,
		"Reports a verified TLS handshake failure caused by certificate hostname mismatch.",
		"Deploy a certificate containing the requested hostname in an appropriate subject alternative name.",
		"https://www.rfc-editor.org/rfc/rfc6125",
	)
	return tlsRule(metadata, func(observation certificate.Observation) (findings.Draft, bool) {
		if observation.VerificationErrorCategory != certificate.ErrorHostnameMismatch {
			return findings.Draft{}, false
		}
		return tlsDraft(
			metadata,
			observation,
			findings.SeverityHigh,
			map[string]string{
				"hostname_verified": "false",
				"dns_names":         boundedStringList(observation.DNSNames),
			},
			"The TLS verifier rejected the certificate because it did not identify the requested hostname.",
			"Clients cannot establish an authenticated HTTPS connection to the requested hostname.",
		)
	})
}

func newTLSUntrustedChainRule() Rule {
	metadata := baseMetadata(
		"tls.untrusted_chain", "TLS certificate chain is not trusted", "tls", findings.SeverityHigh,
		"Reports a certificate chain rejected by the configured system trust store.",
		"Deploy a certificate issued by an appropriate trusted authority and include required intermediate certificates.",
		"https://www.rfc-editor.org/rfc/rfc5280#section-6",
	)
	return tlsRule(metadata, func(observation certificate.Observation) (findings.Draft, bool) {
		if observation.VerificationErrorCategory != certificate.ErrorUntrustedChain ||
			observation.SelfSigned {
			return findings.Draft{}, false
		}
		return tlsDraft(
			metadata,
			observation,
			findings.SeverityHigh,
			map[string]string{
				"chain_verified": "false",
				"issuer":         valueOrUnknown(observation.Issuer),
			},
			"The system trust store could not build a trusted chain for the observed certificate.",
			"Clients using a comparable trust store may reject the HTTPS connection.",
		)
	})
}

func newTLSSelfSignedRule() Rule {
	metadata := baseMetadata(
		"tls.self_signed", "TLS certificate is self-signed", "tls", findings.SeverityMedium,
		"Reports a leaf certificate that names and cryptographically signs itself.",
		"Use a certificate issued through the organisation's intended trust model and deploy the required chain.",
		"https://www.rfc-editor.org/rfc/rfc5280",
	)
	return tlsRule(metadata, func(observation certificate.Observation) (findings.Draft, bool) {
		if !observation.SelfSigned {
			return findings.Draft{}, false
		}
		return tlsDraft(
			metadata,
			observation,
			findings.SeverityMedium,
			map[string]string{
				"self_signed": "true",
				"subject":     valueOrUnknown(observation.Subject),
			},
			"The observed leaf certificate has the same issuer and subject and verifies with its own public key.",
			"Self-signed certificates are not trusted by clients unless that certificate is explicitly distributed as a trust anchor.",
		)
	})
}

func newTLSApproachingExpiryRule() Rule {
	metadata := baseMetadata(
		"tls.approaching_expiry", "TLS certificate expires within 30 days", "tls",
		findings.SeverityMedium,
		"Reports a currently valid certificate with no more than 30 days remaining.",
		"Renew and deploy the certificate before expiry, allowing time to validate the deployed chain.",
		"https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5",
	)
	metadata.EvaluationConfiguration = EvaluationConfiguration{{
		Name: "expiry_warning_days", Value: "30",
	}}
	return tlsRule(metadata, func(observation certificate.Observation) (findings.Draft, bool) {
		if observation.NotAfter.IsZero() || observation.ObservedAt.IsZero() {
			return findings.Draft{}, false
		}
		remaining := observation.NotAfter.Sub(observation.ObservedAt)
		if remaining <= 0 || remaining > approachingExpiryWindow {
			return findings.Draft{}, false
		}
		days := int64(remaining / (24 * time.Hour))
		return tlsDraft(
			metadata,
			observation,
			findings.SeverityMedium,
			map[string]string{
				"not_after":      observation.NotAfter.UTC().Format(time.RFC3339),
				"remaining_days": strconv.FormatInt(days, 10),
			},
			"The observed leaf certificate had 30 days or less remaining at scan time.",
			"Without timely renewal, the certificate will expire and trusted clients will reject the connection.",
		)
	})
}

func newTLSWeakCryptographyRule() Rule {
	metadata := baseMetadata(
		"tls.weak_cryptography", "TLS certificate uses reliably detectable weak cryptography", "tls",
		findings.SeverityMedium,
		"Reports MD2, MD5, or SHA-1 certificate signatures and RSA public keys below 2048 bits.",
		"Replace the certificate with one using a modern signature algorithm and an RSA key of at least 2048 bits or an appropriate modern alternative.",
		"https://www.rfc-editor.org/rfc/rfc9155",
	)
	return tlsRule(metadata, func(observation certificate.Observation) (findings.Draft, bool) {
		signature := strings.ToUpper(observation.SignatureAlgorithm)
		weakSignature := strings.Contains(signature, "MD2") ||
			strings.Contains(signature, "MD5") ||
			strings.Contains(signature, "SHA1")
		weakRSA := strings.EqualFold(observation.PublicKeyAlgorithm, "RSA") &&
			observation.PublicKeyBits > 0 && observation.PublicKeyBits < 2048
		if !weakSignature && !weakRSA {
			return findings.Draft{}, false
		}
		evidence := map[string]string{
			"signature_algorithm":  valueOrUnknown(observation.SignatureAlgorithm),
			"public_key_algorithm": valueOrUnknown(observation.PublicKeyAlgorithm),
			"public_key_bits":      strconv.Itoa(observation.PublicKeyBits),
		}
		return tlsDraft(
			metadata,
			observation,
			findings.SeverityMedium,
			evidence,
			"The observed leaf certificate uses a signature or public-key parameter with well-established cryptographic weakness.",
			"Weak certificate cryptography may be rejected by modern clients and provides less security than current baseline algorithms.",
		)
	})
}

func tlsRule(
	metadata Metadata,
	evaluate func(certificate.Observation) (findings.Draft, bool),
) Rule {
	return productionRule{metadata: metadata, evaluate: func(input EvaluationContext) []findings.Draft {
		results := make([]findings.Draft, 0)
		for _, observation := range input.CertificateObservations {
			result, ok := evaluate(observation)
			if ok {
				results = append(results, result)
			}
		}
		return results
	}}
}

func tlsDraft(
	metadata Metadata,
	observation certificate.Observation,
	severity findings.Severity,
	evidence map[string]string,
	explanation string,
	impact string,
) (findings.Draft, bool) {
	affected := validAffectedURL(observation.SourceURL)
	if affected == "" {
		return findings.Draft{}, false
	}
	evidence["sequence"] = strconv.Itoa(observation.Sequence)
	evidence["verification_status"] = string(observation.VerificationStatus)
	return draft(
		metadata,
		affected,
		severity,
		findings.ConfidenceHigh,
		evidence,
		explanation,
		impact,
	), true
}

func boundedStringList(values []string) string {
	if len(values) == 0 {
		return "[]"
	}
	result := "["
	for index, value := range values {
		if index > 0 {
			result += ","
		}
		result += strconv.Quote(value)
	}
	return result + "]"
}

func valueOrUnknown(value string) string {
	if strings.TrimSpace(value) == "" {
		return "unavailable"
	}
	return value
}
