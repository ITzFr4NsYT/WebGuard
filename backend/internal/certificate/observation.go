//lint:file-ignore SA1019 DSA is inspected read-only so legacy certificates can be reported; it is never generated or trusted.
package certificate

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

const (
	MaxObservations        = 6
	MaxDistinguishedName   = 1024
	MaxSerialNumber        = 128
	MaxDNSNames            = 100
	MaxDNSNameLength       = 253
	MaxAlgorithmLength     = 64
	MaxErrorCategoryLength = 64
	MaxSourceURLLength     = 2048
)

type VerificationStatus string

const (
	StatusVerified VerificationStatus = "verified"
	StatusFailed   VerificationStatus = "failed"
)

type ErrorCategory string

const (
	ErrorNone               ErrorCategory = ""
	ErrorHostnameMismatch   ErrorCategory = "hostname_mismatch"
	ErrorUntrustedChain     ErrorCategory = "untrusted_chain"
	ErrorExpired            ErrorCategory = "expired"
	ErrorNotYetValid        ErrorCategory = "not_yet_valid"
	ErrorMalformed          ErrorCategory = "malformed_certificate"
	ErrorInvalidCertificate ErrorCategory = "invalid_certificate"
	ErrorOther              ErrorCategory = "other_verification_failure"
)

// Observation contains bounded, display-safe metadata for one leaf certificate.
// Raw DER, raw verification errors, and certificate chains are deliberately omitted.
type Observation struct {
	ID                        int64
	PublicID                  uuid.UUID
	ScanID                    int64
	Sequence                  int
	SourceURL                 string
	Subject                   string
	Issuer                    string
	SerialNumber              string
	NotBefore                 time.Time
	NotAfter                  time.Time
	DNSNames                  []string
	SignatureAlgorithm        string
	PublicKeyAlgorithm        string
	PublicKeyBits             int
	HostnameVerified          bool
	ChainVerified             bool
	SelfSigned                bool
	VerificationStatus        VerificationStatus
	VerificationErrorCategory ErrorCategory
	ObservedAt                time.Time
	CreatedAt                 time.Time
}

// FromConnectionState creates a verified observation from a completed TLS handshake.
func FromConnectionState(
	hostname string,
	sourceURL string,
	sequence int,
	observedAt time.Time,
	state *tls.ConnectionState,
) (Observation, bool) {
	if state == nil || len(state.PeerCertificates) == 0 {
		return Observation{}, false
	}
	return build(
		hostname,
		sourceURL,
		sequence,
		observedAt,
		state.PeerCertificates[0],
		len(state.VerifiedChains) > 0,
		StatusVerified,
		ErrorNone,
	), true
}

// FromHandshakeError extracts any certificate made available by Go's verified
// TLS handshake. It never retries the handshake or performs independent trust
// verification.
func FromHandshakeError(
	hostname string,
	sourceURL string,
	sequence int,
	observedAt time.Time,
	handshakeError error,
) Observation {
	var leaf *x509.Certificate
	var verificationError *tls.CertificateVerificationError
	if errors.As(handshakeError, &verificationError) && len(verificationError.UnverifiedCertificates) > 0 {
		leaf = verificationError.UnverifiedCertificates[0]
	}
	if leaf == nil {
		var hostnameError x509.HostnameError
		if errors.As(handshakeError, &hostnameError) {
			leaf = hostnameError.Certificate
		}
	}
	if leaf == nil {
		var authorityError x509.UnknownAuthorityError
		if errors.As(handshakeError, &authorityError) {
			leaf = authorityError.Cert
		}
	}
	if leaf == nil {
		var invalidError x509.CertificateInvalidError
		if errors.As(handshakeError, &invalidError) {
			leaf = invalidError.Cert
		}
	}
	category := verificationCategory(handshakeError, leaf, observedAt)
	return build(
		hostname,
		sourceURL,
		sequence,
		observedAt,
		leaf,
		false,
		StatusFailed,
		category,
	)
}

func build(
	hostname string,
	sourceURL string,
	sequence int,
	observedAt time.Time,
	leaf *x509.Certificate,
	chainVerified bool,
	status VerificationStatus,
	category ErrorCategory,
) Observation {
	result := Observation{
		Sequence:                  max(sequence, 0),
		SourceURL:                 minimiseURL(sourceURL),
		ChainVerified:             chainVerified,
		VerificationStatus:        status,
		VerificationErrorCategory: category,
		ObservedAt:                observedAt.UTC(),
	}
	if leaf == nil {
		return result
	}
	result.Subject = boundedText(leaf.Subject.String(), MaxDistinguishedName)
	result.Issuer = boundedText(leaf.Issuer.String(), MaxDistinguishedName)
	result.SerialNumber = serialText(leaf.SerialNumber)
	result.NotBefore = leaf.NotBefore.UTC()
	result.NotAfter = leaf.NotAfter.UTC()
	result.DNSNames = boundedDNSNames(leaf.DNSNames)
	result.SignatureAlgorithm = boundedText(leaf.SignatureAlgorithm.String(), MaxAlgorithmLength)
	result.PublicKeyAlgorithm = boundedText(leaf.PublicKeyAlgorithm.String(), MaxAlgorithmLength)
	result.PublicKeyBits = publicKeyBits(leaf.PublicKey)
	result.HostnameVerified = leaf.VerifyHostname(hostname) == nil
	result.SelfSigned = string(leaf.RawSubject) == string(leaf.RawIssuer) &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	return result
}

func verificationCategory(err error, leaf *x509.Certificate, observedAt time.Time) ErrorCategory {
	if err == nil {
		return ErrorOther
	}
	var hostnameError x509.HostnameError
	if errors.As(err, &hostnameError) {
		return ErrorHostnameMismatch
	}
	var authorityError x509.UnknownAuthorityError
	if errors.As(err, &authorityError) {
		return ErrorUntrustedChain
	}
	var invalidError x509.CertificateInvalidError
	if errors.As(err, &invalidError) {
		if leaf != nil {
			if observedAt.Before(leaf.NotBefore) {
				return ErrorNotYetValid
			}
			if observedAt.After(leaf.NotAfter) {
				return ErrorExpired
			}
		}
		return ErrorInvalidCertificate
	}
	if strings.Contains(strings.ToLower(err.Error()), "parse certificate") ||
		strings.Contains(strings.ToLower(err.Error()), "malformed certificate") {
		return ErrorMalformed
	}
	return ErrorOther
}

func serialText(serial *big.Int) string {
	if serial == nil {
		return ""
	}
	return boundedText(strings.ToUpper(serial.Text(16)), MaxSerialNumber)
}

func boundedDNSNames(input []string) []string {
	result := make([]string, 0, min(len(input), MaxDNSNames))
	seen := make(map[string]struct{}, min(len(input), MaxDNSNames))
	for _, name := range input {
		clean := boundedText(strings.TrimSpace(name), MaxDNSNameLength)
		if clean == "" {
			continue
		}
		key := strings.ToLower(clean)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, clean)
		if len(result) == MaxDNSNames {
			break
		}
	}
	slices.SortFunc(result, func(left, right string) int {
		return strings.Compare(strings.ToLower(left), strings.ToLower(right))
	})
	return result
}

func publicKeyBits(publicKey any) int {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen()
	case *dsa.PublicKey:
		return key.Parameters.P.BitLen()
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize
	case ed25519.PublicKey:
		return len(key) * 8
	default:
		return 0
	}
}

func minimiseURL(value string) string {
	parsed, err := url.Parse(value)
	if err == nil {
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		value = parsed.String()
	}
	return boundedText(value, MaxSourceURLLength)
}

func boundedText(value string, maximum int) string {
	value = strings.TrimSpace(strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, value))
	runes := []rune(value)
	if len(runes) > maximum {
		runes = runes[:maximum]
	}
	return string(runes)
}

func CloneObservations(input []Observation) []Observation {
	result := make([]Observation, min(len(input), MaxObservations))
	for index := range result {
		result[index] = input[index]
		result[index].DNSNames = append([]string(nil), input[index].DNSNames...)
	}
	return result
}
