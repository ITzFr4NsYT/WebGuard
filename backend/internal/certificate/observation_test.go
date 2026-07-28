package certificate

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestFromConnectionStateBoundsAndSanitisesLeafMetadata(t *testing.T) {
	now := time.Date(2026, 7, 28, 1, 2, 3, 0, time.UTC)
	leaf := testCertificate(t, now, []string{
		"z.example", "A.example", "a.example",
		strings.Repeat("x", MaxDNSNameLength+20),
	})
	longName := "example.com\x00" + strings.Repeat("s", MaxDistinguishedName+10)
	leaf.Subject.CommonName = longName
	leaf.Issuer.CommonName = longName
	state := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}

	observation, ok := FromConnectionState(
		"A.example",
		"https://example.com/path?token=secret#fragment",
		2,
		now,
		state,
	)
	if !ok {
		t.Fatal("FromConnectionState did not produce an observation")
	}
	if observation.SourceURL != "https://example.com/path" ||
		observation.Sequence != 2 ||
		observation.VerificationStatus != StatusVerified ||
		!observation.ChainVerified ||
		!observation.HostnameVerified {
		t.Fatalf("observation = %#v", observation)
	}
	if strings.ContainsRune(observation.Subject, '\x00') ||
		len([]rune(observation.Subject)) > MaxDistinguishedName {
		t.Fatalf("subject was not bounded and sanitised: %q", observation.Subject)
	}
	if len(observation.DNSNames) != 3 ||
		observation.DNSNames[0] != "A.example" ||
		len([]rune(observation.DNSNames[1])) != MaxDNSNameLength ||
		observation.DNSNames[2] != "z.example" {
		t.Fatalf("DNS names = %#v", observation.DNSNames)
	}
	if observation.PublicKeyAlgorithm != "RSA" || observation.PublicKeyBits != 2048 ||
		observation.SignatureAlgorithm == "" || observation.SerialNumber == "" {
		t.Fatalf("algorithm metadata = %#v", observation)
	}
}

func TestFromHandshakeErrorUsesStableCategoriesAndNoRawError(t *testing.T) {
	now := time.Date(2026, 7, 28, 1, 2, 3, 0, time.UTC)
	leaf := testCertificate(t, now, []string{"example.com"})
	tests := []struct {
		name     string
		inner    error
		category ErrorCategory
	}{
		{
			name:     "hostname mismatch",
			inner:    x509.HostnameError{Certificate: leaf, Host: "wrong.example"},
			category: ErrorHostnameMismatch,
		},
		{
			name:     "unknown authority",
			inner:    x509.UnknownAuthorityError{Cert: leaf},
			category: ErrorUntrustedChain,
		},
		{
			name:     "malformed",
			inner:    errorsText("x509: malformed certificate secret=must-not-survive"),
			category: ErrorMalformed,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			verificationError := &tls.CertificateVerificationError{
				UnverifiedCertificates: []*x509.Certificate{leaf},
				Err:                    test.inner,
			}
			observation := FromHandshakeError(
				"example.com",
				"https://example.com/?secret=removed",
				0,
				now,
				verificationError,
			)
			if observation.VerificationStatus != StatusFailed ||
				observation.ChainVerified ||
				observation.VerificationErrorCategory != test.category ||
				observation.SourceURL != "https://example.com/" {
				t.Fatalf("observation = %#v", observation)
			}
			if strings.Contains(strings.ToLower(string(observation.VerificationErrorCategory)), "secret") {
				t.Fatalf("raw verification detail escaped: %#v", observation)
			}
		})
	}
}

func TestCloneObservationsCapsAndDeepCopiesDNSNames(t *testing.T) {
	input := make([]Observation, MaxObservations+2)
	for index := range input {
		input[index] = Observation{Sequence: index, DNSNames: []string{"example.com"}}
	}
	cloned := CloneObservations(input)
	if len(cloned) != MaxObservations {
		t.Fatalf("len(CloneObservations) = %d, want %d", len(cloned), MaxObservations)
	}
	input[0].DNSNames[0] = "changed.example"
	if cloned[0].DNSNames[0] != "example.com" {
		t.Fatal("CloneObservations aliases DNS names")
	}
}

type errorsText string

func (err errorsText) Error() string { return string(err) }

func testCertificate(t *testing.T, now time.Time, dnsNames []string) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "example.com"},
		Issuer:       pkix.Name{CommonName: "example.com"},
		DNSNames:     dnsNames,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return certificate
}
