package validation

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	scannerdns "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/dns"
)

type testResolver struct {
	addresses []netip.Addr
	err       error
	calls     int
	hostname  string
}

func (resolver *testResolver) Resolve(_ context.Context, hostname string) ([]netip.Addr, error) {
	resolver.calls++
	resolver.hostname = hostname
	return resolver.addresses, resolver.err
}

func TestNewDestinationValidatorRequiresResolver(t *testing.T) {
	validator, err := NewDestinationValidator(nil)
	if validator != nil || !errors.Is(err, ErrNilResolver) {
		t.Fatalf("NewDestinationValidator(nil) = (%#v, %v), want ErrNilResolver", validator, err)
	}
}

func TestDestinationValidatorReturnsPublicCandidatesAndHostname(t *testing.T) {
	ipv4 := netip.MustParseAddr("8.8.8.8")
	ipv6 := netip.MustParseAddr("2606:4700:4700::1111")
	resolver := &testResolver{addresses: []netip.Addr{ipv4, ipv6}}
	validator := mustDestinationValidator(t, resolver)

	destination, err := validator.Validate(context.Background(), "Public.Example.")
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if destination.Hostname != "public.example" || resolver.hostname != "public.example" {
		t.Fatalf("hostname was not preserved canonically: destination=%q resolver=%q", destination.Hostname, resolver.hostname)
	}
	if len(destination.Candidates) != 2 || destination.Candidates[0] != ipv4 || destination.Candidates[1] != ipv6 {
		t.Fatalf("Candidates = %v, want [%s %s]", destination.Candidates, ipv4, ipv6)
	}
}

func TestDestinationValidatorRejectsPrivateOnlyResponse(t *testing.T) {
	resolver := &testResolver{addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}
	validator := mustDestinationValidator(t, resolver)

	_, err := validator.Validate(context.Background(), "private.example")
	assertDestinationError(t, err, DestinationBlocked, DestinationReasonBlockedIP, IPReasonPrivate)
}

func TestDestinationValidatorDemoHostExceptionIsExactAndPrivateOnly(t *testing.T) {
	private := netip.MustParseAddr("172.20.0.8")
	validator, err := NewDestinationValidatorWithDemoHost(
		&testResolver{addresses: []netip.Addr{private}},
		"demo-target",
	)
	if err != nil {
		t.Fatalf("NewDestinationValidatorWithDemoHost: %v", err)
	}
	destination, err := validator.Validate(context.Background(), "demo-target")
	if err != nil {
		t.Fatalf("Validate demo host: %v", err)
	}
	if destination.Hostname != "demo-target" || len(destination.Candidates) != 1 ||
		destination.Candidates[0] != private {
		t.Fatalf("demo destination = %#v", destination)
	}

	other, err := NewDestinationValidatorWithDemoHost(
		&testResolver{addresses: []netip.Addr{private}},
		"demo-target",
	)
	if err != nil {
		t.Fatalf("NewDestinationValidatorWithDemoHost: %v", err)
	}
	_, err = other.Validate(context.Background(), "other-target")
	assertDestinationError(t, err, DestinationBlocked, DestinationReasonBlockedIP, IPReasonPrivate)
}

func TestDestinationValidatorDemoHostStillRejectsMetadata(t *testing.T) {
	validator, err := NewDestinationValidatorWithDemoHost(
		&testResolver{addresses: []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		"demo-target",
	)
	if err != nil {
		t.Fatalf("NewDestinationValidatorWithDemoHost: %v", err)
	}
	_, err = validator.Validate(context.Background(), "demo-target")
	assertDestinationError(t, err, DestinationBlocked, DestinationReasonBlockedIP, IPReasonMetadata)
}

func TestRejectMixedDNSResults(t *testing.T) {
	tests := []struct {
		name      string
		addresses []netip.Addr
		reason    IPReason
	}{
		{
			name: "public then private",
			addresses: []netip.Addr{
				netip.MustParseAddr("8.8.8.8"),
				netip.MustParseAddr("10.0.0.1"),
			},
			reason: IPReasonPrivate,
		},
		{
			name: "metadata then public",
			addresses: []netip.Addr{
				netip.MustParseAddr("169.254.169.254"),
				netip.MustParseAddr("2606:4700:4700::1111"),
			},
			reason: IPReasonMetadata,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			validator := mustDestinationValidator(t, &testResolver{addresses: test.addresses})

			destination, err := validator.Validate(context.Background(), "mixed.example")
			if destination.Hostname != "" || destination.Candidates != nil {
				t.Fatalf("blocked mixed response returned candidates: %#v", destination)
			}
			assertDestinationError(t, err, DestinationBlocked, DestinationReasonBlockedIP, test.reason)
		})
	}
}

func TestDestinationValidatorRejectsEmptyResponse(t *testing.T) {
	validator := mustDestinationValidator(t, &testResolver{})

	_, err := validator.Validate(context.Background(), "empty.example")
	assertDestinationError(t, err, DestinationNoCandidates, DestinationReasonNone, IPReasonNone)
}

func TestDestinationValidatorPreservesTypedDNSErrors(t *testing.T) {
	for _, code := range []scannerdns.ErrorCode{
		scannerdns.ErrorTimeout,
		scannerdns.ErrorLookupFailed,
		scannerdns.ErrorNoResults,
	} {
		t.Run(string(code), func(t *testing.T) {
			dnsErr := &scannerdns.ResolutionError{Code: code}
			validator := mustDestinationValidator(t, &testResolver{err: dnsErr})

			_, err := validator.Validate(context.Background(), "failed.example")
			if err != dnsErr {
				t.Fatalf("Validate error = %#v, want original typed DNS error", err)
			}
		})
	}
}

func TestDestinationValidatorWrapsUntypedResolverErrorsSafely(t *testing.T) {
	rawError := errors.New("resolver leaked 10.0.0.1")
	validator := mustDestinationValidator(t, &testResolver{err: rawError})

	_, err := validator.Validate(context.Background(), "failed.example")
	destinationErr := assertDestinationError(
		t,
		err,
		DestinationResolutionError,
		DestinationReasonNone,
		IPReasonNone,
	)
	if !errors.Is(destinationErr, rawError) {
		t.Fatal("destination error does not retain the resolver cause")
	}
	if strings.Contains(destinationErr.Error(), "10.0.0.1") {
		t.Fatalf("destination error disclosed resolver details: %q", destinationErr.Error())
	}
}

func TestDestinationValidatorRejectsLocalhostNamesWithoutResolution(t *testing.T) {
	for _, hostname := range []string{"localhost", "LOCALHOST.", "api.localhost"} {
		t.Run(hostname, func(t *testing.T) {
			resolver := &testResolver{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
			validator := mustDestinationValidator(t, resolver)

			_, err := validator.Validate(context.Background(), hostname)
			assertDestinationError(t, err, DestinationBlocked, DestinationReasonLocalHostname, IPReasonNone)
			if resolver.calls != 0 {
				t.Fatalf("resolver called %d times for local hostname", resolver.calls)
			}
		})
	}
}

func TestDestinationValidatorHandlesIPLiteralWithoutDNS(t *testing.T) {
	resolver := &testResolver{err: errors.New("must not be called")}
	validator := mustDestinationValidator(t, resolver)

	destination, err := validator.Validate(context.Background(), "2001:4860:4860::8888")
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if resolver.calls != 0 {
		t.Fatalf("resolver called %d times for an IP literal", resolver.calls)
	}
	if destination.Hostname != "2001:4860:4860::8888" ||
		len(destination.Candidates) != 1 ||
		destination.Candidates[0].String() != "2001:4860:4860::8888" {
		t.Fatalf("Validate returned unexpected literal destination: %#v", destination)
	}
}

func TestDestinationValidatorRejectsBlockedIPLiteralWithoutDNS(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1"} {
		t.Run(address, func(t *testing.T) {
			resolver := &testResolver{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
			validator := mustDestinationValidator(t, resolver)

			_, err := validator.Validate(context.Background(), address)
			assertDestinationError(t, err, DestinationBlocked, DestinationReasonBlockedIP, IPReasonLoopback)
			if resolver.calls != 0 {
				t.Fatalf("resolver called %d times for blocked IP literal", resolver.calls)
			}
		})
	}
}

func TestDestinationValidatorRejectsMalformedAndAlternativeHosts(t *testing.T) {
	hostnames := []string{
		"",
		" public.example",
		"public..example",
		"-public.example",
		"public_.example",
		"127.1",
		"2130706433",
		"fe80::1%eth0",
		"tést.example",
	}

	for _, hostname := range hostnames {
		t.Run(hostname, func(t *testing.T) {
			resolver := &testResolver{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
			validator := mustDestinationValidator(t, resolver)

			_, err := validator.Validate(context.Background(), hostname)
			assertDestinationError(t, err, DestinationInvalidHostname, DestinationReasonNone, IPReasonNone)
			if resolver.calls != 0 {
				t.Fatalf("resolver called %d times for malformed hostname", resolver.calls)
			}
		})
	}
}

func TestDestinationValidatorRejectsInvalidResolverAddress(t *testing.T) {
	validator := mustDestinationValidator(t, &testResolver{addresses: []netip.Addr{{}}})

	_, err := validator.Validate(context.Background(), "invalid.example")
	assertDestinationError(t, err, DestinationInvalidAddress, DestinationReasonNone, IPReasonNone)
}

func TestDestinationValidatorRejectsBlockedMappedDNSAnswer(t *testing.T) {
	validator := mustDestinationValidator(t, &testResolver{addresses: []netip.Addr{
		netip.MustParseAddr("::ffff:127.0.0.1"),
	}})

	_, err := validator.Validate(context.Background(), "mapped.example")
	assertDestinationError(
		t,
		err,
		DestinationBlocked,
		DestinationReasonBlockedIP,
		IPReasonBlockedIPv4Mapped,
	)
}

func TestDestinationValidatorCanonicalisesAndDeduplicatesMappedPublicAddresses(t *testing.T) {
	validator := mustDestinationValidator(t, &testResolver{addresses: []netip.Addr{
		netip.MustParseAddr("::ffff:8.8.8.8"),
		netip.MustParseAddr("8.8.8.8"),
	}})

	destination, err := validator.Validate(context.Background(), "public.example")
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if len(destination.Candidates) != 1 || destination.Candidates[0].String() != "8.8.8.8" {
		t.Fatalf("Candidates = %v, want canonical 8.8.8.8", destination.Candidates)
	}
}

func mustDestinationValidator(t *testing.T, resolver scannerdns.Resolver) *DestinationValidator {
	t.Helper()

	validator, err := NewDestinationValidator(resolver)
	if err != nil {
		t.Fatalf("NewDestinationValidator returned error: %v", err)
	}
	return validator
}

func assertDestinationError(
	t *testing.T,
	err error,
	code DestinationErrorCode,
	reason DestinationReason,
	ipReason IPReason,
) *DestinationError {
	t.Helper()

	var destinationErr *DestinationError
	if !errors.As(err, &destinationErr) {
		t.Fatalf("error %T is not a DestinationError", err)
	}
	if destinationErr.Code != code || destinationErr.Reason != reason || destinationErr.IPReason != ipReason {
		t.Fatalf(
			"DestinationError = %#v, want code=%q reason=%q ipReason=%q",
			destinationErr,
			code,
			reason,
			ipReason,
		)
	}
	return destinationErr
}
