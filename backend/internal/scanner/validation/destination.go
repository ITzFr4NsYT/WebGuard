package validation

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	scannerdns "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/dns"
)

var ErrNilResolver = errors.New("destination validator requires a DNS resolver")

type DestinationErrorCode string

const (
	DestinationInvalidHostname DestinationErrorCode = "DESTINATION_INVALID_HOSTNAME"
	DestinationBlocked         DestinationErrorCode = "DESTINATION_BLOCKED"
	DestinationNoCandidates    DestinationErrorCode = "DESTINATION_NO_CANDIDATES"
	DestinationInvalidAddress  DestinationErrorCode = "DESTINATION_INVALID_ADDRESS"
	DestinationResolutionError DestinationErrorCode = "DESTINATION_RESOLUTION_FAILED"
)

type DestinationReason string

const (
	DestinationReasonNone          DestinationReason = ""
	DestinationReasonLocalHostname DestinationReason = "LOCALHOST_HOSTNAME"
	DestinationReasonBlockedIP     DestinationReason = "BLOCKED_IP"
)

// DestinationError deliberately omits hostnames and resolved addresses from
// its message. Reason and IPReason are intended for trusted internal policy
// handling, not direct user-facing output.
type DestinationError struct {
	Code     DestinationErrorCode
	Reason   DestinationReason
	IPReason IPReason
	cause    error
}

func (err *DestinationError) Error() string {
	switch err.Code {
	case DestinationInvalidHostname:
		return "destination hostname is invalid"
	case DestinationNoCandidates:
		return "destination has no connection candidates"
	case DestinationInvalidAddress:
		return "destination resolution returned an invalid address"
	case DestinationResolutionError:
		return "destination resolution failed"
	default:
		return "destination is not permitted"
	}
}

func (err *DestinationError) Unwrap() error {
	return err.cause
}

// ValidatedDestination contains only addresses that passed the complete IP
// policy. Hostname is retained for later TLS verification and HTTP Host use;
// later connection code must dial Candidates directly and must not resolve it.
type ValidatedDestination struct {
	Hostname   string
	Candidates []netip.Addr
}

type DestinationValidator struct {
	resolver scannerdns.Resolver
	demoHost string
}

func NewDestinationValidator(resolver scannerdns.Resolver) (*DestinationValidator, error) {
	return NewDestinationValidatorWithDemoHost(resolver, "")
}

// NewDestinationValidatorWithDemoHost permits private DNS candidates only for
// one explicit development hostname. Empty keeps the public-only policy.
func NewDestinationValidatorWithDemoHost(
	resolver scannerdns.Resolver,
	demoHost string,
) (*DestinationValidator, error) {
	if resolver == nil {
		return nil, ErrNilResolver
	}
	if demoHost != "" {
		normalised, ok := normaliseDNSHostname(demoHost)
		if !ok || normalised != demoHost ||
			normalised == "localhost" || strings.HasSuffix(normalised, ".localhost") {
			return nil, errors.New("demo hostname is invalid")
		}
	}
	return &DestinationValidator{resolver: resolver, demoHost: demoHost}, nil
}

func (validator *DestinationValidator) Validate(ctx context.Context, hostname string) (ValidatedDestination, error) {
	if address, err := netip.ParseAddr(hostname); err == nil {
		return validateLiteralDestination(address)
	}

	normalised, ok := normaliseDNSHostname(hostname)
	if !ok {
		return ValidatedDestination{}, &DestinationError{Code: DestinationInvalidHostname}
	}
	if normalised == "localhost" || strings.HasSuffix(normalised, ".localhost") {
		return ValidatedDestination{}, &DestinationError{
			Code:   DestinationBlocked,
			Reason: DestinationReasonLocalHostname,
		}
	}

	addresses, err := validator.resolver.Resolve(ctx, normalised)
	if err != nil {
		var resolutionErr *scannerdns.ResolutionError
		if errors.As(err, &resolutionErr) {
			return ValidatedDestination{}, resolutionErr
		}
		return ValidatedDestination{}, &DestinationError{
			Code:  DestinationResolutionError,
			cause: err,
		}
	}
	if len(addresses) == 0 {
		return ValidatedDestination{}, &DestinationError{Code: DestinationNoCandidates}
	}

	candidates := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		classification := ClassifyIP(address.String())
		if classification.Reason == IPReasonInvalid {
			return ValidatedDestination{}, &DestinationError{Code: DestinationInvalidAddress}
		}
		if !classification.Allowed {
			if normalised == validator.demoHost &&
				(classification.Reason == IPReasonPrivate || classification.Reason == IPReasonUniqueLocal) {
				if _, exists := seen[classification.Address]; exists {
					continue
				}
				seen[classification.Address] = struct{}{}
				candidates = append(candidates, classification.Address)
				continue
			}
			return ValidatedDestination{}, &DestinationError{
				Code:     DestinationBlocked,
				Reason:   DestinationReasonBlockedIP,
				IPReason: classification.Reason,
			}
		}
		if _, exists := seen[classification.Address]; exists {
			continue
		}
		seen[classification.Address] = struct{}{}
		candidates = append(candidates, classification.Address)
	}

	return ValidatedDestination{
		Hostname:   normalised,
		Candidates: candidates,
	}, nil
}

func validateLiteralDestination(address netip.Addr) (ValidatedDestination, error) {
	classification := ClassifyIP(address.String())
	if classification.Reason == IPReasonInvalid {
		return ValidatedDestination{}, &DestinationError{Code: DestinationInvalidHostname}
	}
	if !classification.Allowed {
		return ValidatedDestination{}, &DestinationError{
			Code:     DestinationBlocked,
			Reason:   DestinationReasonBlockedIP,
			IPReason: classification.Reason,
		}
	}
	return ValidatedDestination{
		Hostname:   classification.Normalised,
		Candidates: []netip.Addr{classification.Address},
	}, nil
}

func normaliseDNSHostname(hostname string) (string, bool) {
	if hostname == "" || len(hostname) > 253 {
		return "", false
	}
	for _, character := range hostname {
		if character <= '\x20' || character == '\x7f' || character > '\x7f' {
			return "", false
		}
	}

	normalised := strings.TrimSuffix(strings.ToLower(hostname), ".")
	if normalised == "" || strings.Contains(normalised, "%") {
		return "", false
	}

	onlyDigitsAndDots := true
	for _, character := range normalised {
		if (character < '0' || character > '9') && character != '.' {
			onlyDigitsAndDots = false
			break
		}
	}
	if onlyDigitsAndDots {
		return "", false
	}

	for _, label := range strings.Split(normalised, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') &&
				character != '-' {
				return "", false
			}
		}
	}
	return normalised, true
}
