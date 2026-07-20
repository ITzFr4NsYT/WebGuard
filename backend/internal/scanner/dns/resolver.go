package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

const MaximumTimeout = 30 * time.Second

var ErrInvalidTimeout = errors.New("DNS timeout must be greater than zero and at most 30 seconds")

// Resolver resolves a hostname without making any connection to the returned
// addresses. Callers remain responsible for validating every result.
type Resolver interface {
	Resolve(ctx context.Context, hostname string) ([]netip.Addr, error)
}

type ErrorCode string

const (
	ErrorTimeout      ErrorCode = "DNS_TIMEOUT"
	ErrorCancelled    ErrorCode = "DNS_CANCELLED"
	ErrorLookupFailed ErrorCode = "DNS_LOOKUP_FAILED"
	ErrorNoResults    ErrorCode = "DNS_NO_RESULTS"
)

// ResolutionError exposes a stable category without including the queried
// hostname, returned addresses, or raw resolver error in its message.
type ResolutionError struct {
	Code  ErrorCode
	cause error
}

func (err *ResolutionError) Error() string {
	switch err.Code {
	case ErrorTimeout:
		return "DNS resolution timed out"
	case ErrorCancelled:
		return "DNS resolution was cancelled"
	case ErrorNoResults:
		return "DNS resolution returned no addresses"
	default:
		return "DNS resolution failed"
	}
}

func (err *ResolutionError) Unwrap() error {
	return err.cause
}

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)

// NetResolver uses the system resolver and applies an independent upper bound
// to every lookup.
type NetResolver struct {
	timeout time.Duration
	lookup  lookupFunc
}

func NewNetResolver(timeout time.Duration) (*NetResolver, error) {
	if timeout <= 0 || timeout > MaximumTimeout {
		return nil, ErrInvalidTimeout
	}
	return &NetResolver{
		timeout: timeout,
		lookup:  net.DefaultResolver.LookupNetIP,
	}, nil
}

func (resolver *NetResolver) Resolve(ctx context.Context, hostname string) ([]netip.Addr, error) {
	lookupContext, cancel := context.WithTimeout(ctx, resolver.timeout)
	defer cancel()

	addresses, err := resolver.lookup(lookupContext, "ip", hostname)
	if err != nil {
		return nil, resolutionError(err)
	}
	if len(addresses) == 0 {
		return nil, &ResolutionError{Code: ErrorNoResults}
	}

	return uniqueAddresses(addresses), nil
}

func resolutionError(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return &ResolutionError{Code: ErrorTimeout, cause: err}
	case errors.Is(err, context.Canceled):
		return &ResolutionError{Code: ErrorCancelled, cause: err}
	default:
		return &ResolutionError{Code: ErrorLookupFailed, cause: err}
	}
}

func uniqueAddresses(addresses []netip.Addr) []netip.Addr {
	unique := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		if _, exists := seen[address]; exists {
			continue
		}
		seen[address] = struct{}{}
		unique = append(unique, address)
	}
	return unique
}
