package dns

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNewNetResolverRejectsUnsafeTimeouts(t *testing.T) {
	for _, timeout := range []time.Duration{0, -time.Second, MaximumTimeout + time.Nanosecond} {
		t.Run(timeout.String(), func(t *testing.T) {
			resolver, err := NewNetResolver(timeout)
			if resolver != nil || !errors.Is(err, ErrInvalidTimeout) {
				t.Fatalf("NewNetResolver(%s) = (%#v, %v), want invalid timeout", timeout, resolver, err)
			}
		})
	}

	if _, err := NewNetResolver(MaximumTimeout); err != nil {
		t.Fatalf("NewNetResolver(MaximumTimeout) returned error: %v", err)
	}
}

func TestNetResolverAppliesTimeout(t *testing.T) {
	resolver := testNetResolver(time.Millisecond, func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})

	_, err := resolver.Resolve(context.Background(), "public.example")
	assertResolutionError(t, err, ErrorTimeout)
}

func TestNetResolverPreservesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resolver := testNetResolver(time.Second, func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		return nil, ctx.Err()
	})

	_, err := resolver.Resolve(ctx, "public.example")
	assertResolutionError(t, err, ErrorCancelled)
}

func TestNetResolverReturnsTypedSafeFailures(t *testing.T) {
	rawError := errors.New("resolver detail containing 10.0.0.1")
	resolver := testNetResolver(time.Second, func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, rawError
	})

	_, err := resolver.Resolve(context.Background(), "public.example")
	resolutionErr := assertResolutionError(t, err, ErrorLookupFailed)
	if !errors.Is(resolutionErr, rawError) {
		t.Fatal("resolution error does not retain its internal cause")
	}
	if strings.Contains(resolutionErr.Error(), "10.0.0.1") {
		t.Fatalf("resolution error disclosed raw details: %q", resolutionErr.Error())
	}
}

func TestNetResolverRejectsEmptyResults(t *testing.T) {
	resolver := testNetResolver(time.Second, func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, nil
	})

	_, err := resolver.Resolve(context.Background(), "empty.example")
	assertResolutionError(t, err, ErrorNoResults)
}

func TestNetResolverDeduplicatesResultsInResolverOrder(t *testing.T) {
	first := netip.MustParseAddr("8.8.8.8")
	second := netip.MustParseAddr("2606:4700:4700::1111")
	resolver := testNetResolver(time.Second, func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{first, second, first}, nil
	})

	addresses, err := resolver.Resolve(context.Background(), "public.example")
	if err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}
	if len(addresses) != 2 || addresses[0] != first || addresses[1] != second {
		t.Fatalf("Resolve returned %v, want [%s %s]", addresses, first, second)
	}
}

func testNetResolver(timeout time.Duration, lookup lookupFunc) *NetResolver {
	return &NetResolver{timeout: timeout, lookup: lookup}
}

func assertResolutionError(t *testing.T, err error, code ErrorCode) *ResolutionError {
	t.Helper()

	var resolutionErr *ResolutionError
	if !errors.As(err, &resolutionErr) {
		t.Fatalf("error %T is not a ResolutionError", err)
	}
	if resolutionErr.Code != code {
		t.Fatalf("ResolutionError.Code = %q, want %q", resolutionErr.Code, code)
	}
	return resolutionErr
}
