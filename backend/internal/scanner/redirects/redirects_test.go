package redirects

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	scannerdns "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/dns"
	scannerhttp "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/httpclient"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/validation"
)

func TestNewValidatesOptions(t *testing.T) {
	validator := &stubValidator{}
	client := &stubClient{}

	for _, maximum := range []int{0, MaximumRedirects} {
		follower, err := New(validator, client, Options{MaxRedirects: maximum})
		if err != nil || follower == nil {
			t.Fatalf("New(MaxRedirects=%d) = (%#v, %v), want success", maximum, follower, err)
		}
	}

	tests := []struct {
		name      string
		validator destinationValidator
		client    singleHopClient
		maximum   int
	}{
		{name: "nil validator", client: client},
		{name: "nil client", validator: validator},
		{name: "negative maximum", validator: validator, client: client, maximum: -1},
		{name: "above maximum", validator: validator, client: client, maximum: MaximumRedirects + 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			follower, err := New(test.validator, test.client, Options{MaxRedirects: test.maximum})
			if follower != nil || !errors.Is(err, ErrInvalidOptions) {
				t.Fatalf("New = (%#v, %v), want ErrInvalidOptions", follower, err)
			}
		})
	}
}

func TestFollowerAllowsAtMostFiveRedirects(t *testing.T) {
	responses := make(map[string]scannerhttp.Result)
	for index := 0; index <= MaximumRedirects; index++ {
		current := "https://public.example/" + string(rune('a'+index))
		next := "https://public.example/" + string(rune('a'+index+1))
		responses[current] = redirectResult(next)
	}
	client := &stubClient{responses: responses}
	follower := mustFollower(t, &stubValidator{}, client, MaximumRedirects)

	chain, err := follower.Follow(context.Background(), http.MethodGet, "https://public.example/a")
	assertRedirectError(t, err, ErrorLimit)
	if len(chain.Hops) != MaximumRedirects+1 || len(client.calls) != MaximumRedirects+1 {
		t.Fatalf("hops=%d calls=%d, want %d of each", len(chain.Hops), len(client.calls), MaximumRedirects+1)
	}
	if chain.FinalURL != "https://public.example/f" {
		t.Fatalf("FinalURL = %q, want final permitted hop", chain.FinalURL)
	}
}

func TestFollowerCompletesExactlyFiveRedirects(t *testing.T) {
	responses := make(map[string]scannerhttp.Result)
	for index := 0; index < MaximumRedirects; index++ {
		current := "https://public.example/" + string(rune('a'+index))
		next := "https://public.example/" + string(rune('a'+index+1))
		responses[current] = redirectResult(next)
	}
	client := &stubClient{responses: responses}
	follower := mustFollower(t, &stubValidator{}, client, MaximumRedirects)

	chain, err := follower.Follow(context.Background(), http.MethodGet, "https://public.example/a")
	if err != nil {
		t.Fatalf("Follow returned error after exactly five redirects: %v", err)
	}
	if len(chain.Hops) != MaximumRedirects+1 || chain.FinalURL != "https://public.example/f" {
		t.Fatalf("chain = %#v, want five redirects ending at /f", chain)
	}
}

func TestFollowerDetectsNormalisedLoopBeforeRequest(t *testing.T) {
	client := &stubClient{responses: map[string]scannerhttp.Result{
		"https://public.example/start":  redirectResult("/middle"),
		"https://public.example/middle": redirectResult("./start"),
	}}
	follower := mustFollower(t, &stubValidator{}, client, MaximumRedirects)

	chain, err := follower.Follow(context.Background(), http.MethodHead, "https://public.example/start")
	assertRedirectError(t, err, ErrorLoop)
	if len(chain.Hops) != 2 || len(client.calls) != 2 {
		t.Fatalf("hops=%d calls=%d, loop destination must not be requested", len(chain.Hops), len(client.calls))
	}
}

func TestFollowerResolvesLocationsAndRecordsTransitionMetadata(t *testing.T) {
	const (
		start     = "https://start.example/base/page"
		relative  = "https://start.example/next?x=1"
		cross     = "https://other.example/path"
		downgrade = "http://other.example/final"
	)
	client := &stubClient{responses: map[string]scannerhttp.Result{
		start:    redirectResult("../next?x=1"),
		relative: redirectResult("//other.example/path"),
		cross:    redirectResult(downgrade),
		downgrade: {
			StatusCode:       http.StatusNoContent,
			Header:           http.Header{"X-Final": {"yes"}},
			ConnectedAddress: netip.MustParseAddr("1.1.1.1"),
			Duration:         17 * time.Millisecond,
		},
	}}
	follower := mustFollower(t, &stubValidator{}, client, MaximumRedirects)

	chain, err := follower.Follow(context.Background(), http.MethodGet, start)
	if err != nil {
		t.Fatalf("Follow returned error: %v", err)
	}
	wantURLs := []string{start, relative, cross, downgrade}
	if len(chain.Hops) != len(wantURLs) {
		t.Fatalf("len(Hops) = %d, want %d", len(chain.Hops), len(wantURLs))
	}
	for index, want := range wantURLs {
		if chain.Hops[index].RequestURL != want || chain.Hops[index].Sequence != index {
			t.Errorf("hop %d = %#v, want URL %q and sequence %d", index, chain.Hops[index], want, index)
		}
	}
	if chain.Hops[0].CrossHost || chain.Hops[0].HTTPSDowngrade {
		t.Errorf("relative transition metadata = %#v", chain.Hops[0])
	}
	if !chain.Hops[1].CrossHost || chain.Hops[1].HTTPSDowngrade {
		t.Errorf("scheme-relative transition metadata = %#v", chain.Hops[1])
	}
	if chain.Hops[2].CrossHost || !chain.Hops[2].HTTPSDowngrade {
		t.Errorf("HTTPS downgrade transition metadata = %#v", chain.Hops[2])
	}
	final := chain.Hops[3]
	if final.ResolvedIP.String() != "1.1.1.1" || final.Duration != 17*time.Millisecond ||
		final.TLSUsed || final.Method != http.MethodGet || final.StatusCode != http.StatusNoContent {
		t.Fatalf("final hop metadata = %#v", final)
	}
	if chain.FinalURL != downgrade {
		t.Fatalf("FinalURL = %q, want %q", chain.FinalURL, downgrade)
	}
}

func TestFollowerBlocksUnsafeDestinationsBeforeHTTPCall(t *testing.T) {
	tests := []struct {
		name      string
		rawURL    string
		addresses []netip.Addr
	}{
		{name: "loopback literal", rawURL: "http://127.0.0.1/"},
		{name: "private DNS", rawURL: "http://private.example/", addresses: addresses("10.0.0.7")},
		{name: "link-local DNS", rawURL: "http://link-local.example/", addresses: addresses("169.254.20.30")},
		{name: "metadata DNS", rawURL: "http://metadata.example/", addresses: addresses("169.254.169.254")},
		{name: "mixed DNS", rawURL: "http://mixed.example/", addresses: addresses("8.8.8.8", "192.168.1.8")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolver := &stubResolver{addresses: test.addresses}
			validator, err := validation.NewDestinationValidator(resolver)
			if err != nil {
				t.Fatalf("NewDestinationValidator: %v", err)
			}
			client := &stubClient{}
			follower := mustFollower(t, validator, client, MaximumRedirects)

			chain, err := follower.Follow(context.Background(), http.MethodGet, test.rawURL)
			assertRedirectError(t, err, ErrorDestination)
			if len(chain.Hops) != 0 || len(client.calls) != 0 {
				t.Fatalf("blocked destination produced hops=%d HTTP calls=%d", len(chain.Hops), len(client.calls))
			}
		})
	}
}

func TestFollowerHonoursCancellationBeforeDependencies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	validator := &stubValidator{}
	client := &stubClient{}
	follower := mustFollower(t, validator, client, MaximumRedirects)

	chain, err := follower.Follow(ctx, http.MethodGet, "https://public.example/")
	redirectErr := assertRedirectError(t, err, ErrorCancelled)
	if !errors.Is(redirectErr, context.Canceled) {
		t.Fatal("cancellation cause was not retained")
	}
	if len(chain.Hops) != 0 || validator.calls != 0 || len(client.calls) != 0 {
		t.Fatalf("cancelled follow used dependencies: chain=%#v validator=%d client=%d", chain, validator.calls, len(client.calls))
	}
}

func TestFollowerMapsHTTPClientCancellation(t *testing.T) {
	requestErr := &scannerhttp.RequestError{Code: scannerhttp.ErrorCancelled}
	client := &stubClient{err: requestErr}
	follower := mustFollower(t, &stubValidator{}, client, MaximumRedirects)

	_, err := follower.Follow(context.Background(), http.MethodGet, "https://public.example/")
	redirectErr := assertRedirectError(t, err, ErrorCancelled)
	if !errors.Is(redirectErr, requestErr) {
		t.Fatal("HTTP cancellation cause was not retained")
	}
}

func TestRedactHeadersRemovesSecretsAndClonesValues(t *testing.T) {
	input := http.Header{
		"Authorization":       {"Bearer secret"},
		"Proxy-Authorization": {"Basic secret"},
		"Set-Cookie":          {"session=secret"},
		"Cookie":              {"session=secret"},
		"Www-Authenticate":    {"Basic realm=secret"},
		"Proxy-Authenticate":  {"Basic realm=secret"},
		"X-Api-Key":           {"secret"},
		"X-Auth-Token":        {"secret"},
		"X-Safe":              {"visible"},
	}

	redacted := RedactHeaders(input)
	for _, name := range []string{
		"Authorization", "Proxy-Authorization", "Set-Cookie", "Cookie",
		"Www-Authenticate", "Proxy-Authenticate", "X-Api-Key", "X-Auth-Token",
	} {
		if values := redacted.Values(name); len(values) != 1 || values[0] != "[REDACTED]" {
			t.Errorf("%s = %v, want [REDACTED]", name, values)
		}
	}
	if redacted.Get("X-Safe") != "visible" {
		t.Fatalf("safe header = %q", redacted.Get("X-Safe"))
	}
	input["X-Safe"][0] = "changed"
	if redacted.Get("X-Safe") != "visible" {
		t.Fatal("redacted headers alias the source values")
	}
}

func TestRedirectErrorsDoNotDiscloseTargetDetails(t *testing.T) {
	raw := errors.New("failed for https://secret.example/path?token=hunter2 at 10.0.0.4")
	client := &stubClient{err: raw}
	follower := mustFollower(t, &stubValidator{}, client, MaximumRedirects)

	_, err := follower.Follow(context.Background(), http.MethodGet, "https://secret.example/")
	redirectErr := assertRedirectError(t, err, ErrorRequest)
	if !errors.Is(redirectErr, raw) {
		t.Fatal("redirect error did not retain its internal cause")
	}
	for _, secret := range []string{"secret.example", "hunter2", "10.0.0.4"} {
		if strings.Contains(redirectErr.Error(), secret) {
			t.Fatalf("safe error disclosed %q: %q", secret, redirectErr.Error())
		}
	}
}

type stubValidator struct {
	calls int
	err   error
}

func (validator *stubValidator) Validate(_ context.Context, hostname string) (validation.ValidatedDestination, error) {
	validator.calls++
	if validator.err != nil {
		return validation.ValidatedDestination{}, validator.err
	}
	return validation.ValidatedDestination{
		Hostname:   hostname,
		Candidates: []netip.Addr{netip.MustParseAddr("8.8.8.8")},
	}, nil
}

type stubClient struct {
	responses map[string]scannerhttp.Result
	err       error
	calls     []string
}

func (client *stubClient) Do(
	_ context.Context,
	_ string,
	rawURL string,
	_ validation.ValidatedDestination,
) (scannerhttp.Result, error) {
	client.calls = append(client.calls, rawURL)
	if client.err != nil {
		return scannerhttp.Result{}, client.err
	}
	result, exists := client.responses[rawURL]
	if !exists {
		return scannerhttp.Result{StatusCode: http.StatusOK, Header: make(http.Header)}, nil
	}
	return result, nil
}

type stubResolver struct {
	addresses []netip.Addr
}

var _ scannerdns.Resolver = (*stubResolver)(nil)

func (resolver *stubResolver) Resolve(context.Context, string) ([]netip.Addr, error) {
	return append([]netip.Addr(nil), resolver.addresses...), nil
}

func mustFollower(
	t *testing.T,
	validator destinationValidator,
	client singleHopClient,
	maximum int,
) *Follower {
	t.Helper()
	follower, err := New(validator, client, Options{MaxRedirects: maximum})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return follower
}

func redirectResult(location string) scannerhttp.Result {
	return scannerhttp.Result{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": {location}},
	}
}

func assertRedirectError(t *testing.T, err error, code ErrorCode) *RedirectError {
	t.Helper()
	var redirectErr *RedirectError
	if !errors.As(err, &redirectErr) {
		t.Fatalf("error %T is not a RedirectError: %v", err, err)
	}
	if redirectErr.Code != code {
		t.Fatalf("RedirectError.Code = %q, want %q", redirectErr.Code, code)
	}
	return redirectErr
}

func addresses(raw ...string) []netip.Addr {
	result := make([]netip.Addr, 0, len(raw))
	for _, value := range raw {
		result = append(result, netip.MustParseAddr(value))
	}
	return result
}
