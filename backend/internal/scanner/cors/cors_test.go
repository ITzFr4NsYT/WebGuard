package cors

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf8"

	scannerhttp "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/httpclient"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/validation"
)

type validatorFunc func(context.Context, string) (validation.ValidatedDestination, error)

func (function validatorFunc) Validate(
	ctx context.Context,
	hostname string,
) (validation.ValidatedDestination, error) {
	return function(ctx, hostname)
}

type clientFunc func(
	context.Context,
	scannerhttp.RequestOptions,
	string,
	validation.ValidatedDestination,
) (scannerhttp.Result, error)

func (function clientFunc) DoWithOptions(
	ctx context.Context,
	options scannerhttp.RequestOptions,
	rawURL string,
	destination validation.ValidatedDestination,
) (scannerhttp.Result, error) {
	return function(ctx, options, rawURL, destination)
}

func TestProbeIssuesExactlyTwoCredentialFreeRequests(t *testing.T) {
	var events []string
	validator := validatorFunc(func(_ context.Context, hostname string) (validation.ValidatedDestination, error) {
		events = append(events, "validate")
		if hostname != "example.com" {
			t.Fatalf("validated hostname = %q", hostname)
		}
		return publicDestination(), nil
	})
	var requests []scannerhttp.RequestOptions
	client := clientFunc(func(
		_ context.Context,
		options scannerhttp.RequestOptions,
		rawURL string,
		destination validation.ValidatedDestination,
	) (scannerhttp.Result, error) {
		events = append(events, "request")
		requests = append(requests, scannerhttp.RequestOptions{
			Method: options.Method,
			Header: options.Header.Clone(),
		})
		if rawURL != "https://example.com/final?route=public" ||
			destination.Hostname != "example.com" {
			t.Fatalf("request URL=%q destination=%#v", rawURL, destination)
		}
		return scannerhttp.Result{
			StatusCode: http.StatusNoContent,
			Header: http.Header{
				"Access-Control-Allow-Origin": {AttackerOrigin},
				"Set-Cookie":                  {"session=secret"},
				"X-Arbitrary":                 {"secret"},
			},
			Body: []byte("must not be retained"),
		}, nil
	})
	prober := mustProber(t, validator, client)

	observation, err := prober.Probe(context.Background(), "https://example.com/final?route=public")
	if err != nil {
		t.Fatalf("Probe returned error: %v", err)
	}
	if observation.Availability != AvailabilityComplete ||
		observation.RequestsAttempted != MaximumRequests ||
		len(observation.Probes) != MaximumRequests {
		t.Fatalf("observation = %#v", observation)
	}
	if strings.Join(events, ",") != "validate,request,validate,request" {
		t.Fatalf("events = %v", events)
	}
	get := requests[0]
	if get.Method != http.MethodGet || len(get.Header) != 1 ||
		get.Header.Get("Origin") != AttackerOrigin {
		t.Fatalf("GET options = %#v", get)
	}
	preflight := requests[1]
	if preflight.Method != http.MethodOptions || len(preflight.Header) != 3 ||
		preflight.Header.Get("Origin") != AttackerOrigin ||
		preflight.Header.Get("Access-Control-Request-Method") != PreflightMethod ||
		preflight.Header.Get("Access-Control-Request-Headers") != PreflightHeader {
		t.Fatalf("OPTIONS options = %#v", preflight)
	}
	for _, request := range requests {
		if request.Header.Get("Cookie") != "" ||
			request.Header.Get("Authorization") != "" ||
			request.Header.Get("Proxy-Authorization") != "" {
			t.Fatalf("credentials present in request: %#v", request)
		}
		if request.Header.Get("Origin") == "null" {
			t.Fatal("Origin:null probe was issued")
		}
	}
	if observation.Probes[0].Response.AllowOrigin[0] != AttackerOrigin {
		t.Fatalf("captured metadata = %#v", observation.Probes[0].Response)
	}
}

func TestProbeSanitisesAndBoundsRelevantMetadata(t *testing.T) {
	header := http.Header{
		"Access-Control-Allow-Origin":      {"https://attacker.invalid\r\nInjected: yes"},
		"Access-Control-Allow-Credentials": {"true"},
		"Access-Control-Allow-Methods":     {"GET, POST"},
		"Access-Control-Allow-Headers":     {"Content-Type"},
		"Vary":                             {"Origin"},
		"Content-Type":                     {strings.Repeat("x", MaximumHeaderBytes+50)},
		"Set-Cookie":                       {"session=COOKIE_SENTINEL"},
		"Authorization":                    {"Bearer AUTH_SENTINEL"},
		"X-Arbitrary":                      {"ARBITRARY_SENTINEL"},
	}
	for index := 0; index < MaximumHeaderValues+3; index++ {
		header.Add("Access-Control-Allow-Origin", "https://extra.invalid")
	}
	prober := mustProber(t, successfulValidator(), clientFunc(func(
		context.Context,
		scannerhttp.RequestOptions,
		string,
		validation.ValidatedDestination,
	) (scannerhttp.Result, error) {
		return scannerhttp.Result{StatusCode: 999, Header: header, Body: []byte("BODY_SENTINEL")}, nil
	}))

	observation, err := prober.Probe(context.Background(), "https://example.com/")
	if err != nil {
		t.Fatalf("Probe returned error: %v", err)
	}
	metadata := observation.Probes[0].Response
	if observation.Probes[0].StatusCode != 0 ||
		len(metadata.AllowOrigin) != MaximumHeaderValues ||
		strings.ContainsAny(metadata.AllowOrigin[0], "\r\n") ||
		len(metadata.ContentType[0]) != MaximumHeaderBytes {
		t.Fatalf("unsafe metadata = %#v", observation.Probes[0])
	}
	rendered := strings.Join(append(
		append([]string(nil), metadata.AllowOrigin...),
		metadata.ContentType...,
	), " ")
	for _, sentinel := range []string{"COOKIE_SENTINEL", "AUTH_SENTINEL", "ARBITRARY_SENTINEL", "BODY_SENTINEL"} {
		if strings.Contains(rendered, sentinel) {
			t.Fatalf("observation retained %q: %#v", sentinel, observation)
		}
	}
}

func TestProbeReportsPartialAndUnavailableWithoutExceedingBudget(t *testing.T) {
	t.Run("partial request failure", func(t *testing.T) {
		calls := 0
		prober := mustProber(t, successfulValidator(), clientFunc(func(
			context.Context,
			scannerhttp.RequestOptions,
			string,
			validation.ValidatedDestination,
		) (scannerhttp.Result, error) {
			calls++
			if calls == 1 {
				return scannerhttp.Result{}, errors.New("secret failure")
			}
			return scannerhttp.Result{StatusCode: http.StatusOK, Header: http.Header{}}, nil
		}))
		observation, err := prober.Probe(context.Background(), "https://example.com/")
		if err != nil || observation.Availability != AvailabilityPartial ||
			observation.RequestsAttempted != 2 || len(observation.Probes) != 1 ||
			observation.Probes[0].Method != http.MethodOptions {
			t.Fatalf("observation=%#v error=%v", observation, err)
		}
	})

	t.Run("unavailable validation failures", func(t *testing.T) {
		validations := 0
		requests := 0
		prober := mustProber(t, validatorFunc(func(context.Context, string) (validation.ValidatedDestination, error) {
			validations++
			return validation.ValidatedDestination{}, errors.New("blocked")
		}), clientFunc(func(
			context.Context,
			scannerhttp.RequestOptions,
			string,
			validation.ValidatedDestination,
		) (scannerhttp.Result, error) {
			requests++
			return scannerhttp.Result{}, nil
		}))
		observation, err := prober.Probe(context.Background(), "https://example.com/")
		if !errors.Is(err, ErrProbeFailed) ||
			observation.Availability != AvailabilityUnavailable ||
			observation.RequestsAttempted != 0 || validations != MaximumRequests || requests != 0 {
			t.Fatalf("observation=%#v validations=%d requests=%d error=%v", observation, validations, requests, err)
		}
	})
}

func TestProbeRecoversDependencyPanicsAndContinues(t *testing.T) {
	validations := 0
	requests := 0
	prober := mustProber(t, validatorFunc(func(context.Context, string) (validation.ValidatedDestination, error) {
		validations++
		if validations == 1 {
			panic("validator secret")
		}
		return publicDestination(), nil
	}), clientFunc(func(
		context.Context,
		scannerhttp.RequestOptions,
		string,
		validation.ValidatedDestination,
	) (scannerhttp.Result, error) {
		requests++
		panic("client secret")
	}))
	observation, err := prober.Probe(context.Background(), "https://example.com/")
	if !errors.Is(err, ErrProbeFailed) || observation.Availability != AvailabilityUnavailable ||
		validations != 2 || requests != 1 || observation.RequestsAttempted != 1 {
		t.Fatalf("observation=%#v validations=%d requests=%d error=%v", observation, validations, requests, err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("panic detail leaked: %v", err)
	}
}

func TestProbeStopsSafelyOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	validations := 0
	requests := 0
	prober := mustProber(t, validatorFunc(func(context.Context, string) (validation.ValidatedDestination, error) {
		validations++
		return publicDestination(), nil
	}), clientFunc(func(
		context.Context,
		scannerhttp.RequestOptions,
		string,
		validation.ValidatedDestination,
	) (scannerhttp.Result, error) {
		requests++
		cancel()
		return scannerhttp.Result{StatusCode: http.StatusOK, Header: http.Header{}}, nil
	}))
	observation, err := prober.Probe(ctx, "https://example.com/")
	if !errors.Is(err, context.Canceled) || observation.Availability != AvailabilityPartial ||
		validations != 1 || requests != 1 || observation.RequestsAttempted != 1 {
		t.Fatalf("observation=%#v validations=%d requests=%d error=%v", observation, validations, requests, err)
	}
}

func TestCloneObservationIsIndependent(t *testing.T) {
	original := Observation{
		Availability: AvailabilityComplete, RequestsAttempted: 2,
		Probes: []Probe{{
			Method: http.MethodGet, StatusCode: http.StatusOK,
			Response: ResponseMetadata{
				AllowOrigin:  []string{AttackerOrigin},
				AllowHeaders: []string{"Content-Type"},
			},
		}},
	}
	clone := CloneObservation(original)
	clone.Probes[0].Method = http.MethodOptions
	clone.Probes[0].Response.AllowOrigin[0] = "changed"
	clone.Probes[0].Response.AllowHeaders[0] = "changed"
	if original.Probes[0].Method != http.MethodGet ||
		original.Probes[0].Response.AllowOrigin[0] != AttackerOrigin ||
		original.Probes[0].Response.AllowHeaders[0] != "Content-Type" {
		t.Fatalf("clone aliases original: original=%#v clone=%#v", original, clone)
	}
}

func TestCloneObservationEnforcesSafetyBounds(t *testing.T) {
	original := Observation{
		Availability:      Availability("hostile"),
		RequestsAttempted: MaximumRequests + 100,
		Probes: []Probe{
			{
				Method: http.MethodGet, StatusCode: 999,
				Response: ResponseMetadata{
					AllowOrigin: []string{strings.Repeat("界", MaximumHeaderBytes)},
				},
			},
			{Method: http.MethodPost, StatusCode: http.StatusOK},
			{Method: http.MethodOptions, StatusCode: http.StatusNoContent},
		},
	}
	clone := CloneObservation(original)
	if clone.Availability != AvailabilityUnavailable ||
		clone.RequestsAttempted != MaximumRequests ||
		len(clone.Probes) != 1 ||
		clone.Probes[0].StatusCode != 0 ||
		len(clone.Probes[0].Response.AllowOrigin[0]) > MaximumHeaderBytes ||
		!utf8.ValidString(clone.Probes[0].Response.AllowOrigin[0]) {
		t.Fatalf("unsafe clone = %#v", clone)
	}
}

func mustProber(t *testing.T, validator destinationValidator, client strictClient) *Prober {
	t.Helper()
	prober, err := New(validator, client)
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	return prober
}

func successfulValidator() destinationValidator {
	return validatorFunc(func(context.Context, string) (validation.ValidatedDestination, error) {
		return publicDestination(), nil
	})
}

func publicDestination() validation.ValidatedDestination {
	return validation.ValidatedDestination{
		Hostname:   "example.com",
		Candidates: []netip.Addr{netip.MustParseAddr("8.8.8.8")},
	}
}
