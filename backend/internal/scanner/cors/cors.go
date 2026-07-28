package cors

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	scannerhttp "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/httpclient"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/validation"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

const (
	AttackerOrigin      = "https://attacker.invalid"
	PreflightMethod     = http.MethodGet
	PreflightHeader     = "Content-Type"
	MaximumRequests     = 2
	MaximumHeaderValues = 8
	MaximumHeaderBytes  = 512
)

var (
	ErrInvalid     = errors.New("CORS prober configuration is invalid")
	ErrProbeFailed = errors.New("CORS probing could not be completed")
)

type Availability string

const (
	AvailabilityComplete    Availability = "complete"
	AvailabilityPartial     Availability = "partial"
	AvailabilityUnavailable Availability = "unavailable"
)

// ResponseMetadata contains only the response fields required for later CORS
// evaluation. Values are bounded and stripped of control characters.
type ResponseMetadata struct {
	AllowOrigin      []string
	AllowCredentials []string
	AllowMethods     []string
	AllowHeaders     []string
	Vary             []string
	ContentType      []string
}

type Probe struct {
	Method     string
	StatusCode int
	Response   ResponseMetadata
}

// Observation is safe to pass to rules but is intentionally not a persisted
// HTTP transaction. RequestsAttempted can never exceed MaximumRequests.
type Observation struct {
	Availability      Availability
	RequestsAttempted int
	Probes            []Probe
}

func CloneObservation(input Observation) Observation {
	result := Observation{Availability: input.Availability}
	switch result.Availability {
	case AvailabilityComplete, AvailabilityPartial, AvailabilityUnavailable:
	default:
		result.Availability = AvailabilityUnavailable
	}
	result.RequestsAttempted = input.RequestsAttempted
	if result.RequestsAttempted < 0 {
		result.RequestsAttempted = 0
	}
	if result.RequestsAttempted > MaximumRequests {
		result.RequestsAttempted = MaximumRequests
	}
	probes := input.Probes
	if len(probes) > MaximumRequests {
		probes = probes[:MaximumRequests]
	}
	result.Probes = make([]Probe, 0, len(probes))
	for _, probe := range probes {
		if probe.Method != http.MethodGet && probe.Method != http.MethodOptions {
			continue
		}
		result.Probes = append(result.Probes, Probe{
			Method:     probe.Method,
			StatusCode: sanitiseStatus(probe.StatusCode),
			Response: ResponseMetadata{
				AllowOrigin:      sanitiseValues(probe.Response.AllowOrigin),
				AllowCredentials: sanitiseValues(probe.Response.AllowCredentials),
				AllowMethods:     sanitiseValues(probe.Response.AllowMethods),
				AllowHeaders:     sanitiseValues(probe.Response.AllowHeaders),
				Vary:             sanitiseValues(probe.Response.Vary),
				ContentType:      sanitiseValues(probe.Response.ContentType),
			},
		})
	}
	return result
}

type destinationValidator interface {
	Validate(context.Context, string) (validation.ValidatedDestination, error)
}

type strictClient interface {
	DoWithOptions(
		context.Context,
		scannerhttp.RequestOptions,
		string,
		validation.ValidatedDestination,
	) (scannerhttp.Result, error)
}

type Prober struct {
	validator destinationValidator
	client    strictClient
}

func New(validator destinationValidator, client strictClient) (*Prober, error) {
	if validator == nil || client == nil {
		return nil, ErrInvalid
	}
	return &Prober{validator: validator, client: client}, nil
}

// Probe issues the fixed credential-free GET and preflight probes. The final
// hostname is resolved and validated afresh immediately before each request.
func (prober *Prober) Probe(ctx context.Context, finalURL string) (Observation, error) {
	observation := Observation{
		Availability: AvailabilityUnavailable,
		Probes:       make([]Probe, 0, MaximumRequests),
	}
	if prober == nil || prober.validator == nil || prober.client == nil || ctx == nil {
		return observation, ErrInvalid
	}
	normalised, err := target.NormaliseURL(finalURL)
	if err != nil || normalised.Normalised != finalURL {
		return observation, ErrInvalid
	}
	parsed, err := url.Parse(normalised.Normalised)
	if err != nil || parsed.Hostname() == "" {
		return observation, ErrInvalid
	}

	requests := []scannerhttp.RequestOptions{
		{
			Method: http.MethodGet,
			Header: http.Header{"Origin": {AttackerOrigin}},
		},
		{
			Method: http.MethodOptions,
			Header: http.Header{
				"Origin":                         {AttackerOrigin},
				"Access-Control-Request-Method":  {PreflightMethod},
				"Access-Control-Request-Headers": {PreflightHeader},
			},
		},
	}
	var failed bool
	for _, request := range requests {
		if err := ctx.Err(); err != nil {
			setAvailability(&observation, true)
			return observation, err
		}
		destination, validateErr := safelyValidate(prober.validator, ctx, normalised.Hostname)
		if validateErr != nil {
			failed = true
			if contextErr := ctx.Err(); contextErr != nil {
				setAvailability(&observation, true)
				return observation, contextErr
			}
			continue
		}
		observation.RequestsAttempted++
		result, requestErr := safelyRequest(
			prober.client,
			ctx,
			request,
			normalised.Normalised,
			destination,
		)
		if requestErr != nil {
			failed = true
			if contextErr := ctx.Err(); contextErr != nil {
				setAvailability(&observation, true)
				return observation, contextErr
			}
			continue
		}
		observation.Probes = append(observation.Probes, Probe{
			Method:     request.Method,
			StatusCode: sanitiseStatus(result.StatusCode),
			Response:   captureMetadata(result.Header),
		})
	}
	setAvailability(&observation, failed)
	if observation.Availability == AvailabilityUnavailable {
		return observation, ErrProbeFailed
	}
	return observation, nil
}

func safelyValidate(
	validator destinationValidator,
	ctx context.Context,
	hostname string,
) (destination validation.ValidatedDestination, err error) {
	defer func() {
		if recover() != nil {
			err = ErrProbeFailed
		}
	}()
	return validator.Validate(ctx, hostname)
}

func safelyRequest(
	client strictClient,
	ctx context.Context,
	options scannerhttp.RequestOptions,
	rawURL string,
	destination validation.ValidatedDestination,
) (result scannerhttp.Result, err error) {
	defer func() {
		if recover() != nil {
			err = ErrProbeFailed
		}
	}()
	return client.DoWithOptions(ctx, options, rawURL, destination)
}

func setAvailability(observation *Observation, failed bool) {
	switch {
	case len(observation.Probes) == MaximumRequests && !failed:
		observation.Availability = AvailabilityComplete
	case len(observation.Probes) > 0:
		observation.Availability = AvailabilityPartial
	default:
		observation.Availability = AvailabilityUnavailable
	}
}

func captureMetadata(header http.Header) ResponseMetadata {
	return ResponseMetadata{
		AllowOrigin:      sanitiseValues(header.Values("Access-Control-Allow-Origin")),
		AllowCredentials: sanitiseValues(header.Values("Access-Control-Allow-Credentials")),
		AllowMethods:     sanitiseValues(header.Values("Access-Control-Allow-Methods")),
		AllowHeaders:     sanitiseValues(header.Values("Access-Control-Allow-Headers")),
		Vary:             sanitiseValues(header.Values("Vary")),
		ContentType:      sanitiseValues(header.Values("Content-Type")),
	}
}

func sanitiseValues(values []string) []string {
	if len(values) > MaximumHeaderValues {
		values = values[:MaximumHeaderValues]
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		safe := strings.Map(func(character rune) rune {
			if character < 0x20 || character == 0x7f {
				return -1
			}
			return character
		}, value)
		if len(safe) > MaximumHeaderBytes {
			for len(safe) > MaximumHeaderBytes {
				_, size := utf8.DecodeLastRuneInString(safe)
				safe = safe[:len(safe)-size]
			}
		}
		result = append(result, safe)
	}
	return result
}

func sanitiseStatus(status int) int {
	if status < 100 || status > 599 {
		return 0
	}
	return status
}
