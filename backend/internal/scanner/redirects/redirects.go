package redirects

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/cookie"
	scannerhttp "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/httpclient"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/validation"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

const MaximumRedirects = 5

var ErrInvalidOptions = errors.New("redirect follower options are invalid")

type ErrorCode string

const (
	ErrorInvalidURL  ErrorCode = "REDIRECT_INVALID_URL"
	ErrorDestination ErrorCode = "REDIRECT_DESTINATION_BLOCKED"
	ErrorLoop        ErrorCode = "REDIRECT_LOOP"
	ErrorLimit       ErrorCode = "REDIRECT_LIMIT_EXCEEDED"
	ErrorRequest     ErrorCode = "REDIRECT_REQUEST_FAILED"
	ErrorCancelled   ErrorCode = "REDIRECT_CANCELLED"
	ErrorDeadline    ErrorCode = "REDIRECT_DEADLINE_EXCEEDED"
)

// RedirectError exposes a stable category without disclosing target-controlled
// URLs, addresses, or dependency details. The cause is for trusted code only.
type RedirectError struct {
	Code  ErrorCode
	cause error
}

func (err *RedirectError) Error() string {
	switch err.Code {
	case ErrorInvalidURL:
		return "redirect URL is invalid"
	case ErrorDestination:
		return "redirect destination is not permitted"
	case ErrorLoop:
		return "redirect loop was detected"
	case ErrorLimit:
		return "redirect limit was exceeded"
	case ErrorCancelled:
		return "redirect scan was cancelled"
	case ErrorDeadline:
		return "redirect scan exceeded its deadline"
	default:
		return "redirect request failed"
	}
}

func (err *RedirectError) Unwrap() error {
	return err.cause
}

type Options struct {
	MaxRedirects int
}

type Hop struct {
	Sequence         int
	RequestURL       string
	Method           string
	ResolvedIP       netip.Addr
	StatusCode       int
	Headers          http.Header
	Cookies          []cookie.Observation
	RedirectLocation string
	Duration         time.Duration
	ResponseTime     time.Time
	TLSUsed          bool
	CrossHost        bool
	HTTPSDowngrade   bool
}

type Chain struct {
	Hops                    []Hop
	FinalURL                string
	CertificateObservations []certificate.Observation
}

type destinationValidator interface {
	Validate(context.Context, string) (validation.ValidatedDestination, error)
}

type singleHopClient interface {
	Do(context.Context, string, string, validation.ValidatedDestination) (scannerhttp.Result, error)
}

type Follower struct {
	validator destinationValidator
	client    singleHopClient
	options   Options
}

func New(
	validator destinationValidator,
	client singleHopClient,
	options Options,
) (*Follower, error) {
	if validator == nil || client == nil || options.MaxRedirects < 0 || options.MaxRedirects > MaximumRedirects {
		return nil, ErrInvalidOptions
	}
	return &Follower{validator: validator, client: client, options: options}, nil
}

// Follow performs explicit, bounded redirect handling. Every URL is
// canonicalised and every destination is resolved and validated immediately
// before its single-hop request.
func (follower *Follower) Follow(ctx context.Context, method, rawURL string) (Chain, error) {
	if ctx == nil {
		return Chain{}, &RedirectError{Code: ErrorInvalidURL}
	}
	current, err := target.NormaliseURL(rawURL)
	if err != nil {
		return Chain{}, &RedirectError{Code: ErrorInvalidURL, cause: err}
	}

	chain := Chain{Hops: make([]Hop, 0, follower.options.MaxRedirects+1)}
	seen := map[string]struct{}{current.Normalised: {}}
	redirectCount := 0

	for {
		if err := ctx.Err(); err != nil {
			return chain, contextRedirectError(err)
		}

		destination, err := follower.validator.Validate(ctx, current.Hostname)
		if err != nil {
			return chain, &RedirectError{Code: ErrorDestination, cause: err}
		}
		result, err := follower.client.Do(ctx, method, current.Normalised, destination)
		if result.TLSObservation != nil &&
			len(chain.CertificateObservations) < certificate.MaxObservations {
			observation := *result.TLSObservation
			observation.Sequence = len(chain.Hops)
			observation.DNSNames = append([]string(nil), result.TLSObservation.DNSNames...)
			chain.CertificateObservations = append(chain.CertificateObservations, observation)
		}
		if err != nil {
			return chain, requestRedirectError(err)
		}

		parsedCurrent, _ := url.Parse(current.Normalised)
		location := result.Header.Get("Location")
		cookies := cookie.ParseAll(result.Header.Values("Set-Cookie"), current.Normalised)
		headers := RedactHeaders(result.Header)
		hop := Hop{
			Sequence:         len(chain.Hops),
			RequestURL:       current.Normalised,
			Method:           method,
			ResolvedIP:       result.ConnectedAddress,
			StatusCode:       result.StatusCode,
			Headers:          headers,
			Cookies:          cookies,
			RedirectLocation: sanitiseLocation(location),
			Duration:         result.Duration,
			ResponseTime:     result.ResponseTime,
			TLSUsed:          parsedCurrent.Scheme == "https",
		}
		chain.Hops = append(chain.Hops, hop)
		chain.FinalURL = current.Normalised

		if !isRedirect(result.StatusCode) || location == "" {
			return chain, nil
		}
		if redirectCount >= follower.options.MaxRedirects {
			return chain, &RedirectError{Code: ErrorLimit}
		}

		next, err := resolveLocation(parsedCurrent, location)
		if err != nil {
			return chain, &RedirectError{Code: ErrorInvalidURL, cause: err}
		}
		if _, exists := seen[next.Normalised]; exists {
			return chain, &RedirectError{Code: ErrorLoop}
		}

		parsedNext, _ := url.Parse(next.Normalised)
		chain.Hops[len(chain.Hops)-1].CrossHost = !strings.EqualFold(parsedCurrent.Hostname(), parsedNext.Hostname())
		chain.Hops[len(chain.Hops)-1].HTTPSDowngrade = parsedCurrent.Scheme == "https" && parsedNext.Scheme == "http"

		seen[next.Normalised] = struct{}{}
		current = next
		redirectCount++
	}
}

func resolveLocation(base *url.URL, location string) (target.NormalisedURL, error) {
	if len(location) > target.MaxURLLength {
		return target.NormalisedURL{}, errors.New("redirect location exceeds URL limit")
	}
	reference, err := url.Parse(location)
	if err != nil {
		return target.NormalisedURL{}, err
	}
	resolved := base.ResolveReference(reference)
	return target.NormaliseURL(resolved.String())
}

func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func contextRedirectError(err error) error {
	if errors.Is(err, context.Canceled) {
		return &RedirectError{Code: ErrorCancelled, cause: err}
	}
	return &RedirectError{Code: ErrorDeadline, cause: err}
}

func requestRedirectError(err error) error {
	var requestErr *scannerhttp.RequestError
	if errors.As(err, &requestErr) {
		switch requestErr.Code {
		case scannerhttp.ErrorCancelled:
			return &RedirectError{Code: ErrorCancelled, cause: err}
		case scannerhttp.ErrorDeadline:
			return &RedirectError{Code: ErrorDeadline, cause: err}
		}
	}
	return &RedirectError{Code: ErrorRequest, cause: err}
}

func sanitiseLocation(location string) string {
	if len(location) > target.MaxURLLength {
		return location[:target.MaxURLLength]
	}
	return location
}

// RedactHeaders clones response metadata while removing values that commonly
// contain credentials, cookies, or authentication challenges.
func RedactHeaders(headers http.Header) http.Header {
	redacted := make(http.Header, len(headers))
	for name, values := range headers {
		switch strings.ToLower(name) {
		case "authorization", "proxy-authorization", "set-cookie", "cookie",
			"www-authenticate", "proxy-authenticate", "x-api-key", "x-auth-token":
			redacted[name] = []string{"[REDACTED]"}
		default:
			redacted[name] = append([]string(nil), values...)
		}
	}
	return redacted
}
