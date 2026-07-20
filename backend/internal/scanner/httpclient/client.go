package httpclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/validation"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

const UserAgent = "WebGuard-Auditor/0.1 authorised-security-assessment"

const (
	MaximumConnectTimeout        = 30 * time.Second
	MaximumTLSHandshakeTimeout   = 30 * time.Second
	MaximumResponseHeaderTimeout = 30 * time.Second
	MaximumRequestTimeout        = 2 * time.Minute
	MaximumResponseHeaderBytes   = 1 << 20
	MaximumResponseBodyBytes     = 10 << 20
)

var ErrInvalidOptions = errors.New("outbound HTTP client options are invalid")

type ErrorCode string

const (
	ErrorInvalidRequest   ErrorCode = "HTTP_INVALID_REQUEST"
	ErrorMethodNotAllowed ErrorCode = "HTTP_METHOD_NOT_ALLOWED"
	ErrorCancelled        ErrorCode = "HTTP_CANCELLED"
	ErrorDeadline         ErrorCode = "HTTP_DEADLINE_EXCEEDED"
	ErrorConnection       ErrorCode = "HTTP_CONNECTION_FAILED"
	ErrorTLS              ErrorCode = "HTTP_TLS_FAILED"
	ErrorHeadersTooLarge  ErrorCode = "HTTP_HEADERS_TOO_LARGE"
	ErrorBodyTooLarge     ErrorCode = "HTTP_BODY_TOO_LARGE"
	ErrorRequestFailed    ErrorCode = "HTTP_REQUEST_FAILED"
)

// RequestError exposes only a stable category and safe message. The wrapped
// cause is available to trusted internal code and must not be logged verbatim.
type RequestError struct {
	Code  ErrorCode
	cause error
}

func (err *RequestError) Error() string {
	switch err.Code {
	case ErrorInvalidRequest:
		return "outbound HTTP request is invalid"
	case ErrorMethodNotAllowed:
		return "outbound HTTP method is not permitted"
	case ErrorCancelled:
		return "outbound HTTP request was cancelled"
	case ErrorDeadline:
		return "outbound HTTP request exceeded its deadline"
	case ErrorConnection:
		return "outbound HTTP connection failed"
	case ErrorTLS:
		return "outbound TLS verification failed"
	case ErrorHeadersTooLarge:
		return "outbound HTTP response headers exceeded the limit"
	case ErrorBodyTooLarge:
		return "outbound HTTP response body exceeded the limit"
	default:
		return "outbound HTTP request failed"
	}
}

func (err *RequestError) Unwrap() error {
	return err.cause
}

type Options struct {
	ConnectTimeout         time.Duration
	TLSHandshakeTimeout    time.Duration
	ResponseHeaderTimeout  time.Duration
	RequestTimeout         time.Duration
	MaxResponseHeaderBytes int64
	MaxResponseBodyBytes   int64
}

type Result struct {
	StatusCode       int
	Header           http.Header
	Body             []byte
	ConnectedAddress netip.Addr
	Duration         time.Duration
	ResponseTime     time.Time
}

type dialContextFunc func(context.Context, string, string) (net.Conn, error)

type connectionFailure struct {
	cause error
}

func (err *connectionFailure) Error() string {
	return "validated connection candidates failed"
}

func (err *connectionFailure) Unwrap() error {
	return err.cause
}

type Client struct {
	options Options
	dial    dialContextFunc
	roots   *x509.CertPool
}

func New(options Options) (*Client, error) {
	if err := validateOptions(options); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	return &Client{
		options: options,
		dial:    dialer.DialContext,
	}, nil
}

func validateOptions(options Options) error {
	if options.ConnectTimeout <= 0 ||
		options.ConnectTimeout > MaximumConnectTimeout ||
		options.TLSHandshakeTimeout <= 0 ||
		options.TLSHandshakeTimeout > MaximumTLSHandshakeTimeout ||
		options.ResponseHeaderTimeout <= 0 ||
		options.ResponseHeaderTimeout > MaximumResponseHeaderTimeout ||
		options.RequestTimeout <= 0 ||
		options.RequestTimeout > MaximumRequestTimeout ||
		options.MaxResponseHeaderBytes <= 0 ||
		options.MaxResponseHeaderBytes > MaximumResponseHeaderBytes ||
		options.MaxResponseBodyBytes <= 0 ||
		options.MaxResponseBodyBytes > MaximumResponseBodyBytes {
		return ErrInvalidOptions
	}
	return nil
}

// Do performs one bounded HTTP transaction. It never follows redirects and
// creates a transport scoped to the supplied validated destination snapshot.
func (client *Client) Do(
	ctx context.Context,
	method string,
	rawURL string,
	destination validation.ValidatedDestination,
) (Result, error) {
	if ctx == nil {
		return Result{}, &RequestError{Code: ErrorInvalidRequest}
	}
	if method != http.MethodGet && method != http.MethodHead {
		return Result{}, &RequestError{Code: ErrorMethodNotAllowed}
	}

	snapshot := validation.ValidatedDestination{
		Hostname:   destination.Hostname,
		Candidates: append([]netip.Addr(nil), destination.Candidates...),
	}
	parsed, port, err := validateRequest(rawURL, snapshot)
	if err != nil {
		return Result{}, &RequestError{Code: ErrorInvalidRequest, cause: err}
	}

	requestContext, cancel := context.WithTimeout(ctx, client.options.RequestTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(requestContext, method, parsed.String(), nil)
	if err != nil {
		return Result{}, &RequestError{Code: ErrorInvalidRequest, cause: err}
	}
	request.Header.Set("User-Agent", UserAgent)

	var connectedAddress netip.Addr
	transport := client.transport(snapshot, port, func(address netip.Addr) {
		connectedAddress = address
	})
	defer transport.CloseIdleConnections()

	startedAt := time.Now()
	response, err := transport.RoundTrip(request)
	if err != nil {
		return Result{}, classifyRequestError(ctx, requestContext, err)
	}
	defer response.Body.Close()

	body, err := readBoundedBody(response.Body, client.options.MaxResponseBodyBytes)
	if err != nil {
		return Result{}, classifyBodyError(ctx, requestContext, err)
	}

	return Result{
		StatusCode:       response.StatusCode,
		Header:           response.Header.Clone(),
		Body:             body,
		ConnectedAddress: connectedAddress,
		Duration:         time.Since(startedAt),
		ResponseTime:     time.Now().UTC(),
	}, nil
}

func (client *Client) transport(
	destination validation.ValidatedDestination,
	port string,
	onConnected func(netip.Addr),
) *http.Transport {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: destination.Hostname,
		RootCAs:    client.roots,
	}
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            client.pinnedDialer(destination.Candidates, port, onConnected),
		DisableKeepAlives:      true,
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    client.options.TLSHandshakeTimeout,
		ResponseHeaderTimeout:  client.options.ResponseHeaderTimeout,
		MaxResponseHeaderBytes: client.options.MaxResponseHeaderBytes,
	}
}

func (client *Client) pinnedDialer(
	candidates []netip.Addr,
	port string,
	onConnected func(netip.Addr),
) dialContextFunc {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		connectContext, cancel := context.WithTimeout(ctx, client.options.ConnectTimeout)
		defer cancel()

		var lastErr error
		for _, candidate := range candidates {
			if err := connectContext.Err(); err != nil {
				return nil, err
			}
			if network == "tcp4" && !candidate.Is4() {
				continue
			}
			if network == "tcp6" && !candidate.Is6() {
				continue
			}
			connection, err := client.dial(connectContext, network, net.JoinHostPort(candidate.String(), port))
			if err == nil {
				if onConnected != nil {
					onConnected(candidate)
				}
				return connection, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("no compatible validated connection candidate")
		}
		return nil, &connectionFailure{cause: lastErr}
	}
}

func validateRequest(rawURL string, destination validation.ValidatedDestination) (*url.URL, string, error) {
	if destination.Hostname == "" || len(destination.Candidates) == 0 {
		return nil, "", errors.New("validated destination is incomplete")
	}
	for _, candidate := range destination.Candidates {
		classification := validation.ClassifyIP(candidate.String())
		if !candidate.IsValid() || !classification.Allowed || classification.Address != candidate {
			return nil, "", errors.New("connection candidate does not satisfy destination policy")
		}
	}

	normalised, err := target.NormaliseURL(rawURL)
	if err != nil || normalised.Normalised != rawURL || normalised.Hostname != destination.Hostname {
		return nil, "", errors.New("URL is not the validated canonical form")
	}
	parsed, err := url.Parse(normalised.Normalised)
	if err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Fragment != "" {
		return nil, "", errors.New("URL is malformed")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, "", errors.New("URL scheme is not permitted")
	}
	if !strings.EqualFold(strings.TrimSuffix(parsed.Hostname(), "."), destination.Hostname) {
		return nil, "", errors.New("URL hostname does not match validated destination")
	}

	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return parsed, port, nil
}

var errBodyTooLarge = errors.New("response body exceeded configured limit")

func readBoundedBody(body io.Reader, maximum int64) ([]byte, error) {
	bodyBytes, err := io.ReadAll(io.LimitReader(body, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(bodyBytes)) > maximum {
		return nil, errBodyTooLarge
	}
	return bodyBytes, nil
}

func classifyRequestError(callerContext, requestContext context.Context, err error) error {
	if errors.Is(callerContext.Err(), context.Canceled) {
		return &RequestError{Code: ErrorCancelled, cause: err}
	}
	if errors.Is(requestContext.Err(), context.DeadlineExceeded) || isTimeout(err) {
		return &RequestError{Code: ErrorDeadline, cause: err}
	}
	if isHeaderLimitError(err) {
		return &RequestError{Code: ErrorHeadersTooLarge, cause: err}
	}
	if isTLSError(err) {
		return &RequestError{Code: ErrorTLS, cause: err}
	}
	var connectErr *connectionFailure
	if errors.As(err, &connectErr) {
		return &RequestError{Code: ErrorConnection, cause: err}
	}
	var networkErr *net.OpError
	if errors.As(err, &networkErr) {
		return &RequestError{Code: ErrorConnection, cause: err}
	}
	return &RequestError{Code: ErrorRequestFailed, cause: err}
}

func classifyBodyError(callerContext, requestContext context.Context, err error) error {
	if errors.Is(err, errBodyTooLarge) {
		return &RequestError{Code: ErrorBodyTooLarge, cause: err}
	}
	return classifyRequestError(callerContext, requestContext, err)
}

func isTimeout(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

func isHeaderLimitError(err error) bool {
	return strings.Contains(err.Error(), "response headers exceeded")
}

func isTLSError(err error) bool {
	var certificateVerificationError *tls.CertificateVerificationError
	var hostnameError x509.HostnameError
	var authorityError x509.UnknownAuthorityError
	var certificateError x509.CertificateInvalidError
	var recordHeaderError tls.RecordHeaderError
	return errors.As(err, &certificateVerificationError) ||
		errors.As(err, &hostnameError) ||
		errors.As(err, &authorityError) ||
		errors.As(err, &certificateError) ||
		errors.As(err, &recordHeaderError)
}
