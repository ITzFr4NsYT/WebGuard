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

	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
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

var (
	ErrInvalidOptions = errors.New("outbound HTTP client options are invalid")
	ErrInvalidRootCA  = errors.New("outbound HTTP client root CA is invalid")
)

const MaximumControlledHeaderValueBytes = 1024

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

// RequestOptions is the strict request surface used by controlled scanner
// probes. Only the documented methods and CORS request headers are accepted.
type RequestOptions struct {
	Method string
	Header http.Header
}

type Result struct {
	StatusCode       int
	Header           http.Header
	Body             []byte
	ConnectedAddress netip.Addr
	Duration         time.Duration
	ResponseTime     time.Time
	TLSObservation   *certificate.Observation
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
	options  Options
	dial     dialContextFunc
	roots    *x509.CertPool
	rootHost string
	demoHost string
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

// NewWithRootCAPEM extends the platform trust store with a development-only
// root. TLS hostname verification remains enabled for every request.
func NewWithRootCAPEM(options Options, rootPEM []byte) (*Client, error) {
	client, err := New(options)
	if err != nil {
		return nil, err
	}
	if len(rootPEM) == 0 {
		return nil, ErrInvalidRootCA
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, ErrInvalidRootCA
	}
	client.roots = roots
	return client, nil
}

// NewWithDemoRootCAPEM additionally permits private candidates only when both
// the destination snapshot and request URL use the exact configured demo host.
func NewWithDemoRootCAPEM(options Options, demoHost string, rootPEM []byte) (*Client, error) {
	normalised, err := target.NormaliseURL("https://" + demoHost)
	if err != nil || normalised.Hostname != demoHost || demoHost == "localhost" ||
		strings.HasSuffix(demoHost, ".localhost") {
		return nil, ErrInvalidRootCA
	}
	client, err := NewWithRootCAPEM(options, rootPEM)
	if err != nil {
		return nil, err
	}
	client.rootHost = demoHost
	client.demoHost = demoHost
	return client, nil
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
	if method != http.MethodGet && method != http.MethodHead {
		return Result{}, &RequestError{Code: ErrorMethodNotAllowed}
	}
	return client.do(ctx, RequestOptions{Method: method}, rawURL, destination, true)
}

// DoWithOptions performs one bounded request using a deliberately narrow
// method and header allowlist. Like Do, it never follows redirects.
func (client *Client) DoWithOptions(
	ctx context.Context,
	options RequestOptions,
	rawURL string,
	destination validation.ValidatedDestination,
) (Result, error) {
	if options.Method != http.MethodGet &&
		options.Method != http.MethodHead &&
		options.Method != http.MethodOptions {
		return Result{}, &RequestError{Code: ErrorMethodNotAllowed}
	}
	headers, err := controlledHeaders(options.Header)
	if err != nil {
		return Result{}, &RequestError{Code: ErrorInvalidRequest, cause: err}
	}
	options.Header = headers
	return client.do(ctx, options, rawURL, destination, false)
}

func (client *Client) do(
	ctx context.Context,
	options RequestOptions,
	rawURL string,
	destination validation.ValidatedDestination,
	captureBody bool,
) (Result, error) {
	if ctx == nil {
		return Result{}, &RequestError{Code: ErrorInvalidRequest}
	}

	snapshot := validation.ValidatedDestination{
		Hostname:   destination.Hostname,
		Candidates: append([]netip.Addr(nil), destination.Candidates...),
	}
	parsed, port, err := client.validateRequest(rawURL, snapshot)
	if err != nil {
		return Result{}, &RequestError{Code: ErrorInvalidRequest, cause: err}
	}

	requestContext, cancel := context.WithTimeout(ctx, client.options.RequestTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(requestContext, options.Method, parsed.String(), nil)
	if err != nil {
		return Result{}, &RequestError{Code: ErrorInvalidRequest, cause: err}
	}
	request.Header.Set("User-Agent", UserAgent)
	for name, values := range options.Header {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}

	var connectedAddress netip.Addr
	transport := client.transport(snapshot, port, func(address netip.Addr) {
		connectedAddress = address
	})
	defer transport.CloseIdleConnections()

	startedAt := time.Now()
	response, err := transport.RoundTrip(request)
	if err != nil {
		result := Result{
			ConnectedAddress: connectedAddress,
			Duration:         time.Since(startedAt),
			ResponseTime:     time.Now().UTC(),
		}
		classified := classifyRequestError(ctx, requestContext, err)
		var requestError *RequestError
		if parsed.Scheme == "https" &&
			errors.As(classified, &requestError) &&
			requestError.Code == ErrorTLS {
			observation := certificate.FromHandshakeError(
				snapshot.Hostname,
				parsed.String(),
				0,
				result.ResponseTime,
				err,
			)
			result.TLSObservation = &observation
		}
		return result, classified
	}
	defer response.Body.Close()

	observedAt := time.Now().UTC()
	result := Result{
		StatusCode:       response.StatusCode,
		Header:           response.Header.Clone(),
		ConnectedAddress: connectedAddress,
	}
	if parsed.Scheme == "https" {
		if observation, ok := certificate.FromConnectionState(
			snapshot.Hostname,
			parsed.String(),
			0,
			observedAt,
			response.TLS,
		); ok {
			result.TLSObservation = &observation
		}
	}

	var body []byte
	if captureBody {
		body, err = readBoundedBody(response.Body, client.options.MaxResponseBodyBytes)
	} else {
		err = discardBoundedBody(response.Body, client.options.MaxResponseBodyBytes)
	}
	result.Duration = time.Since(startedAt)
	result.ResponseTime = time.Now().UTC()
	if err != nil {
		return result, classifyBodyError(ctx, requestContext, err)
	}

	result.Body = body
	return result, nil
}

func controlledHeaders(input http.Header) (http.Header, error) {
	result := make(http.Header, len(input))
	for name, values := range input {
		canonical := http.CanonicalHeaderKey(name)
		switch canonical {
		case "Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers":
		default:
			return nil, errors.New("request header is not permitted")
		}
		if canonical == "" || len(values) != 1 {
			return nil, errors.New("request header must have exactly one value")
		}
		value := values[0]
		if value == "" || len(value) > MaximumControlledHeaderValueBytes ||
			strings.IndexFunc(value, func(character rune) bool {
				return character < 0x20 || character == 0x7f
			}) >= 0 {
			return nil, errors.New("request header value is invalid")
		}
		result[canonical] = []string{value}
	}
	return result, nil
}

func (client *Client) transport(
	destination validation.ValidatedDestination,
	port string,
	onConnected func(netip.Addr),
) *http.Transport {
	var roots *x509.CertPool
	if client.rootHost == "" || client.rootHost == destination.Hostname {
		roots = client.roots
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: destination.Hostname,
		RootCAs:    roots,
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

func (client *Client) validateRequest(
	rawURL string,
	destination validation.ValidatedDestination,
) (*url.URL, string, error) {
	if destination.Hostname == "" || len(destination.Candidates) == 0 {
		return nil, "", errors.New("validated destination is incomplete")
	}
	for _, candidate := range destination.Candidates {
		classification := validation.ClassifyIP(candidate.String())
		demoPrivate := destination.Hostname == client.demoHost &&
			(classification.Reason == validation.IPReasonPrivate ||
				classification.Reason == validation.IPReasonUniqueLocal)
		if !candidate.IsValid() || (!classification.Allowed && !demoPrivate) ||
			classification.Address != candidate {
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

func discardBoundedBody(body io.Reader, maximum int64) error {
	read, err := io.Copy(io.Discard, io.LimitReader(body, maximum+1))
	if err != nil {
		return err
	}
	if read > maximum {
		return errBodyTooLarge
	}
	return nil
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
