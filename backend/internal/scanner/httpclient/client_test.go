package httpclient

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	scannerdns "github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/dns"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/validation"
)

func TestNewRejectsUnsafeOptions(t *testing.T) {
	valid := testOptions()
	tests := []struct {
		name   string
		change func(*Options)
	}{
		{name: "zero connect timeout", change: func(options *Options) { options.ConnectTimeout = 0 }},
		{name: "connect timeout above maximum", change: func(options *Options) { options.ConnectTimeout = MaximumConnectTimeout + time.Nanosecond }},
		{name: "zero TLS timeout", change: func(options *Options) { options.TLSHandshakeTimeout = 0 }},
		{name: "TLS timeout above maximum", change: func(options *Options) { options.TLSHandshakeTimeout = MaximumTLSHandshakeTimeout + time.Nanosecond }},
		{name: "zero header timeout", change: func(options *Options) { options.ResponseHeaderTimeout = 0 }},
		{name: "header timeout above maximum", change: func(options *Options) { options.ResponseHeaderTimeout = MaximumResponseHeaderTimeout + time.Nanosecond }},
		{name: "zero request timeout", change: func(options *Options) { options.RequestTimeout = 0 }},
		{name: "request timeout above maximum", change: func(options *Options) { options.RequestTimeout = MaximumRequestTimeout + time.Nanosecond }},
		{name: "zero header bytes", change: func(options *Options) { options.MaxResponseHeaderBytes = 0 }},
		{name: "header bytes above maximum", change: func(options *Options) { options.MaxResponseHeaderBytes = MaximumResponseHeaderBytes + 1 }},
		{name: "zero body bytes", change: func(options *Options) { options.MaxResponseBodyBytes = 0 }},
		{name: "body bytes above maximum", change: func(options *Options) { options.MaxResponseBodyBytes = MaximumResponseBodyBytes + 1 }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := valid
			tt.change(&options)
			client, err := New(options)
			if client != nil || !errors.Is(err, ErrInvalidOptions) {
				t.Fatalf("New(%#v) = (%#v, %v), want invalid options", options, client, err)
			}
		})
	}
}

func TestNewWithRootCAPEMValidatesAndLoadsCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	rootPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: server.Certificate().Raw,
	})
	client, err := NewWithRootCAPEM(testOptions(), rootPEM)
	if err != nil || client.roots == nil {
		t.Fatalf("NewWithRootCAPEM() = (%#v, %v)", client, err)
	}
	if _, err := NewWithRootCAPEM(testOptions(), []byte("not a certificate")); !errors.Is(err, ErrInvalidRootCA) {
		t.Fatalf("invalid root error = %v", err)
	}
}

func TestDemoClientAllowsOnlyExactPrivateDemoHost(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	rootPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: server.Certificate().Raw,
	})
	client, err := NewWithDemoRootCAPEM(testOptions(), "example.com", rootPEM)
	if err != nil {
		t.Fatalf("NewWithDemoRootCAPEM: %v", err)
	}
	client.dial = recordingServerDialer(nil, server.Listener.Addr().String())
	if _, err := client.Do(
		context.Background(),
		http.MethodGet,
		"https://example.com/",
		validatedDestination("example.com", "10.0.0.8"),
	); err != nil {
		t.Fatalf("exact demo request: %v", err)
	}
	if _, err := client.Do(
		context.Background(),
		http.MethodGet,
		"https://other.example/",
		validatedDestination("other.example", "10.0.0.8"),
	); err == nil {
		t.Fatal("private non-demo request was accepted")
	}

	scoped, err := NewWithDemoRootCAPEM(testOptions(), "other.example", rootPEM)
	if err != nil {
		t.Fatalf("NewWithDemoRootCAPEM scoped client: %v", err)
	}
	scoped.dial = recordingServerDialer(nil, server.Listener.Addr().String())
	if _, err := scoped.Do(
		context.Background(),
		http.MethodGet,
		"https://example.com/",
		validatedDestination("example.com", "8.8.8.8"),
	); err == nil {
		t.Fatal("demo root CA was trusted for a non-demo hostname")
	}
}

func TestClientDialsPinnedCandidatesAndPreservesHTTPIdentity(t *testing.T) {
	var receivedHost, receivedAgent, receivedMethod string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		receivedHost = request.Host
		receivedAgent = request.UserAgent()
		receivedMethod = request.Method
		writer.Header().Set("X-Test", "present")
		_, _ = io.WriteString(writer, "bounded response")
	}))
	defer server.Close()

	client := mustClient(t)
	var dialled []string
	client.dial = recordingServerDialer(&dialled, server.Listener.Addr().String())
	destination := validatedDestination("public.example", "8.8.8.8")

	result, err := client.Do(context.Background(), http.MethodGet, "http://public.example/path?query=value", destination)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if len(dialled) != 1 || dialled[0] != "8.8.8.8:80" {
		t.Fatalf("dialled addresses = %v, want [8.8.8.8:80]", dialled)
	}
	if receivedHost != "public.example" || receivedAgent != UserAgent || receivedMethod != http.MethodGet {
		t.Fatalf("request identity = host %q agent %q method %q", receivedHost, receivedAgent, receivedMethod)
	}
	if result.StatusCode != http.StatusOK || result.Header.Get("X-Test") != "present" || string(result.Body) != "bounded response" {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.ConnectedAddress != netip.MustParseAddr("8.8.8.8") {
		t.Fatalf("ConnectedAddress = %s, want validated connected candidate", result.ConnectedAddress)
	}
	if result.Duration <= 0 {
		t.Fatalf("Duration = %s, want positive transaction timing", result.Duration)
	}
}

func TestClientTriesValidatedCandidatesInOrder(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := mustClient(t)
	var dialled []string
	client.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialled = append(dialled, address)
		if len(dialled) == 1 {
			return nil, errors.New("first candidate unavailable")
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	destination := validation.ValidatedDestination{
		Hostname: "public.example",
		Candidates: []netip.Addr{
			netip.MustParseAddr("8.8.8.8"),
			netip.MustParseAddr("1.1.1.1"),
		},
	}

	result, err := client.Do(context.Background(), http.MethodHead, "http://public.example/", destination)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if result.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", result.StatusCode, http.StatusNoContent)
	}
	want := []string{"8.8.8.8:80", "1.1.1.1:80"}
	if fmt.Sprint(dialled) != fmt.Sprint(want) {
		t.Fatalf("dialled addresses = %v, want %v", dialled, want)
	}
}

func TestPinnedDialerFormatsIPv6AndUsesRequestedPort(t *testing.T) {
	client := mustClient(t)
	var dialled string
	client.dial = func(_ context.Context, _ string, address string) (net.Conn, error) {
		dialled = address
		left, right := net.Pipe()
		_ = right.Close()
		return left, nil
	}

	connection, err := client.pinnedDialer(
		[]netip.Addr{netip.MustParseAddr("2606:4700:4700::1111")},
		"8443",
		nil,
	)(
		context.Background(),
		"tcp",
		"ignored.example:8443",
	)
	if err != nil {
		t.Fatalf("pinned dial returned error: %v", err)
	}
	_ = connection.Close()
	if dialled != "[2606:4700:4700::1111]:8443" {
		t.Fatalf("dialled address = %q", dialled)
	}
}

func TestClientIgnoresProxyEnvironmentAndDoesNotFollowRedirects(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	redirectTargetReached := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirectTargetReached = true
	}))
	defer target.Close()

	source := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Location", target.URL)
		writer.WriteHeader(http.StatusFound)
	}))
	defer source.Close()

	client := mustClient(t)
	var dialled []string
	client.dial = recordingServerDialer(&dialled, source.Listener.Addr().String())

	result, err := client.Do(
		context.Background(),
		http.MethodGet,
		"http://public.example/",
		validatedDestination("public.example", "8.8.8.8"),
	)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if result.StatusCode != http.StatusFound || result.Header.Get("Location") != target.URL {
		t.Fatalf("unexpected redirect result: %#v", result)
	}
	if redirectTargetReached || len(dialled) != 1 {
		t.Fatalf("redirect followed=%t dialled=%v", redirectTargetReached, dialled)
	}
}

func TestDoWithOptionsDoesNotFollowRedirects(t *testing.T) {
	redirectTargetReached := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirectTargetReached = true
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Location", target.URL)
		writer.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	client := mustClient(t)
	var dialled []string
	client.dial = recordingServerDialer(&dialled, source.Listener.Addr().String())
	result, err := client.DoWithOptions(
		context.Background(),
		RequestOptions{
			Method: http.MethodGet,
			Header: http.Header{"Origin": {"https://attacker.invalid"}},
		},
		"http://public.example/",
		validatedDestination("public.example", "8.8.8.8"),
	)
	if err != nil {
		t.Fatalf("DoWithOptions returned error: %v", err)
	}
	if result.StatusCode != http.StatusTemporaryRedirect ||
		redirectTargetReached || len(dialled) != 1 {
		t.Fatalf("result=%#v redirect followed=%t dialled=%v", result, redirectTargetReached, dialled)
	}
}

func TestClientUsesHostnameForTLSVerification(t *testing.T) {
	var receivedHost string
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		receivedHost = request.Host
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := mustClient(t)
	client.roots = roots
	var dialled []string
	client.dial = recordingServerDialer(&dialled, server.Listener.Addr().String())

	result, err := client.Do(
		context.Background(),
		http.MethodHead,
		"https://example.com/",
		validatedDestination("example.com", "8.8.8.8"),
	)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if result.StatusCode != http.StatusNoContent || receivedHost != "example.com" {
		t.Fatalf("result=%#v host=%q", result, receivedHost)
	}
	if len(dialled) != 1 || dialled[0] != "8.8.8.8:443" {
		t.Fatalf("dialled addresses = %v", dialled)
	}
	if result.TLSObservation == nil ||
		result.TLSObservation.VerificationStatus != "verified" ||
		!result.TLSObservation.ChainVerified ||
		!result.TLSObservation.HostnameVerified ||
		result.TLSObservation.SourceURL != "https://example.com/" {
		t.Fatalf("TLS observation = %#v", result.TLSObservation)
	}
}

func TestClientRejectsUntrustedAndMismatchedTLSCertificates(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	tests := []struct {
		name     string
		hostname string
		trust    bool
	}{
		{name: "untrusted certificate", hostname: "example.com"},
		{name: "hostname mismatch", hostname: "wrong.example", trust: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := mustClient(t)
			if tt.trust {
				client.roots = x509.NewCertPool()
				client.roots.AddCert(server.Certificate())
			}
			client.dial = recordingServerDialer(nil, server.Listener.Addr().String())

			result, err := client.Do(
				context.Background(),
				http.MethodGet,
				"https://"+tt.hostname+"/",
				validatedDestination(tt.hostname, "8.8.8.8"),
			)
			assertRequestError(t, err, ErrorTLS)
			if result.TLSObservation == nil ||
				result.TLSObservation.VerificationStatus != "failed" ||
				result.TLSObservation.ChainVerified {
				t.Fatalf("TLS failure observation = %#v", result.TLSObservation)
			}
			if tt.trust {
				if result.TLSObservation.VerificationErrorCategory != "hostname_mismatch" {
					t.Fatalf("category = %q, want hostname_mismatch", result.TLSObservation.VerificationErrorCategory)
				}
			} else if result.TLSObservation.VerificationErrorCategory != "untrusted_chain" ||
				!result.TLSObservation.SelfSigned {
				t.Fatalf("untrusted observation = %#v", result.TLSObservation)
			}
		})
	}
}

func TestClientRejectsInvalidRequestsBeforeDial(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		rawURL      string
		destination validation.ValidatedDestination
		code        ErrorCode
	}{
		{name: "method", method: http.MethodPost, rawURL: "http://public.example/", destination: validatedDestination("public.example", "8.8.8.8"), code: ErrorMethodNotAllowed},
		{name: "scheme", method: http.MethodGet, rawURL: "ftp://public.example/", destination: validatedDestination("public.example", "8.8.8.8"), code: ErrorInvalidRequest},
		{name: "credentials", method: http.MethodGet, rawURL: "http://user:pass@public.example/", destination: validatedDestination("public.example", "8.8.8.8"), code: ErrorInvalidRequest},
		{name: "fragment", method: http.MethodGet, rawURL: "http://public.example/#fragment", destination: validatedDestination("public.example", "8.8.8.8"), code: ErrorInvalidRequest},
		{name: "non-canonical host", method: http.MethodGet, rawURL: "http://PUBLIC.EXAMPLE/", destination: validatedDestination("public.example", "8.8.8.8"), code: ErrorInvalidRequest},
		{name: "invalid port", method: http.MethodGet, rawURL: "http://public.example:0/", destination: validatedDestination("public.example", "8.8.8.8"), code: ErrorInvalidRequest},
		{name: "hostname mismatch", method: http.MethodGet, rawURL: "http://other.example/", destination: validatedDestination("public.example", "8.8.8.8"), code: ErrorInvalidRequest},
		{name: "empty candidates", method: http.MethodGet, rawURL: "http://public.example/", destination: validation.ValidatedDestination{Hostname: "public.example"}, code: ErrorInvalidRequest},
		{name: "blocked candidate", method: http.MethodGet, rawURL: "http://public.example/", destination: validatedDestination("public.example", "127.0.0.1"), code: ErrorInvalidRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := mustClient(t)
			client.dial = func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("invalid request attempted a connection")
				return nil, nil
			}
			_, err := client.Do(context.Background(), tt.method, tt.rawURL, tt.destination)
			assertRequestError(t, err, tt.code)
		})
	}
}

func TestClientEnforcesHeaderAndBodyLimits(t *testing.T) {
	t.Run("headers", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("X-Oversized", strings.Repeat("a", 4096))
			writer.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client := mustClient(t)
		client.options.MaxResponseHeaderBytes = 1024
		client.dial = recordingServerDialer(nil, server.Listener.Addr().String())
		_, err := client.Do(context.Background(), http.MethodGet, "http://public.example/", validatedDestination("public.example", "8.8.8.8"))
		assertRequestError(t, err, ErrorHeadersTooLarge)
	})

	t.Run("body", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, strings.Repeat("b", 2048))
		}))
		defer server.Close()

		client := mustClient(t)
		client.options.MaxResponseBodyBytes = 1024
		client.dial = recordingServerDialer(nil, server.Listener.Addr().String())
		_, err := client.Do(context.Background(), http.MethodGet, "http://public.example/", validatedDestination("public.example", "8.8.8.8"))
		assertRequestError(t, err, ErrorBodyTooLarge)
	})

	t.Run("discarded controlled body", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, strings.Repeat("b", 2048))
		}))
		defer server.Close()

		client := mustClient(t)
		client.options.MaxResponseBodyBytes = 1024
		client.dial = recordingServerDialer(nil, server.Listener.Addr().String())
		_, err := client.DoWithOptions(
			context.Background(),
			RequestOptions{
				Method: http.MethodGet,
				Header: http.Header{"Origin": {"https://attacker.invalid"}},
			},
			"http://public.example/",
			validatedDestination("public.example", "8.8.8.8"),
		)
		assertRequestError(t, err, ErrorBodyTooLarge)
	})
}

func TestClientClosesResponseConnection(t *testing.T) {
	client := mustClient(t)
	connectionClosed := make(chan error, 1)
	client.dial = func(context.Context, string, string) (net.Conn, error) {
		clientSide, serverSide := net.Pipe()
		go func() {
			defer serverSide.Close()
			request, err := http.ReadRequest(bufio.NewReader(serverSide))
			if err != nil {
				connectionClosed <- err
				return
			}
			_ = request.Body.Close()
			_, _ = io.WriteString(serverSide, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			buffer := make([]byte, 1)
			_, err = serverSide.Read(buffer)
			connectionClosed <- err
		}()
		return clientSide, nil
	}

	result, err := client.Do(
		context.Background(),
		http.MethodGet,
		"http://public.example/",
		validatedDestination("public.example", "8.8.8.8"),
	)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if string(result.Body) != "ok" {
		t.Fatalf("body = %q, want ok", result.Body)
	}
	select {
	case err := <-connectionClosed:
		if err == nil {
			t.Fatal("server-side read unexpectedly succeeded after response completion")
		}
	case <-time.After(time.Second):
		t.Fatal("response connection was not closed")
	}
}

func TestClientEnforcesTimeoutsAndCancellation(t *testing.T) {
	t.Run("connect timeout", func(t *testing.T) {
		client := mustClient(t)
		client.options.ConnectTimeout = 10 * time.Millisecond
		client.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		_, err := client.Do(context.Background(), http.MethodGet, "http://public.example/", validatedDestination("public.example", "8.8.8.8"))
		assertRequestError(t, err, ErrorDeadline)
	})

	t.Run("TLS handshake timeout", func(t *testing.T) {
		client := mustClient(t)
		client.options.TLSHandshakeTimeout = 10 * time.Millisecond
		client.dial = func(context.Context, string, string) (net.Conn, error) {
			clientSide, serverSide := net.Pipe()
			t.Cleanup(func() { _ = serverSide.Close() })
			return clientSide, nil
		}
		_, err := client.Do(context.Background(), http.MethodGet, "https://example.com/", validatedDestination("example.com", "8.8.8.8"))
		assertRequestError(t, err, ErrorDeadline)
	})

	t.Run("response header timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
			<-request.Context().Done()
		}))
		defer server.Close()

		client := mustClient(t)
		client.options.ResponseHeaderTimeout = 10 * time.Millisecond
		client.dial = recordingServerDialer(nil, server.Listener.Addr().String())
		_, err := client.Do(context.Background(), http.MethodGet, "http://public.example/", validatedDestination("public.example", "8.8.8.8"))
		assertRequestError(t, err, ErrorDeadline)
	})

	t.Run("overall body deadline", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.WriteHeader(http.StatusOK)
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			<-request.Context().Done()
		}))
		defer server.Close()

		client := mustClient(t)
		client.options.RequestTimeout = 10 * time.Millisecond
		client.dial = recordingServerDialer(nil, server.Listener.Addr().String())
		_, err := client.Do(context.Background(), http.MethodGet, "http://public.example/", validatedDestination("public.example", "8.8.8.8"))
		assertRequestError(t, err, ErrorDeadline)
	})

	t.Run("caller cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		client := mustClient(t)
		client.dial = func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("cancelled request attempted a connection")
			return nil, nil
		}
		_, err := client.Do(ctx, http.MethodGet, "http://public.example/", validatedDestination("public.example", "8.8.8.8"))
		assertRequestError(t, err, ErrorCancelled)
	})
}

func TestValidatedDestinationSnapshotPreventsDNSRebinding(t *testing.T) {
	resolver := &changingResolver{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	validator, err := validation.NewDestinationValidator(resolver)
	if err != nil {
		t.Fatalf("NewDestinationValidator: %v", err)
	}
	destination, err := validator.Validate(context.Background(), "public.example")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	resolver.set([]netip.Addr{netip.MustParseAddr("127.0.0.1")})

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := mustClient(t)
	var dialled []string
	client.dial = recordingServerDialer(&dialled, server.Listener.Addr().String())

	_, err = client.Do(context.Background(), http.MethodHead, "http://public.example/", destination)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if resolver.calls != 1 {
		t.Fatalf("resolver calls = %d, want 1", resolver.calls)
	}
	if len(dialled) != 1 || dialled[0] != "8.8.8.8:80" {
		t.Fatalf("dialled addresses = %v, want original validated candidate", dialled)
	}
}

func TestClientCopiesCandidatesBeforeDial(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	destination := validatedDestination("public.example", "8.8.8.8")
	client := mustClient(t)
	var dialled string
	client.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		destination.Candidates[0] = netip.MustParseAddr("127.0.0.1")
		dialled = address
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}

	_, err := client.Do(context.Background(), http.MethodHead, "http://public.example/", destination)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if dialled != "8.8.8.8:80" {
		t.Fatalf("dialled address = %q, want copied validated candidate", dialled)
	}
}

func TestRequestErrorsDoNotDiscloseInternalDetails(t *testing.T) {
	rawError := errors.New("dial failed for 10.0.0.7 with secret-token")
	client := mustClient(t)
	client.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, rawError
	}

	_, err := client.Do(context.Background(), http.MethodGet, "http://sensitive.example/", validatedDestination("sensitive.example", "8.8.8.8"))
	requestErr := assertRequestError(t, err, ErrorConnection)
	if !errors.Is(requestErr, rawError) {
		t.Fatal("typed error does not retain its internal cause")
	}
	for _, sensitive := range []string{"10.0.0.7", "secret-token", "sensitive.example", "8.8.8.8"} {
		if strings.Contains(requestErr.Error(), sensitive) {
			t.Fatalf("safe error disclosed %q: %q", sensitive, requestErr.Error())
		}
	}
}

func TestHTTPSConnectionFailureDoesNotCreateCertificateObservation(t *testing.T) {
	client := mustClient(t)
	client.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection unavailable")
	}
	result, err := client.Do(
		context.Background(),
		http.MethodGet,
		"https://public.example/",
		validatedDestination("public.example", "8.8.8.8"),
	)
	assertRequestError(t, err, ErrorConnection)
	if result.TLSObservation != nil {
		t.Fatalf("connection failure created certificate observation: %#v", result.TLSObservation)
	}
}

func TestDoWithOptionsAllowsOnlyControlledRequests(t *testing.T) {
	var receivedMethod string
	var receivedHeaders http.Header
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		receivedMethod = request.Method
		receivedHeaders = request.Header.Clone()
		_, _ = io.WriteString(writer, "probe body must not be captured")
	}))
	defer server.Close()

	client := mustClient(t)
	client.dial = recordingServerDialer(nil, server.Listener.Addr().String())
	result, err := client.DoWithOptions(
		context.Background(),
		RequestOptions{
			Method: http.MethodOptions,
			Header: http.Header{
				"Origin":                         {"https://attacker.invalid"},
				"Access-Control-Request-Method":  {http.MethodGet},
				"Access-Control-Request-Headers": {"Content-Type"},
			},
		},
		"http://public.example/",
		validatedDestination("public.example", "8.8.8.8"),
	)
	if err != nil {
		t.Fatalf("DoWithOptions returned error: %v", err)
	}
	if result.StatusCode != http.StatusOK || receivedMethod != http.MethodOptions || result.Body != nil {
		t.Fatalf("result=%#v method=%q", result, receivedMethod)
	}
	if receivedHeaders.Get("Origin") != "https://attacker.invalid" ||
		receivedHeaders.Get("Access-Control-Request-Method") != http.MethodGet ||
		receivedHeaders.Get("Access-Control-Request-Headers") != "Content-Type" ||
		receivedHeaders.Get("User-Agent") != UserAgent {
		t.Fatalf("request headers = %#v", receivedHeaders)
	}
	for _, forbidden := range []string{"Cookie", "Authorization", "Proxy-Authorization"} {
		if receivedHeaders.Get(forbidden) != "" {
			t.Fatalf("request included forbidden %s header", forbidden)
		}
	}
}

func TestDoWithOptionsRejectsMethodsAndHeadersBeforeDial(t *testing.T) {
	tests := []struct {
		name    string
		options RequestOptions
		code    ErrorCode
	}{
		{name: "post", options: RequestOptions{Method: http.MethodPost}, code: ErrorMethodNotAllowed},
		{name: "cookie", options: RequestOptions{Method: http.MethodGet, Header: http.Header{"Cookie": {"secret=value"}}}, code: ErrorInvalidRequest},
		{name: "authorization", options: RequestOptions{Method: http.MethodGet, Header: http.Header{"Authorization": {"Bearer secret"}}}, code: ErrorInvalidRequest},
		{name: "user agent", options: RequestOptions{Method: http.MethodGet, Header: http.Header{"User-Agent": {"other"}}}, code: ErrorInvalidRequest},
		{name: "multiple values", options: RequestOptions{Method: http.MethodGet, Header: http.Header{"Origin": {"https://one.invalid", "https://two.invalid"}}}, code: ErrorInvalidRequest},
		{name: "control", options: RequestOptions{Method: http.MethodGet, Header: http.Header{"Origin": {"https://attacker.invalid\r\nX-Evil: yes"}}}, code: ErrorInvalidRequest},
		{name: "oversized", options: RequestOptions{Method: http.MethodGet, Header: http.Header{"Origin": {strings.Repeat("a", MaximumControlledHeaderValueBytes+1)}}}, code: ErrorInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := mustClient(t)
			client.dial = func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("invalid controlled request attempted a connection")
				return nil, nil
			}
			_, err := client.DoWithOptions(
				context.Background(),
				tt.options,
				"http://public.example/",
				validatedDestination("public.example", "8.8.8.8"),
			)
			assertRequestError(t, err, tt.code)
		})
	}
}

func TestLegacyDoStillRejectsOptions(t *testing.T) {
	client := mustClient(t)
	client.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("legacy OPTIONS attempted a connection")
		return nil, nil
	}
	_, err := client.Do(
		context.Background(),
		http.MethodOptions,
		"http://public.example/",
		validatedDestination("public.example", "8.8.8.8"),
	)
	assertRequestError(t, err, ErrorMethodNotAllowed)
}

type changingResolver struct {
	mu        sync.Mutex
	addresses []netip.Addr
	calls     int
}

var _ scannerdns.Resolver = (*changingResolver)(nil)

func (resolver *changingResolver) Resolve(context.Context, string) ([]netip.Addr, error) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	resolver.calls++
	return append([]netip.Addr(nil), resolver.addresses...), nil
}

func (resolver *changingResolver) set(addresses []netip.Addr) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	resolver.addresses = append([]netip.Addr(nil), addresses...)
}

func testOptions() Options {
	return Options{
		ConnectTimeout:         time.Second,
		TLSHandshakeTimeout:    time.Second,
		ResponseHeaderTimeout:  time.Second,
		RequestTimeout:         2 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		MaxResponseBodyBytes:   16 << 10,
	}
}

func mustClient(t *testing.T) *Client {
	t.Helper()
	client, err := New(testOptions())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client
}

func validatedDestination(hostname string, addresses ...string) validation.ValidatedDestination {
	candidates := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		candidates = append(candidates, netip.MustParseAddr(address))
	}
	return validation.ValidatedDestination{Hostname: hostname, Candidates: candidates}
}

func recordingServerDialer(recorded *[]string, serverAddress string) dialContextFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if recorded != nil {
			*recorded = append(*recorded, address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, serverAddress)
	}
}

func assertRequestError(t *testing.T, err error, code ErrorCode) *RequestError {
	t.Helper()
	var requestErr *RequestError
	if !errors.As(err, &requestErr) {
		t.Fatalf("error %T is not a RequestError: %v", err, err)
	}
	if requestErr.Code != code {
		t.Fatalf("RequestError.Code = %q, want %q (error: %v)", requestErr.Code, code, err)
	}
	return requestErr
}
