// WebGuard's demonstration target contains deliberate, local-only weaknesses.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	demoHostname = "demo-target"
	tlsAddress   = ":8443"
	healthAddr   = ":8080"
)

type demo struct {
	comparisonSecure atomic.Bool
}

func main() {
	certificate, caPEM, err := generateCertificate()
	if err != nil {
		log.Fatal("generate demo certificate:", err)
	}
	caFile := valueOrDefault(os.Getenv("WEBGUARD_DEMO_CA_FILE"), "/certs/ca.pem")
	if err := writePublicCA(caFile, caPEM); err != nil {
		log.Fatal("write demo CA:", err)
	}

	target := &demo{}
	tlsServer := &http.Server{
		Addr:              tlsAddress,
		Handler:           target.profileHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{certificate},
		},
	}
	healthServer := &http.Server{
		Addr:              healthAddr,
		Handler:           target.controlHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	shutdown, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 2)
	go func() { errs <- tlsServer.ListenAndServeTLS("", "") }()
	go func() { errs <- healthServer.ListenAndServe() }()

	select {
	case <-shutdown.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("demo server failed: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = tlsServer.Shutdown(ctx)
	_ = healthServer.Shutdown(ctx)
}

func (site *demo) profileHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", site.index)
	mux.HandleFunc("GET /profile/secure", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "secure")
	})
	mux.HandleFunc("GET /profile/missing-headers", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "missing-headers")
	})
	mux.HandleFunc("GET /profile/weak-hsts", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "weak-hsts")
	})
	mux.HandleFunc("GET /profile/weak-csp", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "weak-csp")
	})
	mux.HandleFunc("GET /profile/insecure-cookie", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "insecure-cookie")
	})
	mux.HandleFunc("GET /profile/permissive-cors", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "permissive-cors")
	})
	mux.HandleFunc("OPTIONS /profile/permissive-cors", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "permissive-cors")
	})
	mux.HandleFunc("GET /profile/information-disclosure", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "information-disclosure")
	})
	mux.HandleFunc("GET /profile/redirect-chain", func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w.Header())
		http.Redirect(w, r, "/profile/redirect-chain/step-1", http.StatusFound)
	})
	mux.HandleFunc("GET /profile/redirect-chain/step-1", func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w.Header())
		http.Redirect(w, r, "/profile/redirect-chain/final", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /profile/redirect-chain/final", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "secure")
	})
	mux.HandleFunc("GET /profile/mixed-issues", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "mixed-issues")
	})
	mux.HandleFunc("OPTIONS /profile/mixed-issues", func(w http.ResponseWriter, r *http.Request) {
		serveProfile(w, r, "mixed-issues")
	})
	mux.HandleFunc("GET /profile/comparison", func(w http.ResponseWriter, r *http.Request) {
		if site.comparisonSecure.Load() {
			serveProfile(w, r, "secure")
			return
		}
		serveProfile(w, r, "mixed-issues")
	})
	mux.HandleFunc("OPTIONS /profile/comparison", func(w http.ResponseWriter, r *http.Request) {
		if site.comparisonSecure.Load() {
			serveProfile(w, r, "secure")
			return
		}
		serveProfile(w, r, "mixed-issues")
	})
	return mux
}

func (site *demo) controlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("POST /control/comparison/weak", func(w http.ResponseWriter, _ *http.Request) {
		site.comparisonSecure.Store(false)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /control/comparison/secure", func(w http.ResponseWriter, _ *http.Request) {
		site.comparisonSecure.Store(true)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func (site *demo) index(w http.ResponseWriter, _ *http.Request) {
	secureHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><meta charset="utf-8"><title>WebGuard demo target</title><h1>WebGuard demo target</h1><p>Use a documented /profile/* path. This service is intentionally local-only.</p>`))
}

func serveProfile(w http.ResponseWriter, request *http.Request, name string) {
	headers := w.Header()
	secureHeaders(headers)
	switch name {
	case "missing-headers":
		headers = w.Header()
		for key := range headers {
			headers.Del(key)
		}
	case "weak-hsts":
		headers.Set("Strict-Transport-Security", "max-age=60")
	case "weak-csp":
		headers.Set("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval'; object-src *")
	case "insecure-cookie":
		headers.Add("Set-Cookie", "demo_session=local-demo-value; Path=/; SameSite=None")
	case "permissive-cors":
		permissiveCORS(headers, request)
	case "information-disclosure":
		headers.Set("Server", "WebGuard-Demo/0.1")
		headers.Set("X-Powered-By", "Deliberately-Insecure-Demo")
	case "mixed-issues":
		headers.Del("X-Content-Type-Options")
		headers.Del("Referrer-Policy")
		headers.Del("X-Frame-Options")
		headers.Set("Strict-Transport-Security", "max-age=60")
		headers.Set("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval'; object-src *")
		headers.Set("Server", "WebGuard-Demo/0.1")
		headers.Set("X-Powered-By", "Deliberately-Insecure-Demo")
		headers.Add("Set-Cookie", "demo_session=local-demo-value; Path=/; SameSite=None")
		permissiveCORS(headers, request)
	}
	headers.Set("Content-Type", "text/html; charset=utf-8")
	if request.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	_, _ = fmt.Fprintf(
		w,
		"<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>%s</title><h1>%s profile</h1><p>Intentional WebGuard local demonstration fixture.</p>",
		name,
		name,
	)
}

func secureHeaders(headers http.Header) {
	headers.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	headers.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("Referrer-Policy", "no-referrer")
	headers.Set("X-Frame-Options", "DENY")
}

func permissiveCORS(headers http.Header, request *http.Request) {
	origin := request.Header.Get("Origin")
	if origin == "" {
		origin = "*"
	}
	headers.Set("Access-Control-Allow-Origin", origin)
	headers.Set("Access-Control-Allow-Credentials", "true")
	headers.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	headers.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Demo-Header")
}

func generateCertificate() (tls.Certificate, []byte, error) {
	now := time.Now().UTC()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "WebGuard Local Demo CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(366 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: demoHostname},
		DNSNames:     []string{demoHostname},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(
		rand.Reader,
		serverTemplate,
		caCertificate,
		&serverKey.PublicKey,
		caKey,
	)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(serverKey)}),
	)
	return certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), err
}

func randomSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	value, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return value
}

func writePublicCA(path string, contents []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, contents, 0o644); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func valueOrDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
