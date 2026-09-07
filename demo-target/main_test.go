package main

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProfileContracts(t *testing.T) {
	site := &demo{}
	handler := site.profileHandler()
	tests := []struct {
		path          string
		wantHeader    string
		wantValue     string
		absentHeader  string
		wantSetCookie bool
	}{
		{path: "/profile/secure", wantHeader: "Strict-Transport-Security", wantValue: "max-age=31536000; includeSubDomains"},
		{path: "/profile/missing-headers", absentHeader: "Content-Security-Policy"},
		{path: "/profile/weak-hsts", wantHeader: "Strict-Transport-Security", wantValue: "max-age=60"},
		{path: "/profile/weak-csp", wantHeader: "Content-Security-Policy", wantValue: "default-src * 'unsafe-inline' 'unsafe-eval'; object-src *"},
		{path: "/profile/insecure-cookie", wantSetCookie: true},
		{path: "/profile/information-disclosure", wantHeader: "X-Powered-By", wantValue: "Deliberately-Insecure-Demo"},
		{path: "/profile/mixed-issues", absentHeader: "X-Content-Type-Options", wantSetCookie: true},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://demo-target"+test.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d", response.Code)
			}
			if test.wantHeader != "" && response.Header().Get(test.wantHeader) != test.wantValue {
				t.Fatalf("%s = %q", test.wantHeader, response.Header().Get(test.wantHeader))
			}
			if test.absentHeader != "" && response.Header().Get(test.absentHeader) != "" {
				t.Fatalf("%s unexpectedly present", test.absentHeader)
			}
			if test.wantSetCookie && response.Header().Get("Set-Cookie") == "" {
				t.Fatal("Set-Cookie was not present")
			}
		})
	}
}

func TestPermissiveCORSReflectsProbeOrigin(t *testing.T) {
	request := httptest.NewRequest(http.MethodOptions, "https://demo-target/profile/permissive-cors", nil)
	request.Header.Set("Origin", "https://attacker.invalid")
	response := httptest.NewRecorder()

	(&demo{}).profileHandler().ServeHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d", response.Code)
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "https://attacker.invalid" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if got := response.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("Access-Control-Allow-Credentials = %q", got)
	}
}

func TestRedirectChainAndComparisonSwitch(t *testing.T) {
	site := &demo{}
	profiles := site.profileHandler()
	redirect := httptest.NewRecorder()
	profiles.ServeHTTP(
		redirect,
		httptest.NewRequest(http.MethodGet, "https://demo-target/profile/redirect-chain", nil),
	)
	if redirect.Code != http.StatusFound ||
		redirect.Header().Get("Location") != "/profile/redirect-chain/step-1" {
		t.Fatalf("redirect = %d %q", redirect.Code, redirect.Header().Get("Location"))
	}

	weak := httptest.NewRecorder()
	profiles.ServeHTTP(
		weak,
		httptest.NewRequest(http.MethodGet, "https://demo-target/profile/comparison", nil),
	)
	if weak.Header().Get("X-Powered-By") == "" {
		t.Fatal("comparison did not start in weak mode")
	}
	control := httptest.NewRecorder()
	site.controlHandler().ServeHTTP(
		control,
		httptest.NewRequest(http.MethodPost, "http://demo-target/control/comparison/secure", nil),
	)
	if control.Code != http.StatusNoContent {
		t.Fatalf("control status = %d", control.Code)
	}
	secure := httptest.NewRecorder()
	profiles.ServeHTTP(
		secure,
		httptest.NewRequest(http.MethodGet, "https://demo-target/profile/comparison", nil),
	)
	if secure.Header().Get("X-Powered-By") != "" ||
		secure.Header().Get("Strict-Transport-Security") != "max-age=31536000; includeSubDomains" {
		t.Fatal("comparison did not switch to secure mode")
	}
}

func TestGeneratedCertificateMatchesDemoHost(t *testing.T) {
	certificate, caPEM, err := generateCertificate()
	if err != nil {
		t.Fatalf("generateCertificate: %v", err)
	}
	if len(certificate.Certificate) == 0 || len(caPEM) == 0 {
		t.Fatal("certificate material was empty")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("decode CA PEM")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: demoHostname, Roots: roots}); err != nil {
		t.Fatalf("verify leaf: %v", err)
	}
}
