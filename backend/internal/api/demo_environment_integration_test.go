package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"
)

// TestDemoEnvironmentFlow is intentionally opt-in because it exercises the
// running local Compose API, database, and demo target.
func TestDemoEnvironmentFlow(t *testing.T) {
	apiBase := strings.TrimRight(os.Getenv("WEBGUARD_DEMO_API_URL"), "/")
	controlBase := strings.TrimRight(os.Getenv("WEBGUARD_DEMO_CONTROL_URL"), "/")
	if apiBase == "" || controlBase == "" {
		t.Skip("set WEBGUARD_DEMO_API_URL and WEBGUARD_DEMO_CONTROL_URL for the local demo integration")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	csrfToken := ""
	client := &http.Client{
		Jar:       jar,
		Transport: demoCSRFTransport{token: &csrfToken},
	}
	email := valueOrDemoDefault(os.Getenv("WEBGUARD_DEMO_EMAIL"), "admin@webguard.local")
	password := valueOrDemoDefault(os.Getenv("WEBGUARD_DEMO_PASSWORD"), "webguard-local-admin-only")
	var session struct {
		CSRFToken string `json:"csrfToken"`
	}
	doJSON(
		t,
		client,
		http.MethodPost,
		apiBase+"/api/v1/auth/login",
		map[string]string{"email": email, "password": password},
		http.StatusOK,
		&session,
	)
	if session.CSRFToken == "" {
		t.Fatal("login response omitted CSRF token")
	}
	csrfToken = session.CSRFToken
	setComparisonMode(t, client, controlBase, "weak")
	t.Cleanup(func() { setComparisonMode(t, client, controlBase, "weak") })

	targetPayload := map[string]any{
		"displayName":            "Automated local comparison fixture",
		"url":                    "https://demo-target:8443/profile/comparison",
		"environment":            "local-demo",
		"authorisationConfirmed": true,
	}
	var created struct {
		PublicID string `json:"publicId"`
	}
	doJSON(t, client, http.MethodPost, apiBase+"/api/v1/targets", targetPayload, http.StatusCreated, &created)
	if created.PublicID == "" {
		t.Fatal("target public ID was empty")
	}
	t.Cleanup(func() {
		request, _ := http.NewRequest(http.MethodDelete, apiBase+"/api/v1/targets/"+created.PublicID, nil)
		_, _ = client.Do(request)
	})

	weakScan := startDemoScan(t, client, apiBase, created.PublicID)
	weakFindings := demoFindingCount(t, client, apiBase, weakScan)
	weakScore := demoScore(t, client, apiBase, weakScan)
	if weakFindings == 0 {
		t.Fatal("weak profile produced no findings")
	}

	setComparisonMode(t, client, controlBase, "secure")
	time.Sleep(1100 * time.Millisecond)
	secureScan := startDemoScan(t, client, apiBase, created.PublicID)
	secureFindings := demoFindingCount(t, client, apiBase, secureScan)
	secureScore := demoScore(t, client, apiBase, secureScan)
	if secureFindings != 0 {
		t.Fatalf("secure profile produced %d findings, want 0", secureFindings)
	}
	if secureScore <= weakScore {
		t.Fatalf("secure score = %d, weak score = %d", secureScore, weakScore)
	}

	var comparison map[string]any
	doJSON(
		t,
		client,
		http.MethodGet,
		fmt.Sprintf("%s/api/v1/scans/compare?base=%s&current=%s", apiBase, weakScan, secureScan),
		nil,
		http.StatusOK,
		&comparison,
	)
	encoded, _ := json.Marshal(comparison)
	if !bytes.Contains(encoded, []byte(`"resolved"`)) {
		t.Fatalf("comparison did not contain resolved findings: %s", encoded)
	}
	request, _ := http.NewRequest(
		http.MethodGet,
		apiBase+"/api/v1/scans/"+secureScan+"/export.json",
		nil,
	)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("export request: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("export status = %d: %s", response.StatusCode, body)
	}
}

type demoCSRFTransport struct {
	token *string
}

func (transport demoCSRFTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead &&
		transport.token != nil && *transport.token != "" {
		request = request.Clone(request.Context())
		request.Header.Set(csrfHeader, *transport.token)
	}
	return http.DefaultTransport.RoundTrip(request)
}

func valueOrDemoDefault(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func setComparisonMode(t *testing.T, client *http.Client, base, mode string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, base+"/control/comparison/"+mode, nil)
	if err != nil {
		t.Fatalf("create control request: %v", err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("control request: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("control status = %d", response.StatusCode)
	}
}

func startDemoScan(t *testing.T, client *http.Client, apiBase, targetID string) string {
	t.Helper()
	var result struct {
		PublicID     string  `json:"publicId"`
		Status       string  `json:"status"`
		ErrorCode    *string `json:"errorCode"`
		ErrorMessage *string `json:"errorMessage"`
	}
	doJSON(
		t,
		client,
		http.MethodPost,
		apiBase+"/api/v1/targets/"+targetID+"/scans",
		nil,
		http.StatusCreated,
		&result,
	)
	if result.PublicID == "" || result.Status != "completed" {
		t.Fatalf(
			"scan result: id=%q status=%q code=%q message=%q",
			result.PublicID,
			result.Status,
			stringValue(result.ErrorCode),
			stringValue(result.ErrorMessage),
		)
	}
	return result.PublicID
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func demoFindingCount(t *testing.T, client *http.Client, apiBase, scanID string) int {
	t.Helper()
	var result struct {
		Findings []json.RawMessage `json:"findings"`
	}
	doJSON(t, client, http.MethodGet, apiBase+"/api/v1/scans/"+scanID+"/findings", nil, http.StatusOK, &result)
	return len(result.Findings)
}

func demoScore(t *testing.T, client *http.Client, apiBase, scanID string) int {
	t.Helper()
	var result struct {
		OverallScore int `json:"overall_score"`
	}
	doJSON(t, client, http.MethodGet, apiBase+"/api/v1/scans/"+scanID+"/score", nil, http.StatusOK, &result)
	return result.OverallScore
}

func doJSON(
	t *testing.T,
	client *http.Client,
	method, url string,
	input any,
	wantStatus int,
	output any,
) {
	t.Helper()
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			t.Fatalf("encode request: %v", err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	request.Header.Set("Accept", "application/json")
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer response.Body.Close()
	if response.StatusCode != wantStatus {
		content, _ := io.ReadAll(response.Body)
		t.Fatalf("%s %s status = %d: %s", method, url, response.StatusCode, content)
	}
	if output != nil {
		if err := json.NewDecoder(response.Body).Decode(output); err != nil {
			t.Fatalf("decode response: %v", err)
		}
	}
}
