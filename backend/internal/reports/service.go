// Package reports builds bounded, read-only exports from persisted scan data.
package reports

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

var (
	ErrInvalid    = errors.New("invalid report request")
	ErrNotFound   = errors.New("report scan not found")
	ErrIncomplete = errors.New("report scan is not completed")
)

type ScanLoader interface {
	GetByPublicID(context.Context, uuid.UUID) (scan.Scan, error)
	ListTransactions(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error)
	ListFindings(context.Context, uuid.UUID) ([]findings.Finding, error)
	GetScoreSnapshot(context.Context, uuid.UUID) (scoring.Result, error)
	ListCookieObservations(context.Context, uuid.UUID) ([]scan.CookieObservation, error)
	ListCertificateObservations(context.Context, uuid.UUID) ([]certificate.Observation, error)
}

type TargetLoader interface {
	GetByPublicID(context.Context, uuid.UUID) (target.Target, error)
}

type Service struct {
	scans   ScanLoader
	targets TargetLoader
}

func NewService(scans ScanLoader, targets TargetLoader) *Service {
	return &Service{scans: scans, targets: targets}
}

type Document struct {
	GeneratedAt  time.Time     `json:"generatedAt"`
	Target       Target        `json:"target"`
	Scan         Scan          `json:"scan"`
	Transactions []Transaction `json:"transactions"`
	Findings     []Finding     `json:"findings"`
	Cookies      []Cookie      `json:"cookies"`
	Certificates []Certificate `json:"certificates"`
	Score        *Score        `json:"score"`
	RuleVersions []RuleVersion `json:"ruleVersions"`
	Methodology  string        `json:"methodology"`
	Limitations  []string      `json:"limitations"`
}

type Target struct {
	PublicID      string `json:"publicId"`
	DisplayName   string `json:"displayName"`
	URL           string `json:"url"`
	Hostname      string `json:"hostname"`
	Environment   string `json:"environment"`
	Authorisation bool   `json:"authorisationConfirmed"`
}

type Scan struct {
	PublicID        string     `json:"publicId"`
	Status          string     `json:"status"`
	InitialURL      string     `json:"initialUrl"`
	FinalURL        *string    `json:"finalUrl"`
	FinalHTTPStatus *int       `json:"finalHttpStatus"`
	ResolvedIP      *string    `json:"resolvedIp"`
	ScannerVersion  string     `json:"scannerVersion"`
	StartedAt       time.Time  `json:"startedAt"`
	CompletedAt     *time.Time `json:"completedAt"`
	CreatedAt       time.Time  `json:"createdAt"`
}

type Transaction struct {
	Sequence          int                 `json:"sequence"`
	RequestURL        string              `json:"requestUrl"`
	Method            string              `json:"method"`
	ResolvedIP        *string             `json:"resolvedIp"`
	ResponseStatus    int                 `json:"responseStatus"`
	ResponseHeaders   map[string][]string `json:"responseHeaders"`
	ResponseTimestamp time.Time           `json:"responseTimestamp"`
	RedirectLocation  string              `json:"redirectLocation,omitempty"`
	DurationMS        int64               `json:"durationMs"`
	TLSUsed           bool                `json:"tlsUsed"`
	CrossHost         bool                `json:"crossHost"`
	HTTPSDowngrade    bool                `json:"httpsDowngrade"`
}

type Finding struct {
	Sequence    int                 `json:"sequence"`
	RuleID      string              `json:"ruleId"`
	RuleVersion string              `json:"ruleVersion"`
	Title       string              `json:"title"`
	Category    string              `json:"category"`
	Severity    findings.Severity   `json:"severity"`
	Confidence  findings.Confidence `json:"confidence"`
	AffectedURL string              `json:"affectedUrl"`
	Evidence    map[string]string   `json:"evidence"`
	Explanation string              `json:"explanation"`
	Impact      string              `json:"impact"`
	Remediation string              `json:"remediation"`
	References  []string            `json:"references"`
}

type Cookie struct {
	Sequence    int    `json:"sequence"`
	HopSequence int    `json:"hopSequence"`
	Name        string `json:"name"`
	Domain      string `json:"domain"`
	Path        string `json:"path"`
	Secure      bool   `json:"secure"`
	HTTPOnly    bool   `json:"httpOnly"`
	SameSite    string `json:"sameSite"`
	Partitioned bool   `json:"partitioned"`
	HostOnly    bool   `json:"hostOnly"`
	Prefix      string `json:"prefix"`
}

type Certificate struct {
	Sequence                  int                            `json:"sequence"`
	SourceURL                 string                         `json:"sourceUrl"`
	Subject                   string                         `json:"subject"`
	Issuer                    string                         `json:"issuer"`
	SerialNumber              string                         `json:"serialNumber"`
	NotBefore                 *time.Time                     `json:"notBefore"`
	NotAfter                  *time.Time                     `json:"notAfter"`
	DNSNames                  []string                       `json:"dnsNames"`
	SignatureAlgorithm        string                         `json:"signatureAlgorithm"`
	PublicKeyAlgorithm        string                         `json:"publicKeyAlgorithm"`
	PublicKeyBits             int                            `json:"publicKeyBits"`
	HostnameVerified          bool                           `json:"hostnameVerified"`
	ChainVerified             bool                           `json:"chainVerified"`
	SelfSigned                bool                           `json:"selfSigned"`
	VerificationStatus        certificate.VerificationStatus `json:"verificationStatus"`
	VerificationErrorCategory certificate.ErrorCategory      `json:"verificationErrorCategory"`
	ObservedAt                time.Time                      `json:"observedAt"`
}

type CategoryScore struct {
	Category scoring.Category `json:"category"`
	Score    int              `json:"score"`
}

type Deduction struct {
	RootIssue    string            `json:"rootIssue"`
	Category     scoring.Category  `json:"category"`
	Points       int               `json:"points"`
	Severity     findings.Severity `json:"severity"`
	RuleIDs      []string          `json:"ruleIds"`
	AffectedURLs []string          `json:"affectedUrls"`
}

type Score struct {
	ModelVersion   int             `json:"modelVersion"`
	OverallScore   int             `json:"overallScore"`
	CategoryScores []CategoryScore `json:"categoryScores"`
	Deductions     []Deduction     `json:"deductions"`
}

type RuleVersion struct {
	RuleID  string `json:"ruleId"`
	Version string `json:"version"`
}

const methodology = "WebGuard performs a bounded, non-invasive HTTP configuration review. It follows validated redirects, records response metadata, and evaluates deterministic versioned rules."

var limitations = []string{
	"Results describe the configuration observed at scan time and are not proof of complete website security.",
	"WebGuard does not perform exploit attempts, authenticated testing, source-code review, or exhaustive content discovery.",
	"Scores are a prioritisation aid and should be interpreted with the technical findings and scope.",
}

func (service *Service) Build(ctx context.Context, scanID uuid.UUID) (Document, error) {
	if service == nil || service.scans == nil || service.targets == nil || scanID == uuid.Nil {
		return Document{}, ErrInvalid
	}
	item, err := service.scans.GetByPublicID(ctx, scanID)
	if err != nil {
		return Document{}, mapLoadError(err)
	}
	if item.Status != scan.StatusCompleted {
		return Document{}, ErrIncomplete
	}
	targetItem, err := service.targets.GetByPublicID(ctx, item.TargetPublicID)
	if err != nil {
		return Document{}, mapLoadError(err)
	}
	transactions, err := service.scans.ListTransactions(ctx, scanID)
	if err != nil {
		return Document{}, mapLoadError(err)
	}
	reportFindings, err := service.scans.ListFindings(ctx, scanID)
	if err != nil {
		return Document{}, mapLoadError(err)
	}
	cookies, err := service.scans.ListCookieObservations(ctx, scanID)
	if err != nil {
		return Document{}, mapLoadError(err)
	}
	certificates, err := service.scans.ListCertificateObservations(ctx, scanID)
	if err != nil {
		return Document{}, mapLoadError(err)
	}
	var score *Score
	scoreResult, err := service.scans.GetScoreSnapshot(ctx, scanID)
	if err == nil {
		value := toScore(scoreResult)
		score = &value
	} else if !errors.Is(err, scan.ErrScoreUnavailable) {
		return Document{}, mapLoadError(err)
	}

	return Document{
		GeneratedAt:  time.Now().UTC(),
		Target:       toTarget(targetItem),
		Scan:         toScan(item),
		Transactions: toTransactions(transactions),
		Findings:     toFindings(reportFindings),
		Cookies:      toCookies(cookies),
		Certificates: toCertificates(certificates),
		Score:        score,
		RuleVersions: ruleVersions(reportFindings),
		Methodology:  methodology,
		Limitations:  slices.Clone(limitations),
	}, nil
}

func (service *Service) JSON(ctx context.Context, scanID uuid.UUID) ([]byte, error) {
	document, err := service.Build(ctx, scanID)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(document, "", "  ")
}

var csvHeader = []string{
	"Scan ID", "Target", "Scan Date", "Rule ID", "Rule Version", "Title", "Category",
	"Severity", "Confidence", "Affected URL", "Evidence", "Explanation", "Remediation",
}

func (service *Service) CSV(ctx context.Context, scanID uuid.UUID) ([]byte, error) {
	document, err := service.Build(ctx, scanID)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	if err := writer.Write(csvHeader); err != nil {
		return nil, fmt.Errorf("write CSV header: %w", err)
	}
	for _, finding := range document.Findings {
		evidence, err := json.Marshal(finding.Evidence)
		if err != nil {
			return nil, fmt.Errorf("encode finding evidence: %w", err)
		}
		row := []string{
			document.Scan.PublicID,
			document.Target.URL,
			document.Scan.StartedAt.UTC().Format(time.RFC3339),
			finding.RuleID,
			finding.RuleVersion,
			finding.Title,
			finding.Category,
			string(finding.Severity),
			string(finding.Confidence),
			finding.AffectedURL,
			string(evidence),
			finding.Explanation,
			finding.Remediation,
		}
		for index := range row {
			row[index] = neutraliseFormula(row[index])
		}
		if err := writer.Write(row); err != nil {
			return nil, fmt.Errorf("write CSV finding: %w", err)
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, fmt.Errorf("finish CSV: %w", err)
	}
	return output.Bytes(), nil
}

func (service *Service) HTML(ctx context.Context, scanID uuid.UUID) ([]byte, error) {
	document, err := service.Build(ctx, scanID)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	if err := reportTemplate.Execute(&output, document); err != nil {
		return nil, fmt.Errorf("render HTML report: %w", err)
	}
	return output.Bytes(), nil
}

func neutraliseFormula(value string) string {
	trimmed := strings.TrimLeft(value, " \t\r\n")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + value
	}
	return value
}

func mapLoadError(err error) error {
	if errors.Is(err, scan.ErrNotFound) || errors.Is(err, target.ErrNotFound) {
		return ErrNotFound
	}
	if errors.Is(err, scan.ErrInvalid) || errors.Is(err, target.ErrInvalid) {
		return ErrInvalid
	}
	return err
}

func toTarget(item target.Target) Target {
	return Target{
		PublicID: item.PublicID.String(), DisplayName: item.DisplayName, URL: item.NormalisedURL,
		Hostname: item.Hostname, Environment: item.Environment, Authorisation: item.AuthorisationConfirmed,
	}
}

func toScan(item scan.Scan) Scan {
	return Scan{
		PublicID: item.PublicID.String(), Status: string(item.Status), InitialURL: item.InitialURL,
		FinalURL: item.FinalURL, FinalHTTPStatus: item.FinalHTTPStatus, ResolvedIP: address(item.ResolvedIP),
		ScannerVersion: item.ScannerVersion, StartedAt: item.StartedAt, CompletedAt: item.CompletedAt,
		CreatedAt: item.CreatedAt,
	}
}

func toTransactions(items []scan.HTTPTransaction) []Transaction {
	result := make([]Transaction, 0, len(items))
	for _, item := range items {
		result = append(result, Transaction{
			Sequence: item.Sequence, RequestURL: item.RequestURL, Method: item.Method,
			ResolvedIP: address(item.ResolvedIP), ResponseStatus: item.ResponseStatus,
			ResponseHeaders: safeHeaders(item.ResponseHeaders), ResponseTimestamp: item.ResponseTimestamp,
			RedirectLocation: item.RedirectLocation, DurationMS: max(item.Duration.Milliseconds(), 0),
			TLSUsed: item.TLSUsed, CrossHost: item.CrossHost, HTTPSDowngrade: item.HTTPSDowngrade,
		})
	}
	return result
}

func safeHeaders(headers http.Header) map[string][]string {
	result := make(map[string][]string, len(headers))
	for name, values := range headers {
		canonical := http.CanonicalHeaderKey(name)
		switch canonical {
		case "Set-Cookie", "Cookie", "Authorization", "Proxy-Authorization":
			result[canonical] = []string{"[REDACTED]"}
		default:
			result[canonical] = slices.Clone(values)
		}
	}
	return result
}

func toFindings(items []findings.Finding) []Finding {
	result := make([]Finding, 0, len(items))
	for _, item := range items {
		result = append(result, Finding{
			Sequence: item.Sequence, RuleID: item.RuleID, RuleVersion: item.RuleVersion,
			Title: item.Title, Category: item.Category, Severity: item.Severity,
			Confidence: item.Confidence, AffectedURL: item.AffectedURL,
			Evidence: cloneMap(item.Evidence), Explanation: item.Explanation, Impact: item.Impact,
			Remediation: item.Remediation, References: slices.Clone(item.References),
		})
	}
	return result
}

func toCookies(items []scan.CookieObservation) []Cookie {
	result := make([]Cookie, 0, len(items))
	for _, item := range items {
		result = append(result, Cookie{
			Sequence: item.Sequence, HopSequence: item.HopSequence, Name: item.Name,
			Domain: item.Domain, Path: item.Path, Secure: item.Secure, HTTPOnly: item.HTTPOnly,
			SameSite: item.SameSite, Partitioned: item.Partitioned, HostOnly: item.HostOnly,
			Prefix: item.Prefix,
		})
	}
	return result
}

func toCertificates(items []certificate.Observation) []Certificate {
	result := make([]Certificate, 0, len(items))
	for _, item := range items {
		result = append(result, Certificate{
			Sequence: item.Sequence, SourceURL: item.SourceURL, Subject: item.Subject,
			Issuer: item.Issuer, SerialNumber: item.SerialNumber,
			NotBefore: timePointer(item.NotBefore), NotAfter: timePointer(item.NotAfter),
			DNSNames: slices.Clone(item.DNSNames), SignatureAlgorithm: item.SignatureAlgorithm,
			PublicKeyAlgorithm: item.PublicKeyAlgorithm, PublicKeyBits: item.PublicKeyBits,
			HostnameVerified: item.HostnameVerified, ChainVerified: item.ChainVerified,
			SelfSigned: item.SelfSigned, VerificationStatus: item.VerificationStatus,
			VerificationErrorCategory: item.VerificationErrorCategory, ObservedAt: item.ObservedAt,
		})
	}
	return result
}

func toScore(item scoring.Result) Score {
	result := Score{ModelVersion: item.ModelVersion, OverallScore: item.OverallScore}
	for _, category := range item.CategoryScores {
		result.CategoryScores = append(result.CategoryScores, CategoryScore(category))
	}
	for _, deduction := range item.Deductions {
		result.Deductions = append(result.Deductions, Deduction{
			RootIssue: deduction.RootIssue, Category: deduction.Category, Points: deduction.Points,
			Severity: deduction.Severity, RuleIDs: slices.Clone(deduction.RuleIDs),
			AffectedURLs: slices.Clone(deduction.AffectedURLs),
		})
	}
	return result
}

func ruleVersions(items []findings.Finding) []RuleVersion {
	seen := make(map[string]struct{})
	result := make([]RuleVersion, 0)
	for _, item := range items {
		key := item.RuleID + "\x00" + item.RuleVersion
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, RuleVersion{RuleID: item.RuleID, Version: item.RuleVersion})
	}
	slices.SortFunc(result, func(left, right RuleVersion) int {
		if comparison := strings.Compare(left.RuleID, right.RuleID); comparison != 0 {
			return comparison
		}
		return strings.Compare(left.Version, right.Version)
	})
	return result
}

func address(value netip.Addr) *string {
	if !value.IsValid() {
		return nil
	}
	text := value.String()
	return &text
}

func timePointer(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}

func cloneMap(input map[string]string) map[string]string {
	result := make(map[string]string, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"formatTime": func(value time.Time) string { return value.UTC().Format(time.RFC3339) },
	"score": func(value *Score) string {
		if value == nil {
			return "Unavailable"
		}
		return fmt.Sprintf("%d/100", value.OverallScore)
	},
	"evidence": func(value map[string]string) string {
		encoded, _ := json.Marshal(value)
		return string(encoded)
	},
}).Parse(htmlTemplate))
