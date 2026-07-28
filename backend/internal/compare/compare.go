// Package compare produces read-only, deterministic comparisons of persisted scans.
package compare

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
)

var (
	ErrInvalid        = errors.New("invalid comparison")
	ErrNotFound       = errors.New("comparison scan not found")
	ErrSameScan       = errors.New("comparison scans are the same")
	ErrTargetMismatch = errors.New("comparison scans have different targets")
	ErrIncomplete     = errors.New("comparison scan is incomplete")
)

// Loader is the deliberately small persisted-data surface used by Service.
type Loader interface {
	GetByPublicID(context.Context, uuid.UUID) (scan.Scan, error)
	ListFindings(context.Context, uuid.UUID) ([]findings.Finding, error)
	ListTransactions(context.Context, uuid.UUID) ([]scan.HTTPTransaction, error)
	GetScoreSnapshot(context.Context, uuid.UUID) (scoring.Result, error)
	ListCookieObservations(context.Context, uuid.UUID) ([]scan.CookieObservation, error)
	ListCertificateObservations(context.Context, uuid.UUID) ([]certificate.Observation, error)
}

var _ Loader = (*scan.Repository)(nil)

type Service struct{ loader Loader }

func NewService(loader Loader) *Service { return &Service{loader: loader} }

type Availability struct {
	Score        bool `json:"score"`
	Cookies      bool `json:"cookies"`
	Headers      bool `json:"headers"`
	Redirects    bool `json:"redirects"`
	Certificates bool `json:"certificates"`
}

type FieldChange struct {
	Field   string `json:"field"`
	Base    any    `json:"base"`
	Current any    `json:"current"`
}

type CategoryScoreDelta struct {
	Category string `json:"category"`
	Base     int    `json:"base"`
	Current  int    `json:"current"`
	Delta    int    `json:"delta"`
}

type ScoreDeduction struct {
	RootIssue    string            `json:"rootIssue"`
	Category     string            `json:"category"`
	Points       int               `json:"points"`
	Severity     findings.Severity `json:"severity"`
	RuleIDs      []string          `json:"ruleIds"`
	AffectedURLs []string          `json:"affectedUrls"`
}

type DeductionChange struct {
	Base    *ScoreDeduction `json:"base"`
	Current *ScoreDeduction `json:"current"`
	Changes []FieldChange   `json:"changes"`
}

type ScoreComparison struct {
	BaseModelVersion    int                  `json:"baseModelVersion"`
	CurrentModelVersion int                  `json:"currentModelVersion"`
	BaseOverall         int                  `json:"baseOverall"`
	CurrentOverall      int                  `json:"currentOverall"`
	OverallDelta        int                  `json:"overallDelta"`
	CategoryDeltas      []CategoryScoreDelta `json:"categoryDeltas"`
	DeductionChanges    []DeductionChange    `json:"deductionChanges"`
}

type FindingSnapshot struct {
	PublicID    string              `json:"publicId"`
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
	CreatedAt   time.Time           `json:"createdAt"`
}

type FindingComparison struct {
	Base    *FindingSnapshot `json:"base"`
	Current *FindingSnapshot `json:"current"`
	Changes []FieldChange    `json:"changes"`
}

type FindingClassifications struct {
	New       []FindingComparison `json:"new"`
	Resolved  []FindingComparison `json:"resolved"`
	Changed   []FindingComparison `json:"changed"`
	Unchanged []FindingComparison `json:"unchanged"`
}

type HeaderSnapshot struct {
	HopSequence int      `json:"hopSequence"`
	RequestURL  string   `json:"requestUrl"`
	Name        string   `json:"name"`
	Values      []string `json:"values"`
}

type HeaderComparison struct {
	Base    *HeaderSnapshot `json:"base"`
	Current *HeaderSnapshot `json:"current"`
	Changes []FieldChange   `json:"changes"`
}

type CookieObservation struct {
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

type CookieComparison struct {
	Base    *CookieObservation `json:"base"`
	Current *CookieObservation `json:"current"`
	Changes []FieldChange      `json:"changes"`
}

type RedirectSnapshot struct {
	Sequence       int     `json:"sequence"`
	RequestURL     string  `json:"requestUrl"`
	ResponseStatus int     `json:"responseStatus"`
	Location       *string `json:"location"`
	CrossHost      bool    `json:"crossHost"`
	HTTPSDowngrade bool    `json:"httpsDowngrade"`
}

type RedirectComparison struct {
	Base    *RedirectSnapshot `json:"base"`
	Current *RedirectSnapshot `json:"current"`
	Changes []FieldChange     `json:"changes"`
}

type CertificateObservation struct {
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

type CertificateComparison struct {
	Base    *CertificateObservation `json:"base"`
	Current *CertificateObservation `json:"current"`
	Changes []FieldChange           `json:"changes"`
}

type Response struct {
	TargetPublicID string                  `json:"targetPublicId"`
	BaseScanID     string                  `json:"baseScanId"`
	CurrentScanID  string                  `json:"currentScanId"`
	Availability   Availability            `json:"availability"`
	Score          *ScoreComparison        `json:"score"`
	Findings       FindingClassifications  `json:"findings"`
	Headers        []HeaderComparison      `json:"headers"`
	Cookies        []CookieComparison      `json:"cookies"`
	Redirects      []RedirectComparison    `json:"redirects"`
	Certificates   []CertificateComparison `json:"certificates"`
}

type loaded struct {
	scan         scan.Scan
	findings     []findings.Finding
	transactions []scan.HTTPTransaction
	score        scoring.Result
	scoreOK      bool
	cookies      []scan.CookieObservation
	certificates []certificate.Observation
}

func (service *Service) Compare(ctx context.Context, baseID, currentID uuid.UUID) (Response, error) {
	if service == nil || service.loader == nil || baseID == uuid.Nil || currentID == uuid.Nil {
		return Response{}, ErrInvalid
	}
	if baseID == currentID {
		return Response{}, ErrSameScan
	}
	baseScan, err := service.getScan(ctx, baseID)
	if err != nil {
		return Response{}, err
	}
	currentScan, err := service.getScan(ctx, currentID)
	if err != nil {
		return Response{}, err
	}
	if baseScan.TargetPublicID != currentScan.TargetPublicID {
		return Response{}, ErrTargetMismatch
	}
	if baseScan.Status != scan.StatusCompleted || currentScan.Status != scan.StatusCompleted {
		return Response{}, ErrIncomplete
	}
	base, err := service.load(ctx, baseScan)
	if err != nil {
		return Response{}, err
	}
	current, err := service.load(ctx, currentScan)
	if err != nil {
		return Response{}, err
	}

	result := Response{
		TargetPublicID: baseScan.TargetPublicID.String(), BaseScanID: baseID.String(), CurrentScanID: currentID.String(),
		Availability: Availability{Headers: true, Redirects: true, Certificates: true},
		Findings:     compareFindings(base.findings, current.findings),
		Headers:      compareHeaders(base.transactions, current.transactions),
		Redirects:    compareRedirects(base.scan, current.scan, base.transactions, current.transactions),
		Certificates: compareCertificates(base.certificates, current.certificates),
	}
	if base.scoreOK && current.scoreOK {
		result.Availability.Score = true
		result.Score = compareScores(base.score, current.score)
		result.Availability.Cookies = true
		result.Cookies = compareCookies(base.cookies, current.cookies)
	}
	return result, nil
}

func (service *Service) getScan(ctx context.Context, id uuid.UUID) (scan.Scan, error) {
	item, err := service.loader.GetByPublicID(ctx, id)
	if errors.Is(err, scan.ErrNotFound) {
		return scan.Scan{}, ErrNotFound
	}
	if errors.Is(err, scan.ErrInvalid) {
		return scan.Scan{}, ErrInvalid
	}
	if err != nil {
		return scan.Scan{}, fmt.Errorf("load comparison scan: %w", err)
	}
	return item, nil
}

func (service *Service) load(ctx context.Context, item scan.Scan) (loaded, error) {
	result := loaded{scan: item}
	var err error
	if result.findings, err = service.loader.ListFindings(ctx, item.PublicID); err != nil {
		return loaded{}, comparisonLoadError("findings", err)
	}
	if result.transactions, err = service.loader.ListTransactions(ctx, item.PublicID); err != nil {
		return loaded{}, comparisonLoadError("transactions", err)
	}
	result.score, err = service.loader.GetScoreSnapshot(ctx, item.PublicID)
	if err == nil {
		result.scoreOK = true
	} else if !errors.Is(err, scan.ErrScoreUnavailable) {
		return loaded{}, comparisonLoadError("score", err)
	}
	if result.cookies, err = service.loader.ListCookieObservations(ctx, item.PublicID); err != nil {
		return loaded{}, comparisonLoadError("cookies", err)
	}
	if result.certificates, err = service.loader.ListCertificateObservations(ctx, item.PublicID); err != nil {
		return loaded{}, comparisonLoadError("certificates", err)
	}
	return result, nil
}

func comparisonLoadError(dimension string, err error) error {
	if errors.Is(err, scan.ErrNotFound) {
		return ErrNotFound
	}
	if errors.Is(err, scan.ErrInvalid) {
		return ErrInvalid
	}
	return fmt.Errorf("load comparison %s: %w", dimension, err)
}

func compareFindings(base, current []findings.Finding) FindingClassifications {
	result := FindingClassifications{
		New: []FindingComparison{}, Resolved: []FindingComparison{},
		Changed: []FindingComparison{}, Unchanged: []FindingComparison{},
	}
	baseGroups, currentGroups := findingGroups(base), findingGroups(current)
	keys := unionKeys(baseGroups, currentGroups)
	for _, key := range keys {
		left, right := baseGroups[key], currentGroups[key]
		slices.SortFunc(left, compareFindingCanonical)
		slices.SortFunc(right, compareFindingCanonical)
		common := min(len(left), len(right))
		for index := 0; index < common; index++ {
			baseSnapshot, currentSnapshot := findingSnapshot(left[index]), findingSnapshot(right[index])
			changes := findingChanges(left[index], right[index])
			item := FindingComparison{Base: &baseSnapshot, Current: &currentSnapshot, Changes: changes}
			if len(changes) == 0 {
				result.Unchanged = append(result.Unchanged, item)
			} else {
				result.Changed = append(result.Changed, item)
			}
		}
		for _, finding := range left[common:] {
			snapshot := findingSnapshot(finding)
			result.Resolved = append(result.Resolved, FindingComparison{Base: &snapshot, Changes: []FieldChange{}})
		}
		for _, finding := range right[common:] {
			snapshot := findingSnapshot(finding)
			result.New = append(result.New, FindingComparison{Current: &snapshot, Changes: []FieldChange{}})
		}
	}
	return result
}

func findingGroups(input []findings.Finding) map[string][]findings.Finding {
	result := make(map[string][]findings.Finding)
	for _, item := range input {
		key := findingIdentity(item)
		result[key] = append(result[key], item)
	}
	return result
}

func findingIdentity(item findings.Finding) string {
	base := item.RuleID + "\x00" + item.AffectedURL
	var required []string
	switch {
	case item.RuleID == "cookie.conflicting_scope":
		required = []string{"name", "source_url"}
	case strings.HasPrefix(item.RuleID, "cookie."):
		required = []string{"name", "source_url", "domain_scope", "path_scope"}
	case strings.HasPrefix(item.RuleID, "tls."):
		required = []string{"sequence"}
	case strings.HasPrefix(item.RuleID, "cors."):
		required = []string{"probe_method"}
	case item.RuleID == "transport.https_downgrade":
		required = []string{"sequence"}
	case strings.HasPrefix(item.RuleID, "csp.") &&
		(strings.Contains(item.RuleID, "source") || item.RuleID == "csp.unsafe_inline" ||
			item.RuleID == "csp.unsafe_eval" || item.RuleID == "csp.duplicate_directive" ||
			item.RuleID == "csp.invalid_syntax"):
		required = []string{"policy_kind", "header_index", "directive_index"}
		if item.RuleID == "csp.duplicate_directive" || item.RuleID == "csp.invalid_syntax" {
			required = append(required, "diagnostic")
		} else {
			required = append(required, "directive", "source")
		}
	}
	if len(required) == 0 {
		return base
	}
	parts := []string{base}
	for _, key := range required {
		value, ok := item.Evidence[key]
		if !ok || value == "" {
			return base + "\x00sequence=" + strconv.Itoa(item.Sequence)
		}
		parts = append(parts, key+"="+value)
	}
	return strings.Join(parts, "\x00")
}

func compareFindingCanonical(left, right findings.Finding) int {
	return strings.Compare(findingCanonical(left), findingCanonical(right))
}

func findingCanonical(item findings.Finding) string {
	keys := make([]string, 0, len(item.Evidence))
	for key := range item.Evidence {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	parts := []string{item.RuleVersion, item.Title, item.Category, string(item.Severity), string(item.Confidence)}
	for _, key := range keys {
		parts = append(parts, key+"="+item.Evidence[key])
	}
	references := append([]string(nil), item.References...)
	if references == nil {
		references = []string{}
	}
	slices.Sort(references)
	parts = append(parts, item.Explanation, item.Impact, item.Remediation, strings.Join(references, "\x01"))
	return strings.Join(parts, "\x00")
}

func findingSnapshot(item findings.Finding) FindingSnapshot {
	evidence := make(map[string]string, len(item.Evidence))
	for key, value := range item.Evidence {
		evidence[key] = value
	}
	references := append([]string(nil), item.References...)
	slices.Sort(references)
	return FindingSnapshot{
		PublicID: item.PublicID.String(), Sequence: item.Sequence, RuleID: item.RuleID, RuleVersion: item.RuleVersion,
		Title: item.Title, Category: item.Category, Severity: item.Severity, Confidence: item.Confidence,
		AffectedURL: item.AffectedURL, Evidence: evidence, Explanation: item.Explanation, Impact: item.Impact,
		Remediation: item.Remediation, References: references, CreatedAt: item.CreatedAt,
	}
}

func findingChanges(base, current findings.Finding) []FieldChange {
	changes := []FieldChange{}
	addChange(&changes, "ruleVersion", base.RuleVersion, current.RuleVersion)
	addChange(&changes, "title", base.Title, current.Title)
	addChange(&changes, "category", base.Category, current.Category)
	addChange(&changes, "severity", base.Severity, current.Severity)
	addChange(&changes, "confidence", base.Confidence, current.Confidence)
	addChange(&changes, "affectedUrl", base.AffectedURL, current.AffectedURL)
	addChange(&changes, "evidence", canonicalEvidence(base.Evidence), canonicalEvidence(current.Evidence))
	addChange(&changes, "explanation", base.Explanation, current.Explanation)
	addChange(&changes, "impact", base.Impact, current.Impact)
	addChange(&changes, "remediation", base.Remediation, current.Remediation)
	leftReferences, rightReferences := append([]string(nil), base.References...), append([]string(nil), current.References...)
	slices.Sort(leftReferences)
	slices.Sort(rightReferences)
	addChange(&changes, "references", leftReferences, rightReferences)
	return changes
}

func canonicalEvidence(input map[string]string) map[string]string {
	result := make(map[string]string, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}

func compareHeaders(base, current []scan.HTTPTransaction) []HeaderComparison {
	left, right := headerMap(base), headerMap(current)
	keys := unionKeys(left, right)
	result := make([]HeaderComparison, 0, len(keys))
	for _, key := range keys {
		baseItem, baseOK := left[key]
		currentItem, currentOK := right[key]
		item := HeaderComparison{Changes: []FieldChange{}}
		if baseOK {
			copy := baseItem
			item.Base = &copy
		}
		if currentOK {
			copy := currentItem
			item.Current = &copy
		}
		if baseOK && currentOK {
			addChange(&item.Changes, "requestUrl", baseItem.RequestURL, currentItem.RequestURL)
			addChange(&item.Changes, "values", baseItem.Values, currentItem.Values)
		}
		result = append(result, item)
	}
	return result
}

func headerMap(transactions []scan.HTTPTransaction) map[string]HeaderSnapshot {
	result := make(map[string]HeaderSnapshot)
	for _, transaction := range transactions {
		names := make([]string, 0, len(transaction.ResponseHeaders))
		for name := range transaction.ResponseHeaders {
			names = append(names, name)
		}
		slices.SortFunc(names, func(a, b string) int {
			if compared := strings.Compare(strings.ToLower(a), strings.ToLower(b)); compared != 0 {
				return compared
			}
			return strings.Compare(a, b)
		})
		for _, name := range names {
			canonical := strings.ToLower(name)
			values := append([]string(nil), transaction.ResponseHeaders[name]...)
			if values == nil {
				values = []string{}
			}
			if canonical == "set-cookie" {
				for index := range values {
					values[index] = "[REDACTED]"
				}
			}
			key := fmt.Sprintf("%08d\x00%s", transaction.Sequence, canonical)
			snapshot, exists := result[key]
			if !exists {
				snapshot = HeaderSnapshot{
					HopSequence: transaction.Sequence, RequestURL: transaction.RequestURL, Name: canonical,
				}
			}
			snapshot.Values = append(snapshot.Values, values...)
			result[key] = snapshot
		}
	}
	return result
}

func compareCookies(base, current []scan.CookieObservation) []CookieComparison {
	left, right := cookieMap(base), cookieMap(current)
	keys := unionKeys(left, right)
	result := make([]CookieComparison, 0, len(keys))
	for _, key := range keys {
		baseItem, baseOK := left[key]
		currentItem, currentOK := right[key]
		item := CookieComparison{Changes: []FieldChange{}}
		if baseOK {
			copy := cookieSnapshot(baseItem)
			item.Base = &copy
		}
		if currentOK {
			copy := cookieSnapshot(currentItem)
			item.Current = &copy
		}
		if baseOK && currentOK {
			addChange(&item.Changes, "secure", baseItem.Secure, currentItem.Secure)
			addChange(&item.Changes, "httpOnly", baseItem.HTTPOnly, currentItem.HTTPOnly)
			addChange(&item.Changes, "sameSite", baseItem.SameSite, currentItem.SameSite)
			addChange(&item.Changes, "partitioned", baseItem.Partitioned, currentItem.Partitioned)
			addChange(&item.Changes, "prefix", baseItem.Prefix, currentItem.Prefix)
		}
		result = append(result, item)
	}
	return result
}

func cookieMap(input []scan.CookieObservation) map[string]scan.CookieObservation {
	result := make(map[string]scan.CookieObservation)
	items := append([]scan.CookieObservation(nil), input...)
	slices.SortFunc(items, func(left, right scan.CookieObservation) int {
		return left.Sequence - right.Sequence
	})
	counts := make(map[string]int)
	for _, item := range items {
		identity := fmt.Sprintf("%08d\x00%s\x00%s\x00%s\x00%t", item.HopSequence, item.Name, item.Domain, item.Path, item.HostOnly)
		key := fmt.Sprintf("%s\x00%08d", identity, counts[identity])
		counts[identity]++
		result[key] = item
	}
	return result
}

func cookieSnapshot(item scan.CookieObservation) CookieObservation {
	return CookieObservation{
		Sequence: item.Sequence, HopSequence: item.HopSequence, Name: item.Name, Domain: item.Domain,
		Path: item.Path, Secure: item.Secure, HTTPOnly: item.HTTPOnly, SameSite: item.SameSite,
		Partitioned: item.Partitioned, HostOnly: item.HostOnly, Prefix: item.Prefix,
	}
}

func compareRedirects(baseScan, currentScan scan.Scan, base, current []scan.HTTPTransaction) []RedirectComparison {
	left, right := transactionMap(base), transactionMap(current)
	keys := unionKeys(left, right)
	result := make([]RedirectComparison, 0, max(1, len(keys)))
	for _, key := range keys {
		baseItem, baseOK := left[key]
		currentItem, currentOK := right[key]
		item := RedirectComparison{Changes: []FieldChange{}}
		if baseOK {
			copy := redirectSnapshot(baseItem)
			item.Base = &copy
		}
		if currentOK {
			copy := redirectSnapshot(currentItem)
			item.Current = &copy
		}
		if baseOK && currentOK {
			addChange(&item.Changes, "requestUrl", baseItem.RequestURL, currentItem.RequestURL)
			addChange(&item.Changes, "resolvedIp", addressString(baseItem), addressString(currentItem))
			addChange(&item.Changes, "responseStatus", baseItem.ResponseStatus, currentItem.ResponseStatus)
			addChange(&item.Changes, "location", nullableString(baseItem.RedirectLocation), nullableString(currentItem.RedirectLocation))
			addChange(&item.Changes, "method", baseItem.Method, currentItem.Method)
			addChange(&item.Changes, "durationMs", baseItem.Duration.Milliseconds(), currentItem.Duration.Milliseconds())
			addChange(&item.Changes, "tlsUsed", baseItem.TLSUsed, currentItem.TLSUsed)
			addChange(&item.Changes, "crossHost", baseItem.CrossHost, currentItem.CrossHost)
			addChange(&item.Changes, "httpsDowngrade", baseItem.HTTPSDowngrade, currentItem.HTTPSDowngrade)
		}
		result = append(result, item)
	}
	summary := []FieldChange{}
	addChange(&summary, "finalUrl", baseScan.FinalURL, currentScan.FinalURL)
	addChange(&summary, "finalHttpStatus", baseScan.FinalHTTPStatus, currentScan.FinalHTTPStatus)
	addChange(&summary, "hopCount", len(base), len(current))
	if len(summary) > 0 {
		if len(result) == 0 {
			result = append(result, RedirectComparison{Changes: summary})
		} else {
			result[0].Changes = append(summary, result[0].Changes...)
		}
	}
	return result
}

func transactionMap(input []scan.HTTPTransaction) map[string]scan.HTTPTransaction {
	result := make(map[string]scan.HTTPTransaction, len(input))
	for _, item := range input {
		result[fmt.Sprintf("%08d", item.Sequence)] = item
	}
	return result
}

func redirectSnapshot(item scan.HTTPTransaction) RedirectSnapshot {
	return RedirectSnapshot{
		Sequence: item.Sequence, RequestURL: item.RequestURL, ResponseStatus: item.ResponseStatus,
		Location: nullableString(item.RedirectLocation), CrossHost: item.CrossHost, HTTPSDowngrade: item.HTTPSDowngrade,
	}
}

func addressString(item scan.HTTPTransaction) *string {
	if !item.ResolvedIP.IsValid() {
		return nil
	}
	value := item.ResolvedIP.String()
	return &value
}

func nullableString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func compareCertificates(base, current []certificate.Observation) []CertificateComparison {
	left, right := certificateMap(base), certificateMap(current)
	keys := unionKeys(left, right)
	result := make([]CertificateComparison, 0, len(keys))
	for _, key := range keys {
		baseItem, baseOK := left[key]
		currentItem, currentOK := right[key]
		item := CertificateComparison{Changes: []FieldChange{}}
		if baseOK {
			copy := certificateSnapshot(baseItem)
			item.Base = &copy
		}
		if currentOK {
			copy := certificateSnapshot(currentItem)
			item.Current = &copy
		}
		if baseOK && currentOK {
			leftSnapshot, rightSnapshot := certificateSnapshot(baseItem), certificateSnapshot(currentItem)
			certificateChanges(&item.Changes, leftSnapshot, rightSnapshot)
		}
		result = append(result, item)
	}
	return result
}

func certificateMap(input []certificate.Observation) map[string]certificate.Observation {
	result := make(map[string]certificate.Observation, len(input))
	for _, item := range input {
		result[fmt.Sprintf("%08d", item.Sequence)] = item
	}
	return result
}

func certificateSnapshot(item certificate.Observation) CertificateObservation {
	var notBefore, notAfter *time.Time
	if !item.NotBefore.IsZero() {
		value := item.NotBefore
		notBefore = &value
	}
	if !item.NotAfter.IsZero() {
		value := item.NotAfter
		notAfter = &value
	}
	names := append([]string(nil), item.DNSNames...)
	if names == nil {
		names = []string{}
	}
	return CertificateObservation{
		Sequence: item.Sequence, SourceURL: item.SourceURL, Subject: item.Subject, Issuer: item.Issuer,
		SerialNumber: item.SerialNumber, NotBefore: notBefore, NotAfter: notAfter, DNSNames: names,
		SignatureAlgorithm: item.SignatureAlgorithm, PublicKeyAlgorithm: item.PublicKeyAlgorithm,
		PublicKeyBits: item.PublicKeyBits, HostnameVerified: item.HostnameVerified, ChainVerified: item.ChainVerified,
		SelfSigned: item.SelfSigned, VerificationStatus: item.VerificationStatus,
		VerificationErrorCategory: item.VerificationErrorCategory, ObservedAt: item.ObservedAt,
	}
}

func certificateChanges(changes *[]FieldChange, base, current CertificateObservation) {
	addChange(changes, "sourceUrl", base.SourceURL, current.SourceURL)
	addChange(changes, "subject", base.Subject, current.Subject)
	addChange(changes, "issuer", base.Issuer, current.Issuer)
	addChange(changes, "serialNumber", base.SerialNumber, current.SerialNumber)
	addChange(changes, "notBefore", base.NotBefore, current.NotBefore)
	addChange(changes, "notAfter", base.NotAfter, current.NotAfter)
	addChange(changes, "dnsNames", base.DNSNames, current.DNSNames)
	addChange(changes, "signatureAlgorithm", base.SignatureAlgorithm, current.SignatureAlgorithm)
	addChange(changes, "publicKeyAlgorithm", base.PublicKeyAlgorithm, current.PublicKeyAlgorithm)
	addChange(changes, "publicKeyBits", base.PublicKeyBits, current.PublicKeyBits)
	addChange(changes, "hostnameVerified", base.HostnameVerified, current.HostnameVerified)
	addChange(changes, "chainVerified", base.ChainVerified, current.ChainVerified)
	addChange(changes, "selfSigned", base.SelfSigned, current.SelfSigned)
	addChange(changes, "verificationStatus", base.VerificationStatus, current.VerificationStatus)
	addChange(changes, "verificationErrorCategory", base.VerificationErrorCategory, current.VerificationErrorCategory)
	addChange(changes, "observedAt", base.ObservedAt, current.ObservedAt)
}

func compareScores(base, current scoring.Result) *ScoreComparison {
	result := &ScoreComparison{
		BaseModelVersion: base.ModelVersion, CurrentModelVersion: current.ModelVersion,
		BaseOverall: base.OverallScore, CurrentOverall: current.OverallScore,
		OverallDelta:   current.OverallScore - base.OverallScore,
		CategoryDeltas: []CategoryScoreDelta{}, DeductionChanges: []DeductionChange{},
	}
	baseCategories, currentCategories := make(map[string]int), make(map[string]int)
	for _, item := range base.CategoryScores {
		baseCategories[string(item.Category)] = item.Score
	}
	for _, item := range current.CategoryScores {
		currentCategories[string(item.Category)] = item.Score
	}
	for _, category := range unionKeys(baseCategories, currentCategories) {
		left, right := baseCategories[category], currentCategories[category]
		result.CategoryDeltas = append(result.CategoryDeltas, CategoryScoreDelta{
			Category: category, Base: left, Current: right, Delta: right - left,
		})
	}
	baseDeductions, currentDeductions := deductionMap(base.Deductions), deductionMap(current.Deductions)
	for _, root := range unionKeys(baseDeductions, currentDeductions) {
		left, leftOK := baseDeductions[root]
		right, rightOK := currentDeductions[root]
		item := DeductionChange{Changes: []FieldChange{}}
		if leftOK {
			copy := scoreDeduction(left)
			item.Base = &copy
		}
		if rightOK {
			copy := scoreDeduction(right)
			item.Current = &copy
		}
		if leftOK && rightOK {
			addChange(&item.Changes, "category", left.Category, right.Category)
			addChange(&item.Changes, "points", left.Points, right.Points)
			addChange(&item.Changes, "severity", left.Severity, right.Severity)
			leftRules, rightRules := sortedCopy(left.RuleIDs), sortedCopy(right.RuleIDs)
			leftURLs, rightURLs := sortedCopy(left.AffectedURLs), sortedCopy(right.AffectedURLs)
			addChange(&item.Changes, "ruleIds", leftRules, rightRules)
			addChange(&item.Changes, "affectedUrls", leftURLs, rightURLs)
		}
		if !leftOK || !rightOK || len(item.Changes) > 0 {
			result.DeductionChanges = append(result.DeductionChanges, item)
		}
	}
	return result
}

func deductionMap(input []scoring.Deduction) map[string]scoring.Deduction {
	result := make(map[string]scoring.Deduction, len(input))
	for _, item := range input {
		result[item.RootIssue] = item
	}
	return result
}

func scoreDeduction(item scoring.Deduction) ScoreDeduction {
	return ScoreDeduction{
		RootIssue: item.RootIssue, Category: string(item.Category), Points: item.Points, Severity: item.Severity,
		RuleIDs: sortedCopy(item.RuleIDs), AffectedURLs: sortedCopy(item.AffectedURLs),
	}
}

func sortedCopy(input []string) []string {
	result := append([]string(nil), input...)
	if result == nil {
		result = []string{}
	}
	slices.Sort(result)
	return result
}

func addChange(changes *[]FieldChange, field string, base, current any) {
	if !reflect.DeepEqual(base, current) {
		*changes = append(*changes, FieldChange{Field: field, Base: base, Current: current})
	}
}

func unionKeys[V any](left, right map[string]V) []string {
	set := make(map[string]struct{}, len(left)+len(right))
	for key := range left {
		set[key] = struct{}{}
	}
	for key := range right {
		set[key] = struct{}{}
	}
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
