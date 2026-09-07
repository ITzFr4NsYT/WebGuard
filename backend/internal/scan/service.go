package scan

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/cookie"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/rules"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/cors"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scanner/redirects"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

const persistenceTimeout = 5 * time.Second

type targetStore interface {
	GetByPublicID(context.Context, uuid.UUID) (target.Target, error)
}

type scanStore interface {
	Create(context.Context, target.Target) (Scan, error)
	Finish(context.Context, int64, Outcome) error
	GetByPublicID(context.Context, uuid.UUID) (Scan, error)
}

type redirectFollower interface {
	Follow(context.Context, string, string) (redirects.Chain, error)
}

type ruleExecutor interface {
	Execute(context.Context, rules.EvaluationContext) ([]findings.Finding, error)
}

type corsProber interface {
	Probe(context.Context, string) (cors.Observation, error)
}

type Service struct {
	targets  targetStore
	scans    scanStore
	follower redirectFollower
	cors     corsProber
	rules    ruleExecutor
	timeout  time.Duration
	slots    chan struct{}
}

func NewService(
	targets targetStore,
	scans scanStore,
	follower redirectFollower,
	corsProber corsProber,
	ruleEngine ruleExecutor,
	timeout time.Duration,
	maxConcurrent int,
) (*Service, error) {
	if targets == nil || scans == nil || follower == nil || corsProber == nil ||
		ruleEngine == nil || timeout <= 0 || maxConcurrent <= 0 {
		return nil, ErrInvalid
	}
	return &Service{
		targets:  targets,
		scans:    scans,
		follower: follower,
		cors:     corsProber,
		rules:    ruleEngine,
		timeout:  timeout,
		slots:    make(chan struct{}, maxConcurrent),
	}, nil
}

func (service *Service) Run(ctx context.Context, targetPublicID uuid.UUID) (Scan, error) {
	if ctx == nil || targetPublicID == uuid.Nil {
		return Scan{}, ErrInvalid
	}
	if ctx.Err() != nil {
		return Scan{}, ErrUnavailable
	}
	select {
	case service.slots <- struct{}{}:
		defer func() { <-service.slots }()
	case <-ctx.Done():
		return Scan{}, ErrUnavailable
	}

	item, err := service.targets.GetByPublicID(ctx, targetPublicID)
	if err != nil {
		return Scan{}, err
	}
	if !item.AuthorisationConfirmed {
		return Scan{}, ErrNotAuthorised
	}
	storedTarget := item
	storedTarget.NormalisedURL = minimiseURL(item.NormalisedURL)
	created, err := service.scans.Create(ctx, storedTarget)
	if err != nil {
		return Scan{}, err
	}

	scanContext, cancel := context.WithTimeout(ctx, service.timeout)
	chain, scanErr := safelyFollow(service.follower, scanContext, item.NormalisedURL)
	corsObservation := cors.Observation{Availability: cors.AvailabilityUnavailable}
	if scanErr == nil {
		corsObservation, _ = safelyProbe(service.cors, scanContext, chain.FinalURL)
	}
	contextErr := scanContext.Err()
	cancel()

	outcome := outcomeFrom(chain, scanErr, contextErr)
	ruleContext := evaluationContext(storedTarget.NormalisedURL, outcome, chain, corsObservation)
	evaluationCtx, cancelEvaluation := context.WithTimeout(context.WithoutCancel(ctx), persistenceTimeout)
	ruleFindings, ruleErr := service.rules.Execute(evaluationCtx, ruleContext)
	cancelEvaluation()
	if ruleErr != nil {
		outcome.Status = StatusFailed
		outcome.ErrorCode = "RULE_EVALUATION_FAILED"
		outcome.ErrorMessage = "Scan analysis could not be completed safely"
		outcome.Findings = []findings.Finding{}
	} else {
		outcome.Findings = ruleFindings
		if outcome.Status == StatusCompleted {
			outcome.Cookies = cookieObservations(chain)
			score := scoring.Calculate(ruleFindings)
			outcome.Score = &score
		}
	}
	persistContext, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), persistenceTimeout)
	defer cancelPersist()
	if err := service.scans.Finish(persistContext, created.ID, outcome); err != nil {
		return Scan{}, fmt.Errorf("persist scan outcome: %w", err)
	}
	result, err := service.scans.GetByPublicID(persistContext, created.PublicID)
	if err != nil {
		return Scan{}, fmt.Errorf("retrieve completed scan: %w", err)
	}
	return result, nil
}

func evaluationContext(
	initialURL string,
	outcome Outcome,
	chain redirects.Chain,
	corsObservation cors.Observation,
) rules.EvaluationContext {
	result := rules.EvaluationContext{
		InitialURL:              minimiseURL(initialURL),
		FinalURL:                minimiseURL(outcome.FinalURL),
		Transactions:            make([]rules.Transaction, 0, len(outcome.Transactions)),
		CertificateObservations: certificate.CloneObservations(outcome.Certificates),
		CORS:                    cors.CloneObservation(corsObservation),
	}
	for index, transaction := range outcome.Transactions {
		headers := make(map[string][]string, len(transaction.ResponseHeaders))
		for name, values := range transaction.ResponseHeaders {
			headers[name] = append([]string(nil), values...)
		}
		ruleTransaction := rules.Transaction{
			Sequence: transaction.Sequence, RequestURL: transaction.RequestURL, Method: transaction.Method,
			ResolvedIP: transaction.ResolvedIP, ResponseStatus: transaction.ResponseStatus,
			ResponseHeaders: headers, ResponseTimestamp: transaction.ResponseTimestamp,
			RedirectLocation: transaction.RedirectLocation, Duration: transaction.Duration,
			TLSUsed: transaction.TLSUsed, CrossHost: transaction.CrossHost,
			HTTPSDowngrade: transaction.HTTPSDowngrade,
		}
		if index < len(chain.Hops) {
			ruleTransaction.Cookies = cookie.CloneObservations(chain.Hops[index].Cookies)
		}
		result.Transactions = append(result.Transactions, ruleTransaction)
	}
	return result
}

func safelyFollow(follower redirectFollower, ctx context.Context, rawURL string) (
	chain redirects.Chain,
	err error,
) {
	defer func() {
		if recover() != nil {
			err = errors.New("scanner recovered from an unexpected failure")
		}
	}()
	return follower.Follow(ctx, "GET", rawURL)
}

func safelyProbe(prober corsProber, ctx context.Context, finalURL string) (
	observation cors.Observation,
	err error,
) {
	defer func() {
		if recover() != nil {
			observation = cors.Observation{Availability: cors.AvailabilityUnavailable}
			err = cors.ErrProbeFailed
		}
	}()
	return prober.Probe(ctx, finalURL)
}

func outcomeFrom(chain redirects.Chain, scanErr, contextErr error) Outcome {
	outcome := Outcome{
		Status:       StatusCompleted,
		FinalURL:     minimiseURL(chain.FinalURL),
		Transactions: make([]HTTPTransaction, 0, len(chain.Hops)),
		Certificates: certificate.CloneObservations(chain.CertificateObservations),
	}
	for _, hop := range chain.Hops {
		responseTime := hop.ResponseTime
		if responseTime.IsZero() {
			responseTime = time.Now().UTC()
		}
		outcome.Transactions = append(outcome.Transactions, HTTPTransaction{
			Sequence:          hop.Sequence,
			RequestURL:        minimiseURL(hop.RequestURL),
			Method:            hop.Method,
			ResolvedIP:        hop.ResolvedIP,
			ResponseStatus:    hop.StatusCode,
			ResponseHeaders:   limitHeaders(hop.Headers),
			ResponseTimestamp: responseTime,
			RedirectLocation:  minimiseURL(hop.RedirectLocation),
			Duration:          hop.Duration,
			TLSUsed:           hop.TLSUsed,
			CrossHost:         hop.CrossHost,
			HTTPSDowngrade:    hop.HTTPSDowngrade,
		})
		outcome.FinalHTTPStatus = hop.StatusCode
		outcome.ResolvedIP = hop.ResolvedIP
	}
	if scanErr == nil {
		return outcome
	}

	outcome.Status = StatusFailed
	outcome.ErrorCode = "SCAN_FAILED"
	outcome.ErrorMessage = "Scan could not be completed safely"
	if errors.Is(contextErr, context.Canceled) {
		outcome.Status = StatusCancelled
		outcome.ErrorCode = "SCAN_CANCELLED"
		outcome.ErrorMessage = "Scan was cancelled"
	} else if errors.Is(contextErr, context.DeadlineExceeded) {
		outcome.ErrorCode = "SCAN_DEADLINE_EXCEEDED"
		outcome.ErrorMessage = "Scan exceeded its deadline"
	} else {
		var redirectErr *redirects.RedirectError
		if errors.As(scanErr, &redirectErr) {
			outcome.ErrorCode = truncate(string(redirectErr.Code), 64)
			outcome.ErrorMessage = truncate(redirectErr.Error(), 256)
		}
	}
	return outcome
}

func cookieObservations(chain redirects.Chain) []CookieObservation {
	result := make([]CookieObservation, 0)
	for _, hop := range chain.Hops {
		for _, observed := range hop.Cookies {
			if observed.Name == "" || observed.Malformed || len(result) >= MaxCookieObservations {
				continue
			}
			prefix := ""
			if strings.HasPrefix(observed.Name, "__Host-") {
				prefix = "__Host-"
			} else if strings.HasPrefix(observed.Name, "__Secure-") {
				prefix = "__Secure-"
			}
			sameSite := ""
			if observed.SameSitePresent {
				sameSite = observed.SameSite
			}
			domain := ""
			if observed.DomainPresent {
				domain = observed.Domain
			}
			path := ""
			if observed.PathPresent {
				path = observed.Path
			}
			result = append(result, CookieObservation{
				Sequence: len(result), HopSequence: hop.Sequence, Name: observed.Name,
				Domain: domain, Path: path, Secure: observed.Secure, HTTPOnly: observed.HTTPOnly,
				SameSite: sameSite, Partitioned: observed.Partitioned,
				HostOnly: !observed.DomainPresent, Prefix: prefix,
			})
		}
		if len(result) >= MaxCookieObservations {
			break
		}
	}
	return result
}

func limitHeaders(headers map[string][]string) map[string][]string {
	result := make(map[string][]string, len(headers))
	for name, values := range headers {
		safeName := truncate(strings.Map(stripControl, name), 256)
		if safeName == "" {
			continue
		}
		for _, value := range values {
			safeValue := truncate(strings.Map(stripControl, value), 4096)
			if sensitiveHeader(safeName) {
				safeValue = "[REDACTED]"
			}
			if strings.EqualFold(safeName, "Location") {
				safeValue = minimiseURL(safeValue)
			}
			result[safeName] = append(result[safeName], safeValue)
		}
	}
	return result
}

func sensitiveHeader(name string) bool {
	return strings.EqualFold(name, "Authorization") ||
		strings.EqualFold(name, "Proxy-Authorization") ||
		strings.EqualFold(name, "Cookie") ||
		strings.EqualFold(name, "Set-Cookie")
}

func stripControl(character rune) rune {
	if character < 0x20 || character == 0x7f {
		return -1
	}
	return character
}

func truncate(value string, maximum int) string {
	runes := []rune(value)
	if len(runes) <= maximum {
		return value
	}
	return string(runes[:maximum])
}

func minimiseURL(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return truncate(value, 2048)
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return truncate(parsed.String(), 2048)
}
