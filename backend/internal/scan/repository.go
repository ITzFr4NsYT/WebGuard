package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scoring"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

type Repository struct {
	pool            *pgxpool.Pool
	requireIdentity bool
}

func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

func NewAuthenticatedRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool, requireIdentity: true}
}

func (repository *Repository) Create(ctx context.Context, item target.Target) (Scan, error) {
	if item.ID <= 0 || item.PublicID == uuid.Nil || item.NormalisedURL == "" || !item.AuthorisationConfirmed {
		return Scan{}, ErrInvalid
	}
	organisationID, ownerUserID := item.OrganisationID, item.OwnerUserID
	if user, ok := auth.UserFromContext(ctx); ok {
		organisationID = user.OrganisationID
		ownerUserID = user.ID
	} else if repository.requireIdentity {
		return Scan{}, auth.ErrForbidden
	} else if organisationID == uuid.Nil || ownerUserID == uuid.Nil {
		organisationID = uuid.MustParse(auth.LegacyOrganisationID)
		ownerUserID = uuid.MustParse(auth.LegacyAdminUserID)
	}
	const query = `
		INSERT INTO scans (
			target_id, status, initial_url, scanner_version, organisation_id, owner_user_id
		)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, public_id::text, status, initial_url, scanner_version,
			organisation_id, owner_user_id, started_at, created_at`
	var (
		result       Scan
		publicIDText string
	)
	err := repository.pool.QueryRow(
		ctx, query, item.ID, StatusRunning, item.NormalisedURL, ScannerVersion,
		organisationID, ownerUserID,
	).Scan(
		&result.ID,
		&publicIDText,
		&result.Status,
		&result.InitialURL,
		&result.ScannerVersion,
		&result.OrganisationID,
		&result.OwnerUserID,
		&result.StartedAt,
		&result.CreatedAt,
	)
	if err != nil {
		return Scan{}, fmt.Errorf("create scan: %w", err)
	}
	result.PublicID, err = uuid.Parse(publicIDText)
	if err != nil {
		return Scan{}, errors.New("database returned an invalid scan public ID")
	}
	result.TargetID = item.ID
	result.TargetPublicID = item.PublicID
	return result, nil
}

func (repository *Repository) Finish(ctx context.Context, scanID int64, outcome Outcome) error {
	if scanID <= 0 || !terminalStatus(outcome.Status) {
		return ErrInvalid
	}
	if err := repository.authorizeScanID(ctx, scanID); err != nil {
		return err
	}
	tx, err := repository.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin scan completion: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	for _, transaction := range outcome.Transactions {
		headers, err := json.Marshal(transaction.ResponseHeaders)
		if err != nil {
			return fmt.Errorf("encode transaction headers: %w", err)
		}
		var resolvedIP any
		if transaction.ResolvedIP.IsValid() {
			resolvedIP = transaction.ResolvedIP.String()
		}
		var redirectLocation any
		if transaction.RedirectLocation != "" {
			redirectLocation = transaction.RedirectLocation
		}
		const insertTransaction = `
			INSERT INTO http_transactions (
				scan_id, sequence, request_url, method, resolved_ip,
				response_status, response_headers, response_timestamp,
				redirect_location, duration_ms, tls_used, cross_host, https_downgrade
			)
			VALUES ($1, $2, $3, $4, $5::inet, $6, $7::jsonb, $8, $9, $10, $11, $12, $13)`
		if _, err := tx.Exec(
			ctx,
			insertTransaction,
			scanID,
			transaction.Sequence,
			transaction.RequestURL,
			transaction.Method,
			resolvedIP,
			transaction.ResponseStatus,
			headers,
			transaction.ResponseTimestamp,
			redirectLocation,
			max(transaction.Duration.Milliseconds(), 0),
			transaction.TLSUsed,
			transaction.CrossHost,
			transaction.HTTPSDowngrade,
		); err != nil {
			return fmt.Errorf("persist HTTP transaction: %w", err)
		}
	}

	for _, observation := range outcome.Certificates {
		dnsNames, err := json.Marshal(observation.DNSNames)
		if err != nil {
			return fmt.Errorf("encode TLS certificate DNS names: %w", err)
		}
		var notBefore, notAfter, errorCategory any
		if !observation.NotBefore.IsZero() {
			notBefore = observation.NotBefore
		}
		if !observation.NotAfter.IsZero() {
			notAfter = observation.NotAfter
		}
		if observation.VerificationErrorCategory != certificate.ErrorNone {
			errorCategory = observation.VerificationErrorCategory
		}
		const insertCertificate = `
			INSERT INTO tls_certificate_observations (
				scan_id, sequence, source_url, subject, issuer, serial_number,
				not_before, not_after, dns_names, signature_algorithm,
				public_key_algorithm, public_key_bits, hostname_verified,
				chain_verified, self_signed, verification_status,
				verification_error_category, observed_at
			)
			VALUES (
				$1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12,
				$13, $14, $15, $16, $17, $18
			)`
		if _, err := tx.Exec(
			ctx,
			insertCertificate,
			scanID,
			observation.Sequence,
			observation.SourceURL,
			observation.Subject,
			observation.Issuer,
			observation.SerialNumber,
			notBefore,
			notAfter,
			dnsNames,
			observation.SignatureAlgorithm,
			observation.PublicKeyAlgorithm,
			observation.PublicKeyBits,
			observation.HostnameVerified,
			observation.ChainVerified,
			observation.SelfSigned,
			observation.VerificationStatus,
			errorCategory,
			observation.ObservedAt,
		); err != nil {
			return fmt.Errorf("persist TLS certificate observation: %w", err)
		}
	}

	for _, finding := range outcome.Findings {
		evidence, err := json.Marshal(finding.Evidence)
		if err != nil {
			return fmt.Errorf("encode finding evidence: %w", err)
		}
		references, err := json.Marshal(finding.References)
		if err != nil {
			return fmt.Errorf("encode finding references: %w", err)
		}
		const insertFinding = `
			INSERT INTO findings (
				scan_id, sequence, rule_id, rule_version, title, category, severity,
				confidence, affected_url, evidence, explanation, impact, remediation,
				reference_urls
			)
			VALUES (
				$1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13,
				$14::jsonb
			)`
		if _, err := tx.Exec(
			ctx, insertFinding, scanID, finding.Sequence, finding.RuleID, finding.RuleVersion,
			finding.Title, finding.Category, finding.Severity, finding.Confidence,
			finding.AffectedURL, evidence, finding.Explanation, finding.Impact,
			finding.Remediation, references,
		); err != nil {
			return fmt.Errorf("persist finding: %w", err)
		}
	}

	for _, observation := range outcome.Cookies {
		const insertCookie = `
			INSERT INTO cookie_observations (
				scan_id, sequence, hop_sequence, name, domain, path, secure,
				http_only, same_site, partitioned, host_only, prefix
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`
		if _, err := tx.Exec(
			ctx, insertCookie, scanID, observation.Sequence, observation.HopSequence,
			observation.Name, observation.Domain, observation.Path, observation.Secure,
			observation.HTTPOnly, observation.SameSite, observation.Partitioned,
			observation.HostOnly, observation.Prefix,
		); err != nil {
			return fmt.Errorf("persist cookie observation: %w", err)
		}
	}

	if outcome.Score != nil {
		const insertSnapshot = `
			INSERT INTO scan_score_snapshots (scan_id, model_version, overall_score)
			VALUES ($1, $2, $3) RETURNING id`
		var snapshotID int64
		if err := tx.QueryRow(
			ctx, insertSnapshot, scanID, outcome.Score.ModelVersion, outcome.Score.OverallScore,
		).Scan(&snapshotID); err != nil {
			return fmt.Errorf("persist score snapshot: %w", err)
		}
		for _, category := range outcome.Score.CategoryScores {
			if _, err := tx.Exec(
				ctx,
				`INSERT INTO scan_score_category_scores (snapshot_id, category, score) VALUES ($1, $2, $3)`,
				snapshotID, category.Category, category.Score,
			); err != nil {
				return fmt.Errorf("persist score category: %w", err)
			}
		}
		for sequence, deduction := range outcome.Score.Deductions {
			var deductionID int64
			if err := tx.QueryRow(
				ctx,
				`INSERT INTO scan_score_deductions
					(snapshot_id, sequence, root_issue, category, points, severity)
				 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
				snapshotID, sequence, deduction.RootIssue, deduction.Category,
				deduction.Points, deduction.Severity,
			).Scan(&deductionID); err != nil {
				return fmt.Errorf("persist score deduction: %w", err)
			}
			for index, ruleID := range deduction.RuleIDs {
				if _, err := tx.Exec(
					ctx,
					`INSERT INTO scan_score_deduction_rule_ids (deduction_id, sequence, rule_id)
					 VALUES ($1, $2, $3)`,
					deductionID, index, ruleID,
				); err != nil {
					return fmt.Errorf("persist score deduction rule: %w", err)
				}
			}
			for index, affectedURL := range deduction.AffectedURLs {
				if _, err := tx.Exec(
					ctx,
					`INSERT INTO scan_score_deduction_urls (deduction_id, sequence, affected_url)
					 VALUES ($1, $2, $3)`,
					deductionID, index, affectedURL,
				); err != nil {
					return fmt.Errorf("persist score deduction URL: %w", err)
				}
			}
		}
	}

	var finalURL, finalStatus, resolvedIP, errorCode, errorMessage any
	if outcome.FinalURL != "" {
		finalURL = outcome.FinalURL
	}
	if outcome.FinalHTTPStatus != 0 {
		finalStatus = outcome.FinalHTTPStatus
	}
	if outcome.ResolvedIP.IsValid() {
		resolvedIP = outcome.ResolvedIP.String()
	}
	if outcome.ErrorCode != "" {
		errorCode = outcome.ErrorCode
	}
	if outcome.ErrorMessage != "" {
		errorMessage = outcome.ErrorMessage
	}
	const updateScan = `
		UPDATE scans
		SET status = $2,
			final_url = $3,
			final_http_status = $4,
			resolved_ip = $5::inet,
			error_code = $6,
			error_message = $7,
			completed_at = CURRENT_TIMESTAMP
		WHERE id = $1 AND status = 'running'`
	command, err := tx.Exec(
		ctx, updateScan, scanID, outcome.Status, finalURL, finalStatus, resolvedIP, errorCode, errorMessage,
	)
	if err != nil {
		return fmt.Errorf("complete scan: %w", err)
	}
	if command.RowsAffected() != 1 {
		return ErrNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit scan completion: %w", err)
	}
	return nil
}

func (repository *Repository) GetByPublicID(ctx context.Context, publicID uuid.UUID) (Scan, error) {
	if publicID == uuid.Nil {
		return Scan{}, ErrInvalid
	}
	query := `
		SELECT s.id, s.public_id::text, s.target_id, t.public_id::text, s.status,
			s.initial_url, s.final_url, s.final_http_status, host(s.resolved_ip),
			s.error_code, s.error_message, s.scanner_version,
			s.organisation_id, s.owner_user_id, s.started_at, s.completed_at, s.created_at
		FROM scans s
		JOIN targets t ON t.id = s.target_id
		WHERE s.public_id = $1`
	args := []any{publicID.String()}
	if user, ok := auth.UserFromContext(ctx); ok {
		query += ` AND s.organisation_id = $2 AND ($3 = 'admin' OR s.owner_user_id = $4)`
		args = append(args, user.OrganisationID, user.Role, user.ID)
	} else if repository.requireIdentity {
		return Scan{}, auth.ErrForbidden
	}
	result, err := scanRow(repository.pool.QueryRow(ctx, query, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Scan{}, ErrNotFound
	}
	if err != nil {
		return Scan{}, fmt.Errorf("retrieve scan: %w", err)
	}
	return result, nil
}

func (repository *Repository) ListByTargetPublicID(ctx context.Context, targetPublicID uuid.UUID) ([]Scan, error) {
	if targetPublicID == uuid.Nil {
		return nil, ErrInvalid
	}
	if err := repository.authorizeTargetPublicID(ctx, targetPublicID); err != nil {
		return nil, err
	}
	query := `
		SELECT s.id, s.public_id::text, s.target_id, t.public_id::text, s.status,
			s.initial_url, s.final_url, s.final_http_status, host(s.resolved_ip),
			s.error_code, s.error_message, s.scanner_version,
			s.organisation_id, s.owner_user_id, s.started_at, s.completed_at, s.created_at
		FROM scans s
		JOIN targets t ON t.id = s.target_id
		WHERE t.public_id = $1`
	args := []any{targetPublicID.String()}
	if user, ok := auth.UserFromContext(ctx); ok {
		query += ` AND s.organisation_id = $2 AND ($3 = 'admin' OR s.owner_user_id = $4)`
		args = append(args, user.OrganisationID, user.Role, user.ID)
	}
	query += ` ORDER BY s.created_at DESC, s.id DESC`
	rows, err := repository.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	defer rows.Close()
	results := make([]Scan, 0)
	for rows.Next() {
		result, err := scanRow(rows)
		if err != nil {
			return nil, fmt.Errorf("list scans: %w", err)
		}
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	return results, nil
}

func (repository *Repository) ListTransactions(ctx context.Context, scanPublicID uuid.UUID) ([]HTTPTransaction, error) {
	if scanPublicID == uuid.Nil {
		return nil, ErrInvalid
	}
	if _, err := repository.GetByPublicID(ctx, scanPublicID); err != nil {
		return nil, err
	}
	const query = `
		SELECT tx.id, tx.scan_id, tx.sequence, tx.request_url, tx.method,
			host(tx.resolved_ip), tx.response_status, tx.response_headers,
			tx.response_timestamp, COALESCE(tx.redirect_location, ''),
			tx.duration_ms, tx.tls_used, tx.cross_host, tx.https_downgrade
		FROM http_transactions tx
		JOIN scans s ON s.id = tx.scan_id
		WHERE s.public_id = $1
		ORDER BY tx.sequence`
	rows, err := repository.pool.Query(ctx, query, scanPublicID.String())
	if err != nil {
		return nil, fmt.Errorf("list HTTP transactions: %w", err)
	}
	defer rows.Close()
	results := make([]HTTPTransaction, 0)
	for rows.Next() {
		var (
			result      HTTPTransaction
			resolvedIP  pgtype.Text
			headersJSON []byte
			durationMS  int64
		)
		if err := rows.Scan(
			&result.ID,
			&result.ScanID,
			&result.Sequence,
			&result.RequestURL,
			&result.Method,
			&resolvedIP,
			&result.ResponseStatus,
			&headersJSON,
			&result.ResponseTimestamp,
			&result.RedirectLocation,
			&durationMS,
			&result.TLSUsed,
			&result.CrossHost,
			&result.HTTPSDowngrade,
		); err != nil {
			return nil, fmt.Errorf("list HTTP transactions: %w", err)
		}
		if resolvedIP.Valid {
			result.ResolvedIP, err = netip.ParseAddr(resolvedIP.String)
			if err != nil {
				return nil, errors.New("database returned an invalid transaction address")
			}
		}
		if err := json.Unmarshal(headersJSON, &result.ResponseHeaders); err != nil {
			return nil, errors.New("database returned invalid transaction headers")
		}
		result.Duration = time.Duration(durationMS) * time.Millisecond
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list HTTP transactions: %w", err)
	}
	return results, nil
}

func (repository *Repository) ListCertificateObservations(
	ctx context.Context,
	scanPublicID uuid.UUID,
) ([]certificate.Observation, error) {
	if scanPublicID == uuid.Nil {
		return nil, ErrInvalid
	}
	if _, err := repository.GetByPublicID(ctx, scanPublicID); err != nil {
		return nil, err
	}
	var scanID int64
	if err := repository.pool.QueryRow(
		ctx,
		`SELECT id FROM scans WHERE public_id = $1`,
		scanPublicID.String(),
	).Scan(&scanID); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("retrieve scan for TLS certificate observations: %w", err)
	}

	const query = `
		SELECT id, public_id::text, scan_id, sequence, source_url, subject, issuer,
			serial_number, not_before, not_after, dns_names, signature_algorithm,
			public_key_algorithm, public_key_bits, hostname_verified, chain_verified,
			self_signed, verification_status, verification_error_category,
			observed_at, created_at
		FROM tls_certificate_observations
		WHERE scan_id = $1
		ORDER BY sequence, id`
	rows, err := repository.pool.Query(ctx, query, scanID)
	if err != nil {
		return nil, fmt.Errorf("list TLS certificate observations: %w", err)
	}
	defer rows.Close()

	results := make([]certificate.Observation, 0)
	for rows.Next() {
		var (
			result        certificate.Observation
			publicIDText  string
			notBefore     pgtype.Timestamptz
			notAfter      pgtype.Timestamptz
			dnsNamesJSON  []byte
			errorCategory pgtype.Text
		)
		if err := rows.Scan(
			&result.ID,
			&publicIDText,
			&result.ScanID,
			&result.Sequence,
			&result.SourceURL,
			&result.Subject,
			&result.Issuer,
			&result.SerialNumber,
			&notBefore,
			&notAfter,
			&dnsNamesJSON,
			&result.SignatureAlgorithm,
			&result.PublicKeyAlgorithm,
			&result.PublicKeyBits,
			&result.HostnameVerified,
			&result.ChainVerified,
			&result.SelfSigned,
			&result.VerificationStatus,
			&errorCategory,
			&result.ObservedAt,
			&result.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan TLS certificate observation: %w", err)
		}
		result.PublicID, err = uuid.Parse(publicIDText)
		if err != nil {
			return nil, errors.New("database returned an invalid TLS certificate observation public ID")
		}
		if notBefore.Valid {
			result.NotBefore = notBefore.Time
		}
		if notAfter.Valid {
			result.NotAfter = notAfter.Time
		}
		if err := json.Unmarshal(dnsNamesJSON, &result.DNSNames); err != nil {
			return nil, errors.New("database returned invalid TLS certificate DNS names")
		}
		if errorCategory.Valid {
			result.VerificationErrorCategory = certificate.ErrorCategory(errorCategory.String)
		}
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list TLS certificate observations: %w", err)
	}
	return results, nil
}

func (repository *Repository) ListFindings(ctx context.Context, scanPublicID uuid.UUID) ([]findings.Finding, error) {
	if scanPublicID == uuid.Nil {
		return nil, ErrInvalid
	}
	if _, err := repository.GetByPublicID(ctx, scanPublicID); err != nil {
		return nil, err
	}
	var scanID int64
	if err := repository.pool.QueryRow(
		ctx,
		`SELECT id FROM scans WHERE public_id = $1`,
		scanPublicID.String(),
	).Scan(&scanID); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("retrieve scan for findings: %w", err)
	}

	const query = `
		SELECT id, public_id::text, scan_id, sequence, rule_id, rule_version,
			title, category, severity, confidence, affected_url, evidence,
			explanation, impact, remediation, reference_urls, created_at
		FROM findings
		WHERE scan_id = $1
		ORDER BY sequence, id`
	rows, err := repository.pool.Query(ctx, query, scanID)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()
	results := make([]findings.Finding, 0)
	for rows.Next() {
		var (
			result         findings.Finding
			publicIDText   string
			evidenceJSON   []byte
			referencesJSON []byte
		)
		if err := rows.Scan(
			&result.ID,
			&publicIDText,
			&result.ScanID,
			&result.Sequence,
			&result.RuleID,
			&result.RuleVersion,
			&result.Title,
			&result.Category,
			&result.Severity,
			&result.Confidence,
			&result.AffectedURL,
			&evidenceJSON,
			&result.Explanation,
			&result.Impact,
			&result.Remediation,
			&referencesJSON,
			&result.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("list findings: %w", err)
		}
		result.PublicID, err = uuid.Parse(publicIDText)
		if err != nil {
			return nil, errors.New("database returned an invalid finding public ID")
		}
		if err := json.Unmarshal(evidenceJSON, &result.Evidence); err != nil {
			return nil, errors.New("database returned invalid finding evidence")
		}
		if err := json.Unmarshal(referencesJSON, &result.References); err != nil {
			return nil, errors.New("database returned invalid finding references")
		}
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	return results, nil
}

func (repository *Repository) GetScoreSnapshot(
	ctx context.Context,
	scanPublicID uuid.UUID,
) (scoring.Result, error) {
	if scanPublicID == uuid.Nil {
		return scoring.Result{}, ErrInvalid
	}
	if _, err := repository.GetByPublicID(ctx, scanPublicID); err != nil {
		return scoring.Result{}, err
	}
	const snapshotQuery = `
		SELECT snapshot.id, snapshot.model_version, snapshot.overall_score
		FROM scan_score_snapshots snapshot
		JOIN scans scan ON scan.id = snapshot.scan_id
		WHERE scan.public_id = $1`
	var snapshotID int64
	var result scoring.Result
	if err := repository.pool.QueryRow(ctx, snapshotQuery, scanPublicID.String()).Scan(
		&snapshotID, &result.ModelVersion, &result.OverallScore,
	); errors.Is(err, pgx.ErrNoRows) {
		if _, scanErr := repository.GetByPublicID(ctx, scanPublicID); scanErr != nil {
			return scoring.Result{}, scanErr
		}
		return scoring.Result{}, ErrScoreUnavailable
	} else if err != nil {
		return scoring.Result{}, fmt.Errorf("retrieve score snapshot: %w", err)
	}

	const categoriesQuery = `
		SELECT category, score
		FROM scan_score_category_scores
		WHERE snapshot_id = $1
		ORDER BY CASE category
			WHEN 'transport_security' THEN 1
			WHEN 'browser_protections' THEN 2
			WHEN 'cookie_security' THEN 3
			WHEN 'cross_origin_security' THEN 4
			WHEN 'information_exposure' THEN 5
			WHEN 'tls_configuration' THEN 6
		END`
	rows, err := repository.pool.Query(ctx, categoriesQuery, snapshotID)
	if err != nil {
		return scoring.Result{}, fmt.Errorf("list score categories: %w", err)
	}
	for rows.Next() {
		var item scoring.CategoryScore
		if err := rows.Scan(&item.Category, &item.Score); err != nil {
			rows.Close()
			return scoring.Result{}, fmt.Errorf("scan score category: %w", err)
		}
		result.CategoryScores = append(result.CategoryScores, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return scoring.Result{}, fmt.Errorf("list score categories: %w", err)
	}
	rows.Close()

	const deductionsQuery = `
		SELECT id, root_issue, category, points, severity
		FROM scan_score_deductions
		WHERE snapshot_id = $1
		ORDER BY sequence, id`
	rows, err = repository.pool.Query(ctx, deductionsQuery, snapshotID)
	if err != nil {
		return scoring.Result{}, fmt.Errorf("list score deductions: %w", err)
	}
	type storedDeduction struct {
		id   int64
		item scoring.Deduction
	}
	stored := make([]storedDeduction, 0)
	for rows.Next() {
		var current storedDeduction
		if err := rows.Scan(
			&current.id, &current.item.RootIssue, &current.item.Category,
			&current.item.Points, &current.item.Severity,
		); err != nil {
			rows.Close()
			return scoring.Result{}, fmt.Errorf("scan score deduction: %w", err)
		}
		stored = append(stored, current)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return scoring.Result{}, fmt.Errorf("list score deductions: %w", err)
	}
	rows.Close()
	for _, current := range stored {
		current.item.RuleIDs, err = repository.listDeductionStrings(
			ctx, `SELECT rule_id FROM scan_score_deduction_rule_ids WHERE deduction_id = $1 ORDER BY sequence`,
			current.id,
		)
		if err != nil {
			return scoring.Result{}, fmt.Errorf("list score deduction rules: %w", err)
		}
		current.item.AffectedURLs, err = repository.listDeductionStrings(
			ctx, `SELECT affected_url FROM scan_score_deduction_urls WHERE deduction_id = $1 ORDER BY sequence`,
			current.id,
		)
		if err != nil {
			return scoring.Result{}, fmt.Errorf("list score deduction URLs: %w", err)
		}
		result.Deductions = append(result.Deductions, current.item)
	}
	if result.CategoryScores == nil {
		result.CategoryScores = []scoring.CategoryScore{}
	}
	if result.Deductions == nil {
		result.Deductions = []scoring.Deduction{}
	}
	return result, nil
}

func (repository *Repository) listDeductionStrings(
	ctx context.Context,
	query string,
	deductionID int64,
) ([]string, error) {
	rows, err := repository.pool.Query(ctx, query, deductionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]string, 0)
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func (repository *Repository) ListCookieObservations(
	ctx context.Context,
	scanPublicID uuid.UUID,
) ([]CookieObservation, error) {
	if scanPublicID == uuid.Nil {
		return nil, ErrInvalid
	}
	if _, err := repository.GetByPublicID(ctx, scanPublicID); err != nil {
		return nil, err
	}
	const query = `
		SELECT cookie.sequence, cookie.hop_sequence, cookie.name, cookie.domain,
			cookie.path, cookie.secure, cookie.http_only, cookie.same_site,
			cookie.partitioned, cookie.host_only, cookie.prefix
		FROM cookie_observations cookie
		JOIN scans scan ON scan.id = cookie.scan_id
		WHERE scan.public_id = $1
		ORDER BY cookie.sequence, cookie.id`
	rows, err := repository.pool.Query(ctx, query, scanPublicID.String())
	if err != nil {
		return nil, fmt.Errorf("list cookie observations: %w", err)
	}
	defer rows.Close()
	results := make([]CookieObservation, 0)
	for rows.Next() {
		var item CookieObservation
		if err := rows.Scan(
			&item.Sequence, &item.HopSequence, &item.Name, &item.Domain, &item.Path,
			&item.Secure, &item.HTTPOnly, &item.SameSite, &item.Partitioned,
			&item.HostOnly, &item.Prefix,
		); err != nil {
			return nil, fmt.Errorf("scan cookie observation: %w", err)
		}
		results = append(results, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list cookie observations: %w", err)
	}
	if len(results) == 0 {
		if _, err := repository.GetByPublicID(ctx, scanPublicID); err != nil {
			return nil, err
		}
	}
	return results, nil
}

func (repository *Repository) authorizeScanID(ctx context.Context, scanID int64) error {
	user, ok := auth.UserFromContext(ctx)
	if !ok {
		if repository.requireIdentity {
			return auth.ErrForbidden
		}
		return nil
	}
	var found int64
	err := repository.pool.QueryRow(ctx,
		`SELECT id FROM scans
		  WHERE id = $1 AND organisation_id = $2
		    AND ($3 = 'admin' OR owner_user_id = $4)`,
		scanID, user.OrganisationID, user.Role, user.ID,
	).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("authorize scan: %w", err)
	}
	return nil
}

func (repository *Repository) authorizeTargetPublicID(ctx context.Context, publicID uuid.UUID) error {
	user, ok := auth.UserFromContext(ctx)
	if !ok {
		if repository.requireIdentity {
			return auth.ErrForbidden
		}
		return nil
	}
	var found int64
	err := repository.pool.QueryRow(ctx,
		`SELECT id FROM targets
		  WHERE public_id = $1 AND organisation_id = $2
		    AND ($3 = 'admin' OR owner_user_id = $4)`,
		publicID, user.OrganisationID, user.Role, user.ID,
	).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("authorize target: %w", err)
	}
	return nil
}

func scanRow(row pgx.Row) (Scan, error) {
	var (
		result             Scan
		publicIDText       string
		targetPublicIDText string
		finalURL           pgtype.Text
		finalStatus        pgtype.Int4
		resolvedIP         pgtype.Text
		errorCode          pgtype.Text
		errorMessage       pgtype.Text
		completedAt        pgtype.Timestamptz
	)
	if err := row.Scan(
		&result.ID,
		&publicIDText,
		&result.TargetID,
		&targetPublicIDText,
		&result.Status,
		&result.InitialURL,
		&finalURL,
		&finalStatus,
		&resolvedIP,
		&errorCode,
		&errorMessage,
		&result.ScannerVersion,
		&result.OrganisationID,
		&result.OwnerUserID,
		&result.StartedAt,
		&completedAt,
		&result.CreatedAt,
	); err != nil {
		return Scan{}, err
	}
	var err error
	result.PublicID, err = uuid.Parse(publicIDText)
	if err != nil {
		return Scan{}, errors.New("database returned an invalid scan public ID")
	}
	result.TargetPublicID, err = uuid.Parse(targetPublicIDText)
	if err != nil {
		return Scan{}, errors.New("database returned an invalid target public ID")
	}
	if finalURL.Valid {
		result.FinalURL = &finalURL.String
	}
	if finalStatus.Valid {
		value := int(finalStatus.Int32)
		result.FinalHTTPStatus = &value
	}
	if resolvedIP.Valid {
		result.ResolvedIP, err = netip.ParseAddr(resolvedIP.String)
		if err != nil {
			return Scan{}, errors.New("database returned an invalid scan address")
		}
	}
	if errorCode.Valid {
		result.ErrorCode = &errorCode.String
	}
	if errorMessage.Valid {
		result.ErrorMessage = &errorMessage.String
	}
	if completedAt.Valid {
		result.CompletedAt = &completedAt.Time
	}
	return result, nil
}

func terminalStatus(status Status) bool {
	return status == StatusCompleted || status == StatusFailed || status == StatusCancelled
}
