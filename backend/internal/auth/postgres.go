package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const pendingBootstrapEmail = "bootstrap-pending@invalid.invalid"

type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) (*PostgresStore, error) {
	if pool == nil {
		return nil, errors.New("database pool is required")
	}
	return &PostgresStore{pool: pool}, nil
}

func (s *PostgresStore) BootstrapAdmin(
	ctx context.Context,
	credentials Credentials,
	passwordHash string,
) (User, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return User{}, fmt.Errorf("begin bootstrap transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var organisationName, existingEmail string
	if err := tx.QueryRow(
		ctx,
		`SELECT o.name, u.email
		   FROM organisations o
		   JOIN users u ON u.organisation_id = o.id
		  WHERE o.id = $1 AND u.id = $2
		  FOR UPDATE OF o, u`,
		LegacyOrganisationID,
		LegacyAdminUserID,
	).Scan(&organisationName, &existingEmail); err != nil {
		return User{}, fmt.Errorf("lock bootstrap identity: %w", err)
	}

	if existingEmail == pendingBootstrapEmail {
		if _, err := tx.Exec(
			ctx,
			`UPDATE organisations
			    SET name = $1, updated_at = CURRENT_TIMESTAMP
			  WHERE id = $2`,
			credentials.OrganisationName,
			LegacyOrganisationID,
		); err != nil {
			return User{}, fmt.Errorf("provision bootstrap organisation: %w", err)
		}
		if _, err := tx.Exec(
			ctx,
			`UPDATE users
			    SET email = $1,
			        display_name = $2,
			        password_hash = $3,
			        updated_at = CURRENT_TIMESTAMP
			  WHERE id = $4`,
			credentials.Email,
			credentials.DisplayName,
			passwordHash,
			LegacyAdminUserID,
		); err != nil {
			return User{}, fmt.Errorf("provision bootstrap administrator: %w", err)
		}
	} else if existingEmail != credentials.Email || organisationName != credentials.OrganisationName {
		return User{}, ErrBootstrapConflict
	}

	user, err := findUser(ctx, tx, LegacyAdminUserID)
	if err != nil {
		return User{}, err
	}
	if existingEmail == pendingBootstrapEmail {
		if err := recordAuditEvent(ctx, tx, AuditEvent{
			OrganisationID: user.OrganisationID,
			ActorUserID:    &user.ID,
			Action:         "auth.bootstrap_admin",
			SubjectType:    "user",
			SubjectID:      user.ID.String(),
			OccurredAt:     time.Now().UTC(),
		}); err != nil {
			return User{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, fmt.Errorf("commit bootstrap transaction: %w", err)
	}
	return user, nil
}

func (s *PostgresStore) FindUserByEmail(ctx context.Context, email string) (User, error) {
	var user User
	err := s.pool.QueryRow(
		ctx,
		`SELECT u.id, u.organisation_id, o.name, u.email, u.display_name, u.password_hash, u.role,
		        u.disabled_at, u.created_at, u.updated_at
		   FROM users u
		   JOIN organisations o ON o.id = u.organisation_id
		  WHERE lower(u.email) = lower($1)`,
		email,
	).Scan(
		&user.ID,
		&user.OrganisationID,
		&user.OrganisationName,
		&user.Email,
		&user.DisplayName,
		&user.PasswordHash,
		&user.Role,
		&user.DisabledAt,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	return user, mapNotFound(err)
}

func (s *PostgresStore) ListUsers(ctx context.Context, organisationID uuid.UUID) ([]User, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT u.id, u.organisation_id, o.name, u.email, u.display_name, u.password_hash, u.role,
		        u.disabled_at, u.created_at, u.updated_at
		   FROM users u
		   JOIN organisations o ON o.id = u.organisation_id
		  WHERE u.organisation_id = $1
		  ORDER BY u.created_at, u.id`,
		organisationID,
	)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	users := make([]User, 0)
	for rows.Next() {
		var user User
		if err := rows.Scan(
			&user.ID, &user.OrganisationID, &user.OrganisationName, &user.Email,
			&user.DisplayName, &user.PasswordHash, &user.Role, &user.DisabledAt,
			&user.CreatedAt, &user.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

func (s *PostgresStore) CreateUser(ctx context.Context, user User, event AuditEvent) (User, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return User{}, fmt.Errorf("begin user transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	err = tx.QueryRow(ctx,
		`INSERT INTO users (
		     id, organisation_id, email, display_name, password_hash, role, created_at, updated_at
		 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 RETURNING created_at, updated_at`,
		user.ID, user.OrganisationID, user.Email, user.DisplayName, user.PasswordHash,
		user.Role, user.CreatedAt, user.UpdatedAt,
	).Scan(&user.CreatedAt, &user.UpdatedAt)
	if err != nil {
		var postgresErr *pgconn.PgError
		if errors.As(err, &postgresErr) && postgresErr.Code == "23505" {
			return User{}, ErrEmailConflict
		}
		return User{}, err
	}
	event.SubjectID = user.ID.String()
	if err := recordAuditEvent(ctx, tx, event); err != nil {
		return User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, fmt.Errorf("commit user transaction: %w", err)
	}
	return user, nil
}

func (s *PostgresStore) CreateSession(
	ctx context.Context,
	session Session,
	event AuditEvent,
) (Session, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Session{}, fmt.Errorf("begin session transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(
		ctx,
		`INSERT INTO sessions (
		     user_id, token_hash, csrf_token_hash, expires_at, created_at, last_seen_at
		 ) VALUES ($1, $2, $3, $4, $5, $6)
		 RETURNING id, created_at, last_seen_at`,
		session.UserID,
		session.TokenHash,
		session.CSRFTokenHash,
		session.ExpiresAt,
		session.CreatedAt,
		session.LastSeenAt,
	).Scan(&session.ID, &session.CreatedAt, &session.LastSeenAt)
	if err != nil {
		return Session{}, err
	}
	event.SubjectID = session.ID.String()
	if err := recordAuditEvent(ctx, tx, event); err != nil {
		return Session{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Session{}, fmt.Errorf("commit session transaction: %w", err)
	}
	return session, nil
}

func (s *PostgresStore) FindSessionByTokenHash(ctx context.Context, tokenHash []byte) (Session, error) {
	var session Session
	err := s.pool.QueryRow(
		ctx,
		`SELECT s.id, s.user_id, s.token_hash, s.csrf_token_hash, s.expires_at,
		        s.revoked_at, s.created_at, s.last_seen_at,
		        u.id, u.organisation_id, o.name, u.email, u.display_name, u.password_hash,
		        u.role, u.disabled_at, u.created_at, u.updated_at
		   FROM sessions s
		   JOIN users u ON u.id = s.user_id
		   JOIN organisations o ON o.id = u.organisation_id
		  WHERE s.token_hash = $1`,
		tokenHash,
	).Scan(
		&session.ID,
		&session.UserID,
		&session.TokenHash,
		&session.CSRFTokenHash,
		&session.ExpiresAt,
		&session.RevokedAt,
		&session.CreatedAt,
		&session.LastSeenAt,
		&session.User.ID,
		&session.User.OrganisationID,
		&session.User.OrganisationName,
		&session.User.Email,
		&session.User.DisplayName,
		&session.User.PasswordHash,
		&session.User.Role,
		&session.User.DisabledAt,
		&session.User.CreatedAt,
		&session.User.UpdatedAt,
	)
	return session, mapNotFound(err)
}

func (s *PostgresStore) UpdateSessionCSRF(ctx context.Context, sessionID uuid.UUID, hash []byte) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE sessions SET csrf_token_hash = $2, last_seen_at = CURRENT_TIMESTAMP
		  WHERE id = $1 AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP`,
		sessionID, hash,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) RevokeSession(
	ctx context.Context,
	tokenHash []byte,
	revokedAt time.Time,
	event AuditEvent,
) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin revocation transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(
		ctx,
		`UPDATE sessions
		    SET revoked_at = $2
		  WHERE token_hash = $1 AND revoked_at IS NULL`,
		tokenHash,
		revokedAt,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err := recordAuditEvent(ctx, tx, event); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit revocation transaction: %w", err)
	}
	return nil
}

func (s *PostgresStore) RecordAuditEvent(ctx context.Context, event AuditEvent) error {
	return recordAuditEvent(ctx, s.pool, event)
}

type queryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type auditExecutor interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func findUser(ctx context.Context, query queryRower, id string) (User, error) {
	var user User
	err := query.QueryRow(
		ctx,
		`SELECT u.id, u.organisation_id, o.name, u.email, u.display_name, u.password_hash, u.role,
		        u.disabled_at, u.created_at, u.updated_at
		   FROM users u
		   JOIN organisations o ON o.id = u.organisation_id
		  WHERE u.id = $1`,
		id,
	).Scan(
		&user.ID,
		&user.OrganisationID,
		&user.OrganisationName,
		&user.Email,
		&user.DisplayName,
		&user.PasswordHash,
		&user.Role,
		&user.DisabledAt,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	return user, mapNotFound(err)
}

func recordAuditEvent(ctx context.Context, executor auditExecutor, event AuditEvent) error {
	if strings.TrimSpace(event.Action) == "" {
		return errors.New("audit action is required")
	}
	metadata := event.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("encode audit metadata: %w", err)
	}
	var subjectType, subjectID any
	if event.SubjectType != "" {
		subjectType = event.SubjectType
	}
	if event.SubjectID != "" {
		subjectID = event.SubjectID
	}
	_, err = executor.Exec(
		ctx,
		`INSERT INTO audit_events (
		     organisation_id, actor_user_id, action, subject_type,
		     subject_id, metadata, occurred_at
		 ) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		event.OrganisationID,
		event.ActorUserID,
		event.Action,
		subjectType,
		subjectID,
		encoded,
		event.OccurredAt,
	)
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}

func mapNotFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
