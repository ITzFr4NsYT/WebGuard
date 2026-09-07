package target

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
)

var ErrNotFound = errors.New("target not found")

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

type Repository struct {
	db              rowQuerier
	requireIdentity bool
}

func NewRepository(db rowQuerier) *Repository {
	return &Repository{db: db}
}

func NewAuthenticatedRepository(db rowQuerier) *Repository {
	return &Repository{db: db, requireIdentity: true}
}

func (repository *Repository) Create(ctx context.Context, params CreateParams) (Target, error) {
	if err := params.validate(); err != nil {
		return Target{}, err
	}
	var owner any
	if params.Owner != nil {
		owner = *params.Owner
	}
	organisationID := uuid.MustParse(auth.LegacyOrganisationID)
	ownerUserID := uuid.MustParse(auth.LegacyAdminUserID)
	if user, ok := auth.UserFromContext(ctx); ok {
		organisationID = user.OrganisationID
		ownerUserID = user.ID
	} else if repository.requireIdentity {
		return Target{}, auth.ErrForbidden
	}

	const query = `
		INSERT INTO targets (
			display_name,
			original_url,
			normalised_url,
			hostname,
			environment,
			owner,
			authorisation_confirmed,
			organisation_id,
			owner_user_id
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING
			id,
			public_id::text,
			display_name,
			original_url,
			normalised_url,
			hostname,
			environment,
			owner,
			authorisation_confirmed,
			organisation_id,
			owner_user_id,
			created_at,
			updated_at`

	target, err := scanTarget(repository.db.QueryRow(
		ctx,
		query,
		params.DisplayName,
		params.OriginalURL,
		params.NormalisedURL,
		params.Hostname,
		params.Environment,
		owner,
		params.AuthorisationConfirmed,
		organisationID,
		ownerUserID,
	))
	if err != nil {
		return Target{}, fmt.Errorf("create target: %w", err)
	}

	return target, nil
}

func (repository *Repository) GetByPublicID(ctx context.Context, publicID uuid.UUID) (Target, error) {
	if publicID == uuid.Nil {
		return Target{}, fmt.Errorf("%w: public ID is required", ErrInvalid)
	}

	query := `
		SELECT
			id,
			public_id::text,
			display_name,
			original_url,
			normalised_url,
			hostname,
			environment,
			owner,
			authorisation_confirmed,
			organisation_id,
			owner_user_id,
			created_at,
			updated_at
		FROM targets
		WHERE public_id = $1`
	args := []any{publicID.String()}
	if user, ok := auth.UserFromContext(ctx); ok {
		query += ` AND organisation_id = $2 AND ($3 = 'admin' OR owner_user_id = $4)`
		args = append(args, user.OrganisationID, user.Role, user.ID)
	} else if repository.requireIdentity {
		return Target{}, auth.ErrForbidden
	}
	target, err := scanTarget(repository.db.QueryRow(ctx, query, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Target{}, ErrNotFound
	}
	if err != nil {
		return Target{}, fmt.Errorf("retrieve target: %w", err)
	}

	return target, nil
}

func (repository *Repository) List(ctx context.Context) ([]Target, error) {
	query := `
		SELECT
			id,
			public_id::text,
			display_name,
			original_url,
			normalised_url,
			hostname,
			environment,
			owner,
			authorisation_confirmed,
			organisation_id,
			owner_user_id,
			created_at,
			updated_at
		FROM targets`
	args := []any{}
	if user, ok := auth.UserFromContext(ctx); ok {
		query += ` WHERE organisation_id = $1 AND ($2 = 'admin' OR owner_user_id = $3)`
		args = append(args, user.OrganisationID, user.Role, user.ID)
	} else if repository.requireIdentity {
		return nil, auth.ErrForbidden
	}
	query += ` ORDER BY created_at DESC, id DESC`
	rows, err := repository.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list targets: %w", err)
	}
	defer rows.Close()

	targets := make([]Target, 0)
	for rows.Next() {
		result, err := scanTarget(rows)
		if err != nil {
			return nil, fmt.Errorf("list targets: %w", err)
		}
		targets = append(targets, result)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list targets: %w", err)
	}
	return targets, nil
}

func (repository *Repository) DeleteByPublicID(ctx context.Context, publicID uuid.UUID) error {
	if publicID == uuid.Nil {
		return fmt.Errorf("%w: public ID is required", ErrInvalid)
	}

	query := `DELETE FROM targets WHERE public_id = $1`
	args := []any{publicID.String()}
	if user, ok := auth.UserFromContext(ctx); ok {
		query += ` AND organisation_id = $2 AND ($3 = 'admin' OR owner_user_id = $4)`
		args = append(args, user.OrganisationID, user.Role, user.ID)
	} else if repository.requireIdentity {
		return auth.ErrForbidden
	}
	query += ` RETURNING public_id`
	var deletedID string
	if err := repository.db.QueryRow(ctx, query, args...).Scan(&deletedID); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("delete target: %w", err)
	}
	return nil
}

func scanTarget(row pgx.Row) (Target, error) {
	var (
		result       Target
		publicIDText string
		owner        pgtype.Text
	)
	if err := row.Scan(
		&result.ID,
		&publicIDText,
		&result.DisplayName,
		&result.OriginalURL,
		&result.NormalisedURL,
		&result.Hostname,
		&result.Environment,
		&owner,
		&result.AuthorisationConfirmed,
		&result.OrganisationID,
		&result.OwnerUserID,
		&result.CreatedAt,
		&result.UpdatedAt,
	); err != nil {
		return Target{}, err
	}

	publicID, err := uuid.Parse(publicIDText)
	if err != nil {
		return Target{}, errors.New("database returned an invalid target public ID")
	}
	result.PublicID = publicID
	if owner.Valid {
		result.Owner = &owner.String
	}

	return result, nil
}
