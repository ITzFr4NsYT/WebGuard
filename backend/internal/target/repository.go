package target

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var ErrNotFound = errors.New("target not found")

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

type Repository struct {
	db rowQuerier
}

func NewRepository(db rowQuerier) *Repository {
	return &Repository{db: db}
}

func (repository *Repository) Create(ctx context.Context, params CreateParams) (Target, error) {
	if err := params.validate(); err != nil {
		return Target{}, err
	}
	var owner any
	if params.Owner != nil {
		owner = *params.Owner
	}

	const query = `
		INSERT INTO targets (
			display_name,
			original_url,
			normalised_url,
			hostname,
			environment,
			owner,
			authorisation_confirmed
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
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

	const query = `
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
			created_at,
			updated_at
		FROM targets
		WHERE public_id = $1`

	target, err := scanTarget(repository.db.QueryRow(ctx, query, publicID.String()))
	if errors.Is(err, pgx.ErrNoRows) {
		return Target{}, ErrNotFound
	}
	if err != nil {
		return Target{}, fmt.Errorf("retrieve target: %w", err)
	}

	return target, nil
}

func (repository *Repository) List(ctx context.Context) ([]Target, error) {
	const query = `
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
			created_at,
			updated_at
		FROM targets
		ORDER BY created_at DESC, id DESC`

	rows, err := repository.db.Query(ctx, query)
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

	const query = `DELETE FROM targets WHERE public_id = $1 RETURNING public_id`
	var deletedID string
	if err := repository.db.QueryRow(ctx, query, publicID.String()).Scan(&deletedID); errors.Is(err, pgx.ErrNoRows) {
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
