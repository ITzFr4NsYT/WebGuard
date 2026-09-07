package target

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/database"
)

func TestPhase2Database(t *testing.T) {
	databaseURL := os.Getenv("WEBGUARD_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("WEBGUARD_TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	if err := database.Migrate(ctx, databaseURL, database.MigrateUp); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer pool.Close()

	t.Run("identity migration rolls back and reapplies without removing prior tables", func(t *testing.T) {
		if err := database.Migrate(ctx, databaseURL, database.MigrateDown); err != nil {
			t.Fatalf("roll back migration: %v", err)
		}

		var usersTable pgtype.Text
		if err := pool.QueryRow(ctx, "SELECT to_regclass('public.users')::text").Scan(&usersTable); err != nil {
			t.Fatalf("inspect rolled-back schema: %v", err)
		}
		if usersTable.Valid {
			t.Fatal("users table still exists after rolling back migration 7")
		}
		for _, table := range []string{
			"targets", "scans", "findings", "tls_certificate_observations", "scan_score_snapshots",
		} {
			var retainedTable pgtype.Text
			if err := pool.QueryRow(
				ctx,
				"SELECT to_regclass($1)::text",
				"public."+table,
			).Scan(&retainedTable); err != nil {
				t.Fatalf("inspect retained %s schema: %v", table, err)
			}
			if !retainedTable.Valid {
				t.Fatalf("rolling back migration 7 unexpectedly removed %s", table)
			}
		}

		if err := database.Migrate(ctx, databaseURL, database.MigrateUp); err != nil {
			t.Fatalf("reapply migration: %v", err)
		}
	})

	if _, err := pool.Exec(ctx, "DELETE FROM targets"); err != nil {
		t.Fatalf("clean targets table: %v", err)
	}

	repository := NewRepository(pool)
	owner := "Platform team"
	params := CreateParams{
		DisplayName:            "Example'); DROP TABLE targets;--",
		OriginalURL:            "https://example.com/audit",
		NormalisedURL:          "https://example.com/audit",
		Hostname:               "example.com",
		Environment:            "production",
		Owner:                  &owner,
		AuthorisationConfirmed: true,
	}
	var created Target

	t.Run("creates and retrieves a target with parameterised values", func(t *testing.T) {
		var err error
		created, err = repository.Create(ctx, params)
		if err != nil {
			t.Fatalf("create target: %v", err)
		}
		if created.ID == 0 || created.PublicID == uuid.Nil {
			t.Fatalf("database identifiers were not generated: %#v", created)
		}
		if created.CreatedAt.IsZero() || created.UpdatedAt.Before(created.CreatedAt) {
			t.Fatalf("database timestamps are invalid: %#v", created)
		}
		if created.Owner == nil || *created.Owner != owner {
			t.Fatalf("owner = %v, want %q", created.Owner, owner)
		}

		retrieved, err := repository.GetByPublicID(ctx, created.PublicID)
		if err != nil {
			t.Fatalf("retrieve target: %v", err)
		}
		if retrieved.ID != created.ID || retrieved.PublicID != created.PublicID ||
			retrieved.DisplayName != params.DisplayName || !retrieved.AuthorisationConfirmed {
			t.Fatalf("retrieved target = %#v, want created target %#v", retrieved, created)
		}
	})

	t.Run("lists and deletes targets", func(t *testing.T) {
		targets, err := repository.List(ctx)
		if err != nil {
			t.Fatalf("list targets: %v", err)
		}
		if len(targets) != 1 || targets[0].PublicID != created.PublicID {
			t.Fatalf("List() = %#v, want created target", targets)
		}

		if err := repository.DeleteByPublicID(ctx, created.PublicID); err != nil {
			t.Fatalf("delete target: %v", err)
		}
		if _, err := repository.GetByPublicID(ctx, created.PublicID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetByPublicID() after delete error = %v, want ErrNotFound", err)
		}
		if err := repository.DeleteByPublicID(ctx, created.PublicID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second DeleteByPublicID() error = %v, want ErrNotFound", err)
		}
	})

	t.Run("returns not found for an unknown public ID", func(t *testing.T) {
		_, err := repository.GetByPublicID(ctx, uuid.New())
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetByPublicID() error = %v, want ErrNotFound", err)
		}
	})

	t.Run("repository rejects unconfirmed and credential-bearing targets", func(t *testing.T) {
		unconfirmed := params
		unconfirmed.AuthorisationConfirmed = false
		if _, err := repository.Create(ctx, unconfirmed); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unconfirmed Create() error = %v, want ErrInvalid", err)
		}

		withCredentials := params
		withCredentials.OriginalURL = "https://user:secret@example.com/audit"
		if _, err := repository.Create(ctx, withCredentials); !errors.Is(err, ErrInvalid) {
			t.Fatalf("credential-bearing Create() error = %v, want ErrInvalid", err)
		}
	})

	t.Run("database enforces authorisation confirmation", func(t *testing.T) {
		const insert = `
			INSERT INTO targets (
				display_name, original_url, normalised_url, hostname, environment, authorisation_confirmed
			)
			VALUES ('Rejected', 'https://example.com', 'https://example.com', 'example.com', 'test', $1)`
		if _, err := pool.Exec(ctx, insert, false); err == nil {
			t.Fatal("database accepted authorisation_confirmed = false")
		}

		const omitted = `
			INSERT INTO targets (
				display_name, original_url, normalised_url, hostname, environment
			)
			VALUES ('Rejected', 'https://example.com', 'https://example.com', 'example.com', 'test')`
		if _, err := pool.Exec(ctx, omitted); err == nil {
			t.Fatal("database accepted omitted authorisation confirmation")
		}
	})
}
