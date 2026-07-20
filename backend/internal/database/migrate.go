package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/pressly/goose/v3"
	"github.com/webguard-auditor/webguard-auditor/backend/migrations"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type MigrationDirection string

const (
	MigrateUp   MigrationDirection = "up"
	MigrateDown MigrationDirection = "down"
)

// Migrate applies all pending migrations or rolls back exactly one migration.
func Migrate(ctx context.Context, databaseURL string, direction MigrationDirection) error {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return errors.New("open migration database")
	}
	defer db.Close()

	if err := db.PingContext(ctx); err != nil {
		return errors.New("connect to migration database")
	}

	goose.SetBaseFS(migrations.Files)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("configure migration dialect: %w", err)
	}

	switch direction {
	case MigrateUp:
		if err := goose.UpContext(ctx, db, "."); err != nil {
			return fmt.Errorf("apply migrations: %w", err)
		}
	case MigrateDown:
		if err := goose.DownContext(ctx, db, "."); err != nil {
			return fmt.Errorf("roll back migration: %w", err)
		}
	default:
		return fmt.Errorf("unsupported migration direction %q", direction)
	}

	return nil
}
