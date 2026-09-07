package auth

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/database"
)

func TestPostgresSessionAndOwnershipFoundation(t *testing.T) {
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
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()

	var unownedTargets, unownedScans int
	if err := pool.QueryRow(
		ctx,
		`SELECT
		    (SELECT count(*) FROM targets WHERE organisation_id IS NULL OR owner_user_id IS NULL),
		    (SELECT count(*) FROM scans WHERE organisation_id IS NULL OR owner_user_id IS NULL)`,
	).Scan(&unownedTargets, &unownedScans); err != nil {
		t.Fatalf("inspect migrated ownership: %v", err)
	}
	if unownedTargets != 0 || unownedScans != 0 {
		t.Fatalf("migration left unowned rows: targets=%d scans=%d", unownedTargets, unownedScans)
	}

	organisationID, userID := uuid.New(), uuid.New()
	email := "integration-" + userID.String() + "@example.com"
	password := "integration test password"
	passwordHash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("hash test password: %v", err)
	}
	if _, err := pool.Exec(
		ctx,
		"INSERT INTO organisations (id, name) VALUES ($1, $2)",
		organisationID,
		"Integration "+organisationID.String(),
	); err != nil {
		t.Fatalf("insert organisation fixture: %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = pool.Exec(cleanupContext, "DELETE FROM audit_events WHERE organisation_id = $1", organisationID)
		_, _ = pool.Exec(cleanupContext, "DELETE FROM users WHERE organisation_id = $1", organisationID)
		_, _ = pool.Exec(cleanupContext, "DELETE FROM organisations WHERE id = $1", organisationID)
	})
	if _, err := pool.Exec(
		ctx,
		`INSERT INTO users (
		     id, organisation_id, email, display_name, password_hash, role
		 ) VALUES ($1, $2, $3, 'Integration user', $4, 'member')`,
		userID,
		organisationID,
		email,
		passwordHash,
	); err != nil {
		t.Fatalf("insert user fixture: %v", err)
	}

	store, err := NewPostgresStore(pool)
	if err != nil {
		t.Fatalf("new postgres store: %v", err)
	}
	service, err := NewService(store, time.Hour)
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}
	credentials, err := service.Authenticate(ctx, email, password)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	var storedTokenHash, storedCSRFHash []byte
	if err := pool.QueryRow(
		ctx,
		"SELECT token_hash, csrf_token_hash FROM sessions WHERE id = $1",
		credentials.Session.ID,
	).Scan(&storedTokenHash, &storedCSRFHash); err != nil {
		t.Fatalf("read stored session: %v", err)
	}
	if bytes.Equal(storedTokenHash, []byte(credentials.Token)) ||
		bytes.Equal(storedCSRFHash, []byte(credentials.CSRFToken)) {
		t.Fatal("database stored a plaintext session credential")
	}
	if _, err := service.ValidateSession(ctx, credentials.Token); err != nil {
		t.Fatalf("validate session: %v", err)
	}
	if err := service.RequireCSRF(credentials.Session, credentials.CSRFToken); err != nil {
		t.Fatalf("validate CSRF token: %v", err)
	}
	if err := service.RevokeSession(ctx, credentials.Token); err != nil {
		t.Fatalf("revoke session: %v", err)
	}

	var revoked bool
	var auditCount int
	if err := pool.QueryRow(
		ctx,
		`SELECT
		    EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND revoked_at IS NOT NULL),
		    (SELECT count(*) FROM audit_events
		      WHERE organisation_id = $2 AND action IN ('auth.login', 'auth.logout'))`,
		credentials.Session.ID,
		organisationID,
	).Scan(&revoked, &auditCount); err != nil {
		t.Fatalf("inspect revocation and audit events: %v", err)
	}
	if !revoked || auditCount != 2 {
		t.Fatalf("revoked=%v audit events=%d, want true and 2", revoked, auditCount)
	}
}

func TestPostgresBootstrapRejectsConflictingConfiguration(t *testing.T) {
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
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()

	var organisationName, email, displayName string
	if err := pool.QueryRow(
		ctx,
		`SELECT o.name, u.email, u.display_name
		   FROM organisations o
		   JOIN users u ON u.organisation_id = o.id
		  WHERE o.id = $1 AND u.id = $2`,
		LegacyOrganisationID,
		LegacyAdminUserID,
	).Scan(&organisationName, &email, &displayName); err != nil {
		t.Fatalf("read bootstrap identity: %v", err)
	}
	store, err := NewPostgresStore(pool)
	if err != nil {
		t.Fatalf("new postgres store: %v", err)
	}
	service, err := NewService(store, time.Hour)
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}
	credentials := Credentials{
		OrganisationName: organisationName,
		Email:            email,
		DisplayName:      displayName,
		Password:         "bootstrap conflict test password",
	}
	if _, err := service.BootstrapAdmin(ctx, credentials); err != nil {
		t.Fatalf("idempotent bootstrap: %v", err)
	}
	credentials.OrganisationName += " conflicting"
	if _, err := service.BootstrapAdmin(ctx, credentials); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatalf("conflicting bootstrap error = %v, want ErrBootstrapConflict", err)
	}
}
