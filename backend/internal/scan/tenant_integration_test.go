package scan

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/database"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

func TestScanRepositoryTenantScope(t *testing.T) {
	databaseURL := os.Getenv("WEBGUARD_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("WEBGUARD_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := database.Migrate(ctx, databaseURL, database.MigrateUp); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	orgA, orgB, ownerID, peerID, adminAID, adminBID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for id, name := range map[uuid.UUID]string{orgA: "Scan tenant A " + orgA.String(), orgB: "Scan tenant B " + orgB.String()} {
		if _, err := pool.Exec(ctx, "INSERT INTO organisations (id, name) VALUES ($1, $2)", id, name); err != nil {
			t.Fatal(err)
		}
	}
	users := []auth.User{
		{ID: ownerID, OrganisationID: orgA, Role: auth.RoleMember},
		{ID: peerID, OrganisationID: orgA, Role: auth.RoleMember},
		{ID: adminAID, OrganisationID: orgA, Role: auth.RoleAdmin},
		{ID: adminBID, OrganisationID: orgB, Role: auth.RoleAdmin},
	}
	for _, user := range users {
		if _, err := pool.Exec(ctx,
			`INSERT INTO users (id, organisation_id, email, display_name, password_hash, role)
			 VALUES ($1, $2, $3, 'Scan tenant fixture', 'unused-test-hash', $4)`,
			user.ID, user.OrganisationID, user.ID.String()+"@example.com", user.Role,
		); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = pool.Exec(cleanup, "DELETE FROM targets WHERE organisation_id IN ($1, $2)", orgA, orgB)
		_, _ = pool.Exec(cleanup, "DELETE FROM users WHERE organisation_id IN ($1, $2)", orgA, orgB)
		_, _ = pool.Exec(cleanup, "DELETE FROM organisations WHERE id IN ($1, $2)", orgA, orgB)
	})

	ownerContext := auth.WithUser(ctx, users[0])
	targetItem, err := target.NewRepository(pool).Create(ownerContext, target.CreateParams{
		DisplayName: "Scan tenant target", OriginalURL: "https://example.com/audit",
		NormalisedURL: "https://example.com/audit", Hostname: "example.com",
		Environment: "test", AuthorisationConfirmed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	repository := NewRepository(pool)
	created, err := repository.Create(ownerContext, targetItem)
	if err != nil {
		t.Fatal(err)
	}
	if created.OrganisationID != orgA || created.OwnerUserID != ownerID {
		t.Fatalf("scan ownership = %#v", created)
	}

	for _, denied := range []auth.User{users[1], users[3]} {
		deniedContext := auth.WithUser(ctx, denied)
		if _, err := repository.GetByPublicID(deniedContext, created.PublicID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant scan lookup error = %v", err)
		}
		if _, err := repository.ListTransactions(deniedContext, created.PublicID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant detail lookup error = %v", err)
		}
	}
	adminContext := auth.WithUser(ctx, users[2])
	if _, err := repository.GetByPublicID(adminContext, created.PublicID); err != nil {
		t.Fatalf("same-organisation admin denied: %v", err)
	}
	if scans, err := repository.ListByTargetPublicID(adminContext, targetItem.PublicID); err != nil || len(scans) != 1 {
		t.Fatalf("admin target scans = %#v, %v", scans, err)
	}
}
