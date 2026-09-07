package target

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
)

func TestTargetRepositoryTenantScope(t *testing.T) {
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

	orgA, orgB := uuid.New(), uuid.New()
	memberA, memberB, adminA, adminB := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	insertTenantFixtures(t, ctx, pool, orgA, orgB, memberA, memberB, adminA, adminB)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = pool.Exec(cleanup, "DELETE FROM targets WHERE organisation_id IN ($1, $2)", orgA, orgB)
		_, _ = pool.Exec(cleanup, "DELETE FROM users WHERE organisation_id IN ($1, $2)", orgA, orgB)
		_, _ = pool.Exec(cleanup, "DELETE FROM organisations WHERE id IN ($1, $2)", orgA, orgB)
	})

	repository := NewRepository(pool)
	memberContext := auth.WithUser(ctx, auth.User{ID: memberA, OrganisationID: orgA, Role: auth.RoleMember})
	created, err := repository.Create(memberContext, CreateParams{
		DisplayName: "Tenant target", OriginalURL: "https://example.com/audit",
		NormalisedURL: "https://example.com/audit", Hostname: "example.com",
		Environment: "test", AuthorisationConfirmed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.OrganisationID != orgA || created.OwnerUserID != memberA {
		t.Fatalf("server ownership = %#v", created)
	}

	assertTargetHidden(t, repository, auth.WithUser(ctx, auth.User{
		ID: memberB, OrganisationID: orgA, Role: auth.RoleMember,
	}), created.PublicID)
	assertTargetHidden(t, repository, auth.WithUser(ctx, auth.User{
		ID: adminB, OrganisationID: orgB, Role: auth.RoleAdmin,
	}), created.PublicID)
	if _, err := repository.GetByPublicID(auth.WithUser(ctx, auth.User{
		ID: adminA, OrganisationID: orgA, Role: auth.RoleAdmin,
	}), created.PublicID); err != nil {
		t.Fatalf("same-organisation admin denied: %v", err)
	}
}

func assertTargetHidden(t *testing.T, repository *Repository, ctx context.Context, id uuid.UUID) {
	t.Helper()
	if _, err := repository.GetByPublicID(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant GetByPublicID error = %v", err)
	}
	if err := repository.DeleteByPublicID(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant DeleteByPublicID error = %v", err)
	}
}

func insertTenantFixtures(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	orgA, orgB, memberA, memberB, adminA, adminB uuid.UUID,
) {
	t.Helper()
	for id, name := range map[uuid.UUID]string{orgA: "Tenant A " + orgA.String(), orgB: "Tenant B " + orgB.String()} {
		if _, err := pool.Exec(ctx, "INSERT INTO organisations (id, name) VALUES ($1, $2)", id, name); err != nil {
			t.Fatal(err)
		}
	}
	users := []struct {
		id, organisationID uuid.UUID
		role               auth.Role
	}{{memberA, orgA, auth.RoleMember}, {memberB, orgA, auth.RoleMember}, {adminA, orgA, auth.RoleAdmin}, {adminB, orgB, auth.RoleAdmin}}
	for _, user := range users {
		if _, err := pool.Exec(ctx,
			`INSERT INTO users (id, organisation_id, email, display_name, password_hash, role)
			 VALUES ($1, $2, $3, 'Tenant fixture', 'unused-test-hash', $4)`,
			user.id, user.organisationID, user.id.String()+"@example.com", user.role,
		); err != nil {
			t.Fatal(err)
		}
	}
}
