package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/database"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

func TestPhase19AuthenticatedRouterPostgresOwnership(t *testing.T) {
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
	t.Cleanup(pool.Close)

	password := "phase 19 integration password"
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("hash fixture password: %v", err)
	}
	organisationID, otherOrganisationID := uuid.New(), uuid.New()
	actorID, peerID, outsiderID := uuid.New(), uuid.New(), uuid.New()
	suffix := actorID.String()
	actor := auth.User{
		ID: actorID, OrganisationID: organisationID, OrganisationName: "Phase 19 primary " + suffix,
		Email: "phase19-actor-" + suffix + "@example.invalid", DisplayName: "Phase 19 actor",
		PasswordHash: passwordHash, Role: auth.RoleMember,
	}
	peer := auth.User{
		ID: peerID, OrganisationID: organisationID, OrganisationName: actor.OrganisationName,
		Email: "phase19-peer-" + suffix + "@example.invalid", DisplayName: "Phase 19 peer",
		PasswordHash: passwordHash, Role: auth.RoleMember,
	}
	outsider := auth.User{
		ID: outsiderID, OrganisationID: otherOrganisationID, OrganisationName: "Phase 19 external " + suffix,
		Email: "phase19-outsider-" + suffix + "@example.invalid", DisplayName: "Phase 19 outsider",
		PasswordHash: passwordHash, Role: auth.RoleMember,
	}
	if _, err := pool.Exec(
		ctx,
		`INSERT INTO organisations (id, name) VALUES ($1, $2), ($3, $4)`,
		organisationID, actor.OrganisationName, otherOrganisationID, outsider.OrganisationName,
	); err != nil {
		t.Fatalf("insert organisation fixtures: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		for _, statement := range []string{
			`DELETE FROM targets WHERE organisation_id IN ($1, $2)`,
			`DELETE FROM audit_events WHERE organisation_id IN ($1, $2)`,
			`DELETE FROM users WHERE organisation_id IN ($1, $2)`,
			`DELETE FROM organisations WHERE id IN ($1, $2)`,
		} {
			if _, cleanupErr := pool.Exec(cleanupCtx, statement, organisationID, otherOrganisationID); cleanupErr != nil {
				t.Errorf("clean Phase 19 fixtures: %v", cleanupErr)
			}
		}
	})
	if _, err := pool.Exec(
		ctx,
		`INSERT INTO users (
		     id, organisation_id, email, display_name, password_hash, role
		 ) VALUES
		     ($1, $2, $3, $4, $5, $6),
		     ($7, $8, $9, $10, $11, $12),
		     ($13, $14, $15, $16, $17, $18)`,
		actor.ID, actor.OrganisationID, actor.Email, actor.DisplayName, actor.PasswordHash, actor.Role,
		peer.ID, peer.OrganisationID, peer.Email, peer.DisplayName, peer.PasswordHash, peer.Role,
		outsider.ID, outsider.OrganisationID, outsider.Email, outsider.DisplayName,
		outsider.PasswordHash, outsider.Role,
	); err != nil {
		t.Fatalf("insert user fixtures: %v", err)
	}

	targetRepository := target.NewAuthenticatedRepository(pool)
	scanRepository := scan.NewAuthenticatedRepository(pool)
	ownTarget, ownScan := seedPhase19CompletedScan(t, ctx, targetRepository, scanRepository, actor, "actor-"+suffix)
	peerTarget, peerScan := seedPhase19CompletedScan(t, ctx, targetRepository, scanRepository, peer, "peer-"+suffix)
	outsiderTarget, outsiderScan := seedPhase19CompletedScan(
		t, ctx, targetRepository, scanRepository, outsider, "outsider-"+suffix,
	)

	authStore, err := auth.NewPostgresStore(pool)
	if err != nil {
		t.Fatalf("new auth store: %v", err)
	}
	authService, err := auth.NewService(authStore, time.Hour)
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}
	const cookieName = "phase19_integration_session"
	router := NewAuthenticatedRouter(
		pool,
		targetRepository,
		scanRepository,
		defaultAPIScanRunner(),
		authService,
		CookieSettings{
			Name: cookieName, SameSite: http.SameSiteStrictMode, MaxAge: time.Hour,
		},
		time.Second,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	client := &http.Client{Jar: jar}

	loginPayload, err := json.Marshal(loginRequest{Email: actor.Email, Password: password})
	if err != nil {
		t.Fatalf("encode login: %v", err)
	}
	loginResponse, err := client.Post(
		server.URL+"/api/v1/auth/login",
		"application/json",
		bytes.NewReader(loginPayload),
	)
	if err != nil {
		t.Fatalf("login request: %v", err)
	}
	loginBody := readPhase19Response(t, loginResponse)
	if loginResponse.StatusCode != http.StatusOK {
		t.Fatalf("login status=%d body=%s", loginResponse.StatusCode, loginBody)
	}
	var session sessionResponse
	if err := json.Unmarshal(loginBody, &session); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if session.User.PublicID != actor.ID.String() || session.CSRFToken == "" {
		t.Fatalf("login session = %#v", session)
	}
	cookies := loginResponse.Cookies()
	if len(cookies) != 1 || cookies[0].Name != cookieName || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("login cookies = %#v", cookies)
	}

	logoutWithoutCSRF, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/auth/logout", nil)
	if err != nil {
		t.Fatalf("create CSRF request: %v", err)
	}
	csrfResponse, err := client.Do(logoutWithoutCSRF)
	if err != nil {
		t.Fatalf("CSRF request: %v", err)
	}
	csrfBody := readPhase19Response(t, csrfResponse)
	if csrfResponse.StatusCode != http.StatusForbidden ||
		!strings.Contains(string(csrfBody), "CSRF_TOKEN_INVALID") {
		t.Fatalf("logout without CSRF status=%d body=%s", csrfResponse.StatusCode, csrfBody)
	}

	inaccessible := []struct {
		name   string
		target target.Target
		scan   scan.Scan
		marker string
	}{
		{name: "same organisation peer", target: peerTarget, scan: peerScan, marker: "peer-" + suffix},
		{name: "different organisation", target: outsiderTarget, scan: outsiderScan, marker: "outsider-" + suffix},
	}
	for _, fixture := range inaccessible {
		t.Run(fixture.name, func(t *testing.T) {
			assertPhase19NotFound(
				t, client, server.URL+"/api/v1/targets/"+fixture.target.PublicID.String(), fixture.marker,
			)
			assertPhase19NotFound(
				t, client, server.URL+"/api/v1/scans/"+fixture.scan.PublicID.String(), fixture.marker,
			)
			assertPhase19NotFound(
				t, client, server.URL+"/api/v1/scans/"+fixture.scan.PublicID.String()+"/export.json",
				fixture.marker,
			)
			assertPhase19NotFound(
				t,
				client,
				fmt.Sprintf(
					"%s/api/v1/scans/compare?base=%s&current=%s",
					server.URL, ownScan.PublicID, fixture.scan.PublicID,
				),
				fixture.marker,
			)
		})
	}

	ownExport, err := client.Get(server.URL + "/api/v1/scans/" + ownScan.PublicID.String() + "/export.json")
	if err != nil {
		t.Fatalf("own export request: %v", err)
	}
	ownExportBody := readPhase19Response(t, ownExport)
	if ownExport.StatusCode != http.StatusOK ||
		!strings.Contains(string(ownExportBody), ownScan.PublicID.String()) ||
		!strings.Contains(string(ownExportBody), ownTarget.PublicID.String()) {
		t.Fatalf("own export status=%d body=%s", ownExport.StatusCode, ownExportBody)
	}
}

func seedPhase19CompletedScan(
	t *testing.T,
	ctx context.Context,
	targets *target.Repository,
	scans *scan.Repository,
	user auth.User,
	marker string,
) (target.Target, scan.Scan) {
	t.Helper()
	ownedContext := auth.WithUser(ctx, user)
	params, err := target.NewCreateParams(target.RegistrationInput{
		DisplayName: marker, URL: "https://" + marker + ".example.invalid/audit",
		Environment: "integration", AuthorisationConfirmed: true,
	})
	if err != nil {
		t.Fatalf("build %s target: %v", marker, err)
	}
	targetItem, err := targets.Create(ownedContext, params)
	if err != nil {
		t.Fatalf("create %s target: %v", marker, err)
	}
	scanItem, err := scans.Create(ownedContext, targetItem)
	if err != nil {
		t.Fatalf("create %s scan: %v", marker, err)
	}
	if err := scans.Finish(ownedContext, scanItem.ID, scan.Outcome{
		Status: scan.StatusCompleted, FinalURL: targetItem.NormalisedURL,
		FinalHTTPStatus: http.StatusOK,
	}); err != nil {
		t.Fatalf("finish %s scan: %v", marker, err)
	}
	completed, err := scans.GetByPublicID(ownedContext, scanItem.PublicID)
	if err != nil {
		t.Fatalf("retrieve %s scan: %v", marker, err)
	}
	return targetItem, completed
}

func assertPhase19NotFound(t *testing.T, client *http.Client, requestURL, forbiddenMarker string) {
	t.Helper()
	response, err := client.Get(requestURL)
	if err != nil {
		t.Fatalf("GET %s: %v", requestURL, err)
	}
	body := readPhase19Response(t, response)
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("GET %s status=%d body=%s", requestURL, response.StatusCode, body)
	}
	if strings.Contains(string(body), forbiddenMarker) {
		t.Fatalf("GET %s leaked inaccessible report data: %s", requestURL, body)
	}
}

func readPhase19Response(t *testing.T, response *http.Response) []byte {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return body
}
