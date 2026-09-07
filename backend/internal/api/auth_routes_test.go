package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/ratelimit"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/scan"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

func TestAuthenticatedRouterLoginSessionCSRFAndOwnership(t *testing.T) {
	password := "correct test password"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	user := auth.User{
		ID: uuid.New(), OrganisationID: uuid.New(), OrganisationName: "Example Org",
		Email: "admin@example.com", DisplayName: "Admin", PasswordHash: hash, Role: auth.RoleAdmin,
	}
	authStore := newAPIAuthStore(user)
	service, err := auth.NewService(authStore, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	targets := defaultTargetStoreStub()
	targets.create = func(ctx context.Context, params target.CreateParams) (target.Target, error) {
		identity, ok := auth.UserFromContext(ctx)
		if !ok || identity.ID != user.ID || params.Owner != nil {
			t.Fatalf("server identity/owner = %#v / %#v", identity, params.Owner)
		}
		return target.Target{
			PublicID: uuid.New(), DisplayName: params.DisplayName, OriginalURL: params.OriginalURL,
			NormalisedURL: params.NormalisedURL, Hostname: params.Hostname,
			Environment: params.Environment, AuthorisationConfirmed: true,
		}, nil
	}
	router := authenticatedTestRouter(t, targets, service)

	unauthenticated := serve(router, http.MethodGet, "/api/v1/targets")
	assertAPIError(t, unauthenticated, http.StatusUnauthorized, "AUTHENTICATION_REQUIRED")

	loginRequest := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		bytes.NewBufferString(`{"email":"admin@example.com","password":"`+password+`"}`))
	loginRequest.Header.Set("Content-Type", "application/json")
	login := httptest.NewRecorder()
	router.ServeHTTP(login, loginRequest)
	if login.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", login.Code, login.Body.String())
	}
	var loginBody sessionResponse
	decodeResponse(t, login, &loginBody)
	if loginBody.User.PublicID != user.ID.String() || loginBody.User.OrganisationName != "Example Org" ||
		loginBody.CSRFToken == "" {
		t.Fatalf("login response = %#v", loginBody)
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookies = %#v", cookies)
	}

	targetBody := `{"displayName":"Example","url":"https://example.com","environment":"test",` +
		`"owner":"attacker supplied","authorisationConfirmed":true}`
	withoutCSRF := authenticatedRequest(http.MethodPost, "/api/v1/targets", targetBody, cookies[0], "")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, withoutCSRF)
	assertAPIError(t, response, http.StatusForbidden, "CSRF_TOKEN_INVALID")

	withCSRF := authenticatedRequest(
		http.MethodPost, "/api/v1/targets", targetBody, cookies[0], loginBody.CSRFToken,
	)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, withCSRF)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}

	sessionRequest := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	sessionRequest.AddCookie(cookies[0])
	response = httptest.NewRecorder()
	router.ServeHTTP(response, sessionRequest)
	if response.Code != http.StatusOK {
		t.Fatalf("session status=%d body=%s", response.Code, response.Body.String())
	}
	var sessionBody sessionResponse
	decodeResponse(t, response, &sessionBody)
	if sessionBody.CSRFToken == "" || sessionBody.CSRFToken == loginBody.CSRFToken {
		t.Fatalf("session did not rotate CSRF token: %#v", sessionBody)
	}
}

func TestLoginRateLimitUsesAccountAndDirectPeerIP(t *testing.T) {
	hash, err := auth.HashPassword("correct test password")
	if err != nil {
		t.Fatal(err)
	}
	user := auth.User{ID: uuid.New(), Email: "admin@example.com", PasswordHash: hash, Role: auth.RoleAdmin}
	service, err := auth.NewService(newAPIAuthStore(user), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAuthHandlerWithRateLimits(
		service,
		CookieSettings{Name: "test_session", MaxAge: time.Hour},
		RateLimits{
			Limiter:       ratelimit.New(100),
			LoginAttempts: 1,
			LoginWindow:   time.Minute,
		},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	login := withRequestID(http.HandlerFunc(handler.Login))

	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		bytes.NewBufferString(`{"email":"ADMIN@example.com","password":"wrong password"}`),
	)
	request.RemoteAddr = "192.0.2.10:4321"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	login.ServeHTTP(response, request)
	assertAPIError(t, response, http.StatusUnauthorized, "INVALID_CREDENTIALS")

	// A valid credential from another direct peer is not locked out by failures
	// against the account bucket.
	request = httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		bytes.NewBufferString(`{"email":"admin@example.com","password":"correct test password"}`),
	)
	request.RemoteAddr = "192.0.2.11:9876"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Forwarded-For", "198.51.100.20")
	response = httptest.NewRecorder()
	login.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("valid login status = %d, body = %s", response.Code, response.Body.String())
	}

	// A further invalid attempt is still rejected by the account failure bucket.
	request = httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		bytes.NewBufferString(`{"email":"admin@example.com","password":"wrong again"}`),
	)
	request.RemoteAddr = "192.0.2.12:9876"
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	login.ServeHTTP(response, request)
	assertAPIError(t, response, http.StatusTooManyRequests, "LOGIN_RATE_LIMITED")
	if response.Header().Get("Retry-After") == "" {
		t.Fatal("rate-limited login response omitted Retry-After")
	}
}

func TestAuthenticatedRouterAdminAndExportIDOR(t *testing.T) {
	hash, _ := auth.HashPassword("correct test password")
	member := auth.User{
		ID: uuid.New(), OrganisationID: uuid.New(), OrganisationName: "Member Org",
		Email: "member@example.com", PasswordHash: hash, Role: auth.RoleMember,
	}
	store := newAPIAuthStore(member)
	service, err := auth.NewService(store, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := service.Authenticate(context.Background(), member.Email, "correct test password")
	if err != nil {
		t.Fatal(err)
	}
	router := authenticatedTestRouter(t, defaultTargetStoreStub(), service)
	cookie := &http.Cookie{Name: "test_session", Value: credentials.Token}

	adminRequest := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", nil)
	adminRequest.AddCookie(cookie)
	adminResponse := httptest.NewRecorder()
	router.ServeHTTP(adminResponse, adminRequest)
	assertAPIError(t, adminResponse, http.StatusForbidden, "FORBIDDEN")

	exportRequest := httptest.NewRequest(
		http.MethodGet, "/api/v1/scans/"+uuid.NewString()+"/export.json", nil,
	)
	exportRequest.AddCookie(cookie)
	exportResponse := httptest.NewRecorder()
	router.ServeHTTP(exportResponse, exportRequest)
	assertAPIError(t, exportResponse, http.StatusNotFound, "SCAN_NOT_FOUND")
}

func authenticatedTestRouter(t *testing.T, targets targetStore, service *auth.Service) http.Handler {
	t.Helper()
	scans := defaultAPIScanStore()
	scans.get = func(ctx context.Context, _ uuid.UUID) (scan.Scan, error) {
		if _, ok := auth.UserFromContext(ctx); !ok {
			t.Fatal("export repository did not receive authenticated context")
		}
		return scan.Scan{}, scan.ErrNotFound
	}
	return NewAuthenticatedRouter(
		pingerFunc(func(context.Context) error { return nil }), targets, scans,
		defaultAPIScanRunner(), service,
		CookieSettings{
			Name: "test_session", Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: time.Hour,
		},
		time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
}

func authenticatedRequest(method, path, body string, cookie *http.Cookie, csrf string) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		request.Header.Set(csrfHeader, csrf)
	}
	request.AddCookie(cookie)
	return request
}

type apiAuthStore struct {
	user     auth.User
	sessions map[string]auth.Session
}

func newAPIAuthStore(user auth.User) *apiAuthStore {
	return &apiAuthStore{user: user, sessions: make(map[string]auth.Session)}
}

func (*apiAuthStore) BootstrapAdmin(context.Context, auth.Credentials, string) (auth.User, error) {
	return auth.User{}, errors.New("not implemented")
}

func (store *apiAuthStore) FindUserByEmail(_ context.Context, email string) (auth.User, error) {
	if email != store.user.Email {
		return auth.User{}, auth.ErrNotFound
	}
	return store.user, nil
}

func (store *apiAuthStore) ListUsers(_ context.Context, organisationID uuid.UUID) ([]auth.User, error) {
	if organisationID != store.user.OrganisationID {
		return []auth.User{}, nil
	}
	return []auth.User{store.user}, nil
}

func (*apiAuthStore) CreateUser(_ context.Context, user auth.User, _ auth.AuditEvent) (auth.User, error) {
	return user, nil
}

func (store *apiAuthStore) CreateSession(
	_ context.Context, session auth.Session, _ auth.AuditEvent,
) (auth.Session, error) {
	session.ID = uuid.New()
	session.User = store.user
	store.sessions[string(session.TokenHash)] = session
	return session, nil
}

func (store *apiAuthStore) FindSessionByTokenHash(_ context.Context, hash []byte) (auth.Session, error) {
	session, ok := store.sessions[string(hash)]
	if !ok {
		return auth.Session{}, auth.ErrNotFound
	}
	return session, nil
}

func (store *apiAuthStore) UpdateSessionCSRF(_ context.Context, sessionID uuid.UUID, hash []byte) error {
	for key, session := range store.sessions {
		if session.ID == sessionID {
			session.CSRFTokenHash = append([]byte(nil), hash...)
			store.sessions[key] = session
			return nil
		}
	}
	return auth.ErrNotFound
}

func (store *apiAuthStore) RevokeSession(
	_ context.Context, hash []byte, at time.Time, _ auth.AuditEvent,
) error {
	key := string(hash)
	session, ok := store.sessions[key]
	if !ok {
		return auth.ErrNotFound
	}
	session.RevokedAt = &at
	store.sessions[key] = session
	return nil
}

func (*apiAuthStore) RecordAuditEvent(context.Context, auth.AuditEvent) error { return nil }
