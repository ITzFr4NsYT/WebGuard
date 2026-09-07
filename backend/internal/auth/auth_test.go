package auth

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPasswordHashing(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !VerifyPassword("correct horse battery staple", hash) {
		t.Fatal("correct password was rejected")
	}
	if VerifyPassword("incorrect password", hash) {
		t.Fatal("incorrect password was accepted")
	}
	if VerifyPassword("correct horse battery staple", "bootstrap-pending") {
		t.Fatal("malformed password hash was accepted")
	}
	if _, err := HashPassword("too-short"); err == nil {
		t.Fatal("short password was accepted")
	}
}

func TestOpaqueTokensAreRandomAndOnlyHashesCompare(t *testing.T) {
	first, err := NewOpaqueToken()
	if err != nil {
		t.Fatalf("generate first token: %v", err)
	}
	second, err := NewOpaqueToken()
	if err != nil {
		t.Fatalf("generate second token: %v", err)
	}
	if first == second {
		t.Fatal("generated duplicate tokens")
	}
	if bytes.Equal(HashToken(first), []byte(first)) {
		t.Fatal("token hash contains the plaintext token")
	}
	session := Session{CSRFTokenHash: HashToken(first)}
	if !ValidateCSRFToken(session, first) || ValidateCSRFToken(session, second) {
		t.Fatal("CSRF token validation returned an unexpected result")
	}
}

func TestServiceSessionLifecycle(t *testing.T) {
	now := time.Date(2026, 7, 28, 2, 0, 0, 0, time.UTC)
	passwordHash, err := HashPassword("a sufficiently strong password")
	if err != nil {
		t.Fatalf("hash fixture password: %v", err)
	}
	user := User{
		ID:             uuid.New(),
		OrganisationID: uuid.New(),
		Email:          "admin@example.com",
		PasswordHash:   passwordHash,
		Role:           RoleAdmin,
	}
	store := &memoryStore{user: user}
	service, err := NewService(store, time.Hour)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	service.now = func() time.Time { return now }

	credentials, err := service.Authenticate(
		context.Background(),
		" ADMIN@example.com ",
		"a sufficiently strong password",
	)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if credentials.Token == "" || credentials.CSRFToken == "" {
		t.Fatal("session credentials were not returned")
	}
	if bytes.Equal(store.session.TokenHash, []byte(credentials.Token)) {
		t.Fatal("store received a plaintext session token")
	}
	if credentials.Session.ExpiresAt != now.Add(time.Hour) {
		t.Fatalf("expiry = %s, want %s", credentials.Session.ExpiresAt, now.Add(time.Hour))
	}
	if err := service.RequireCSRF(credentials.Session, credentials.CSRFToken); err != nil {
		t.Fatalf("validate CSRF token: %v", err)
	}
	if err := service.RequireCSRF(credentials.Session, "wrong"); !errors.Is(err, ErrInvalidCSRFToken) {
		t.Fatalf("wrong CSRF error = %v", err)
	}
	if _, err := service.ValidateSession(context.Background(), credentials.Token); err != nil {
		t.Fatalf("validate active session: %v", err)
	}
	if err := service.RevokeSession(context.Background(), credentials.Token); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if _, err := service.ValidateSession(context.Background(), credentials.Token); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("revoked session error = %v", err)
	}
	if len(store.auditEvents) != 2 ||
		store.auditEvents[0].Action != "auth.login" ||
		store.auditEvents[1].Action != "auth.logout" {
		t.Fatalf("login audit events = %#v", store.auditEvents)
	}
}

func TestServiceRejectsInvalidAndExpiredSessions(t *testing.T) {
	store := &memoryStore{}
	service, err := NewService(store, time.Hour)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	now := time.Now().UTC()
	service.now = func() time.Time { return now }

	if _, err := service.Authenticate(context.Background(), "missing@example.com", "anything"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("missing user error = %v", err)
	}
	store.session = Session{
		TokenHash: HashToken("expired"),
		ExpiresAt: now.Add(-time.Second),
		User:      User{DisabledAt: nil},
	}
	if _, err := service.ValidateSession(context.Background(), "expired"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expired session error = %v", err)
	}
}

func TestBootstrapAndRoleAuthorisation(t *testing.T) {
	store := &memoryStore{}
	service, err := NewService(store, time.Hour)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	admin, err := service.BootstrapAdmin(context.Background(), Credentials{
		OrganisationName: " Example ",
		Email:            " ADMIN@EXAMPLE.COM ",
		DisplayName:      " Administrator ",
		Password:         "bootstrap password value",
	})
	if err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	if admin.Email != "admin@example.com" || !VerifyPassword("bootstrap password value", admin.PasswordHash) {
		t.Fatalf("unexpected bootstrap user: %#v", admin)
	}

	member := User{ID: uuid.New(), OrganisationID: admin.OrganisationID, Role: RoleMember}
	if err := AuthorizeObject(member, member.OrganisationID, member.ID); err != nil {
		t.Fatalf("member denied own object: %v", err)
	}
	if err := AuthorizeObject(member, member.OrganisationID, uuid.New()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("member cross-owner error = %v", err)
	}
	if err := RequireAdmin(member, member.OrganisationID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("member admin error = %v", err)
	}
	if err := RequireAdmin(admin, admin.OrganisationID); err != nil {
		t.Fatalf("admin denied own organisation: %v", err)
	}
	if err := AuthorizeObject(admin, uuid.New(), uuid.New()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin cross-organisation error = %v", err)
	}
}

func TestAdminCreatesSameOrganisationUserWithAuditEvent(t *testing.T) {
	admin := User{
		ID: uuid.New(), OrganisationID: uuid.New(), OrganisationName: "Example",
		Email: "admin@example.com", Role: RoleAdmin,
	}
	store := &memoryStore{user: admin}
	service, err := NewService(store, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	created, err := service.CreateUser(
		context.Background(), admin, " MEMBER@EXAMPLE.COM ", "member password value", RoleMember,
	)
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if created.OrganisationID != admin.OrganisationID || created.Email != "member@example.com" ||
		created.Role != RoleMember || !VerifyPassword("member password value", created.PasswordHash) {
		t.Fatalf("created user = %#v", created)
	}
	if len(store.auditEvents) != 1 || store.auditEvents[0].Action != "auth.user_created" ||
		store.auditEvents[0].ActorUserID == nil || *store.auditEvents[0].ActorUserID != admin.ID {
		t.Fatalf("audit events = %#v", store.auditEvents)
	}
	if _, err := service.CreateUser(
		context.Background(),
		User{ID: uuid.New(), OrganisationID: admin.OrganisationID, Role: RoleMember},
		"other@example.com",
		"member password value",
		RoleMember,
	); !errors.Is(err, ErrForbidden) {
		t.Fatalf("member CreateUser() error = %v", err)
	}
}

type memoryStore struct {
	user        User
	session     Session
	auditEvents []AuditEvent
}

func (s *memoryStore) BootstrapAdmin(_ context.Context, credentials Credentials, hash string) (User, error) {
	s.user = User{
		ID:             uuid.MustParse(LegacyAdminUserID),
		OrganisationID: uuid.MustParse(LegacyOrganisationID),
		Email:          credentials.Email,
		DisplayName:    credentials.DisplayName,
		PasswordHash:   hash,
		Role:           RoleAdmin,
	}
	return s.user, nil
}

func (s *memoryStore) FindUserByEmail(_ context.Context, email string) (User, error) {
	if s.user.Email != email {
		return User{}, ErrNotFound
	}
	return s.user, nil
}

func (s *memoryStore) ListUsers(_ context.Context, organisationID uuid.UUID) ([]User, error) {
	if s.user.OrganisationID != organisationID {
		return []User{}, nil
	}
	return []User{s.user}, nil
}

func (s *memoryStore) CreateUser(_ context.Context, user User, event AuditEvent) (User, error) {
	s.user = user
	event.SubjectID = user.ID.String()
	s.auditEvents = append(s.auditEvents, event)
	return user, nil
}

func (s *memoryStore) CreateSession(_ context.Context, session Session, event AuditEvent) (Session, error) {
	session.ID = uuid.New()
	s.session = session
	event.SubjectID = session.ID.String()
	s.auditEvents = append(s.auditEvents, event)
	return session, nil
}

func (s *memoryStore) FindSessionByTokenHash(_ context.Context, hash []byte) (Session, error) {
	if !bytes.Equal(s.session.TokenHash, hash) {
		return Session{}, ErrNotFound
	}
	return s.session, nil
}

func (s *memoryStore) UpdateSessionCSRF(_ context.Context, sessionID uuid.UUID, hash []byte) error {
	if s.session.ID != sessionID {
		return ErrNotFound
	}
	s.session.CSRFTokenHash = hash
	return nil
}

func (s *memoryStore) RevokeSession(
	_ context.Context,
	hash []byte,
	at time.Time,
	event AuditEvent,
) error {
	if !bytes.Equal(s.session.TokenHash, hash) || s.session.RevokedAt != nil {
		return ErrNotFound
	}
	s.session.RevokedAt = &at
	s.auditEvents = append(s.auditEvents, event)
	return nil
}

func (s *memoryStore) RecordAuditEvent(_ context.Context, event AuditEvent) error {
	s.auditEvents = append(s.auditEvents, event)
	return nil
}
