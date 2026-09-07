package auth

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrNotFound = errors.New("auth record not found")

type Store interface {
	BootstrapAdmin(context.Context, Credentials, string) (User, error)
	FindUserByEmail(context.Context, string) (User, error)
	ListUsers(context.Context, uuid.UUID) ([]User, error)
	CreateUser(context.Context, User, AuditEvent) (User, error)
	CreateSession(context.Context, Session, AuditEvent) (Session, error)
	FindSessionByTokenHash(context.Context, []byte) (Session, error)
	UpdateSessionCSRF(context.Context, uuid.UUID, []byte) error
	RevokeSession(context.Context, []byte, time.Time, AuditEvent) error
	RecordAuditEvent(context.Context, AuditEvent) error
}

func (s *Service) RefreshCSRF(ctx context.Context, session Session) (string, error) {
	token, err := NewOpaqueToken()
	if err != nil {
		return "", err
	}
	if err := s.store.UpdateSessionCSRF(ctx, session.ID, HashToken(token)); err != nil {
		return "", fmt.Errorf("refresh CSRF token: %w", err)
	}
	return token, nil
}

func (s *Service) ListUsers(ctx context.Context, actor User) ([]User, error) {
	if err := RequireAdmin(actor, actor.OrganisationID); err != nil {
		return nil, err
	}
	return s.store.ListUsers(ctx, actor.OrganisationID)
}

func (s *Service) CreateUser(ctx context.Context, actor User, email, password string, role Role) (User, error) {
	if err := RequireAdmin(actor, actor.OrganisationID); err != nil {
		return User{}, err
	}
	email = normaliseEmail(email)
	if !validEmail(email) {
		return User{}, errors.New("email must be valid")
	}
	if role != RoleAdmin && role != RoleMember {
		return User{}, errors.New("role must be admin or member")
	}
	passwordHash, err := HashPassword(password)
	if err != nil {
		return User{}, err
	}
	now := s.now().UTC()
	user, err := s.store.CreateUser(ctx, User{
		ID:               uuid.New(),
		OrganisationID:   actor.OrganisationID,
		OrganisationName: actor.OrganisationName,
		Email:            email,
		DisplayName:      email,
		PasswordHash:     passwordHash,
		Role:             role,
		CreatedAt:        now,
		UpdatedAt:        now,
	}, AuditEvent{
		OrganisationID: actor.OrganisationID,
		ActorUserID:    &actor.ID,
		Action:         "auth.user_created",
		SubjectType:    "user",
		OccurredAt:     now,
		Metadata:       map[string]any{"role": role},
	})
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

type Service struct {
	store             Store
	sessionTTL        time.Duration
	dummyPasswordHash string
	now               func() time.Time
}

func NewService(store Store, sessionTTL time.Duration) (*Service, error) {
	if store == nil {
		return nil, errors.New("auth store is required")
	}
	if sessionTTL < 5*time.Minute || sessionTTL > 30*24*time.Hour {
		return nil, errors.New("session duration must be between 5m and 720h")
	}
	dummyHash, err := HashPassword("webguard authentication timing value")
	if err != nil {
		return nil, fmt.Errorf("prepare authentication timing hash: %w", err)
	}
	return &Service{
		store:             store,
		sessionTTL:        sessionTTL,
		dummyPasswordHash: dummyHash,
		now:               time.Now,
	}, nil
}

func (s *Service) BootstrapAdmin(ctx context.Context, credentials Credentials) (User, error) {
	credentials.OrganisationName = strings.TrimSpace(credentials.OrganisationName)
	credentials.DisplayName = strings.TrimSpace(credentials.DisplayName)
	credentials.Email = normaliseEmail(credentials.Email)
	if credentials.OrganisationName == "" || len(credentials.OrganisationName) > 200 {
		return User{}, errors.New("bootstrap organisation name must contain 1 to 200 characters")
	}
	if credentials.DisplayName == "" || len(credentials.DisplayName) > 200 {
		return User{}, errors.New("bootstrap display name must contain 1 to 200 characters")
	}
	if !validEmail(credentials.Email) {
		return User{}, errors.New("bootstrap email must be valid")
	}
	passwordHash, err := HashPassword(credentials.Password)
	if err != nil {
		return User{}, fmt.Errorf("bootstrap password: %w", err)
	}
	user, err := s.store.BootstrapAdmin(ctx, credentials, passwordHash)
	if err != nil {
		return User{}, fmt.Errorf("bootstrap administrator: %w", err)
	}
	return user, nil
}

func (s *Service) Authenticate(ctx context.Context, email, password string) (SessionCredentials, error) {
	user, err := s.store.FindUserByEmail(ctx, normaliseEmail(email))
	passwordHash := user.PasswordHash
	if err != nil {
		passwordHash = s.dummyPasswordHash
	}
	passwordMatches := VerifyPassword(password, passwordHash)
	if err != nil || !user.Enabled() || !passwordMatches {
		return SessionCredentials{}, ErrInvalidCredentials
	}

	token, err := NewOpaqueToken()
	if err != nil {
		return SessionCredentials{}, err
	}
	csrfToken, err := NewOpaqueToken()
	if err != nil {
		return SessionCredentials{}, err
	}
	now := s.now().UTC()
	session, err := s.store.CreateSession(ctx, Session{
		UserID:        user.ID,
		TokenHash:     HashToken(token),
		CSRFTokenHash: HashToken(csrfToken),
		ExpiresAt:     now.Add(s.sessionTTL),
		CreatedAt:     now,
		LastSeenAt:    now,
		User:          user,
	}, AuditEvent{
		OrganisationID: user.OrganisationID,
		ActorUserID:    &user.ID,
		Action:         "auth.login",
		SubjectType:    "session",
		OccurredAt:     now,
	})
	if err != nil {
		return SessionCredentials{}, fmt.Errorf("create session: %w", err)
	}
	return SessionCredentials{Token: token, CSRFToken: csrfToken, Session: session}, nil
}

func (s *Service) ValidateSession(ctx context.Context, token string) (Session, error) {
	if token == "" {
		return Session{}, ErrInvalidSession
	}
	session, err := s.store.FindSessionByTokenHash(ctx, HashToken(token))
	if err != nil || !session.Active(s.now().UTC()) {
		return Session{}, ErrInvalidSession
	}
	return session, nil
}

func (s *Service) RequireCSRF(session Session, token string) error {
	if !ValidateCSRFToken(session, token) {
		return ErrInvalidCSRFToken
	}
	return nil
}

func (s *Service) RevokeSession(ctx context.Context, token string) error {
	if token == "" {
		return ErrInvalidSession
	}
	now := s.now().UTC()
	tokenHash := HashToken(token)
	session, err := s.store.FindSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		return ErrInvalidSession
	}
	if err := s.store.RevokeSession(ctx, tokenHash, now, AuditEvent{
		OrganisationID: session.User.OrganisationID,
		ActorUserID:    &session.User.ID,
		Action:         "auth.logout",
		SubjectType:    "session",
		SubjectID:      session.ID.String(),
		OccurredAt:     now,
	}); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrInvalidSession
		}
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

func AuthorizeObject(user User, organisationID, ownerUserID uuid.UUID) error {
	if !user.CanAccess(organisationID, ownerUserID) {
		return ErrForbidden
	}
	return nil
}

func RequireAdmin(user User, organisationID uuid.UUID) error {
	if !user.CanAdminister(organisationID) {
		return ErrForbidden
	}
	return nil
}

func normaliseEmail(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func validEmail(value string) bool {
	if value == "" || len(value) > 254 || strings.ContainsAny(value, "\r\n") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && strings.Contains(value, "@")
}
