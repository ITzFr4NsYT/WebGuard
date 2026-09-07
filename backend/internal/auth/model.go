package auth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

type Role string

const (
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrInvalidSession     = errors.New("invalid or expired session")
	ErrInvalidCSRFToken   = errors.New("invalid CSRF token")
	ErrForbidden          = errors.New("operation is not permitted")
	ErrEmailConflict      = errors.New("email is already registered")
	ErrBootstrapConflict  = errors.New("bootstrap administrator conflicts with an existing account")
)

const (
	LegacyOrganisationID = "00000000-0000-4000-8000-000000000001"
	LegacyAdminUserID    = "00000000-0000-4000-8000-000000000002"
)

type User struct {
	ID               uuid.UUID
	OrganisationID   uuid.UUID
	OrganisationName string
	Email            string
	DisplayName      string
	PasswordHash     string
	Role             Role
	DisabledAt       *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

type userContextKey struct{}

func WithUser(ctx context.Context, user User) context.Context {
	return context.WithValue(ctx, userContextKey{}, user)
}

func UserFromContext(ctx context.Context) (User, bool) {
	user, ok := ctx.Value(userContextKey{}).(User)
	return user, ok && user.ID != uuid.Nil && user.OrganisationID != uuid.Nil && user.Enabled()
}

func (u User) Enabled() bool {
	return u.DisabledAt == nil
}

func (u User) CanAdminister(organisationID uuid.UUID) bool {
	return u.Enabled() && u.Role == RoleAdmin && u.OrganisationID == organisationID
}

func (u User) CanAccess(organisationID, ownerUserID uuid.UUID) bool {
	return u.Enabled() &&
		u.OrganisationID == organisationID &&
		(u.Role == RoleAdmin || u.ID == ownerUserID)
}

type Session struct {
	ID            uuid.UUID
	UserID        uuid.UUID
	TokenHash     []byte
	CSRFTokenHash []byte
	ExpiresAt     time.Time
	RevokedAt     *time.Time
	CreatedAt     time.Time
	LastSeenAt    time.Time
	User          User
}

func (s Session) Active(now time.Time) bool {
	return s.RevokedAt == nil && s.User.Enabled() && now.Before(s.ExpiresAt)
}

type Credentials struct {
	OrganisationName string
	Email            string
	DisplayName      string
	Password         string
}

type SessionCredentials struct {
	Token     string
	CSRFToken string
	Session   Session
}

type AuditEvent struct {
	OrganisationID uuid.UUID
	ActorUserID    *uuid.UUID
	Action         string
	SubjectType    string
	SubjectID      string
	Metadata       map[string]any
	OccurredAt     time.Time
}
