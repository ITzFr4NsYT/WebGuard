package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
)

const csrfHeader = "X-CSRF-Token"

type CookieSettings struct {
	Name     string
	Domain   string
	Secure   bool
	SameSite http.SameSite
	MaxAge   time.Duration
}

type AuthHandler struct {
	service *auth.Service
	cookie  CookieSettings
	logger  *slog.Logger
	limits  RateLimits
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type createUserRequest struct {
	Email    string    `json:"email"`
	Password string    `json:"password"`
	Role     auth.Role `json:"role"`
}

type userResponse struct {
	PublicID         string    `json:"publicId"`
	Email            string    `json:"email"`
	Role             auth.Role `json:"role"`
	OrganisationName string    `json:"organisationName"`
}

type sessionResponse struct {
	User      userResponse `json:"user"`
	CSRFToken string       `json:"csrfToken"`
}

type userListResponse struct {
	Users []userResponse `json:"users"`
}

type authSessionContextKey struct{}

func NewAuthHandler(service *auth.Service, cookie CookieSettings, logger *slog.Logger) *AuthHandler {
	return NewAuthHandlerWithRateLimits(service, cookie, RateLimits{}, logger)
}

func NewAuthHandlerWithRateLimits(
	service *auth.Service,
	cookie CookieSettings,
	limits RateLimits,
	logger *slog.Logger,
) *AuthHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuthHandler{service: service, cookie: cookie, logger: logger, limits: limits}
}

func (handler *AuthHandler) Login(w http.ResponseWriter, request *http.Request) {
	var input loginRequest
	if err := decodeJSON(w, request, &input); err != nil {
		writeError(w, request, http.StatusBadRequest, "INVALID_REQUEST", "Request body must be valid")
		return
	}
	if allowed, retryAfter := handler.limits.allowLoginIP(request); !allowed {
		writeRateLimit(
			w,
			request,
			retryAfter,
			"LOGIN_RATE_LIMITED",
			"Too many sign-in attempts; try again later",
		)
		return
	}
	credentials, err := handler.service.Authenticate(request.Context(), input.Email, input.Password)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			if allowed, retryAfter := handler.limits.recordLoginFailure(input.Email); !allowed {
				writeRateLimit(
					w,
					request,
					retryAfter,
					"LOGIN_RATE_LIMITED",
					"Too many sign-in attempts; try again later",
				)
				return
			}
			writeError(w, request, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Email or password is invalid")
			return
		}
		handler.internalError(w, request, "login failed")
		return
	}
	http.SetCookie(w, handler.sessionCookie(credentials.Token, int(handler.cookie.MaxAge.Seconds())))
	writeJSON(w, http.StatusOK, toSessionResponse(credentials.Session.User, credentials.CSRFToken))
}

func (handler *AuthHandler) Session(w http.ResponseWriter, request *http.Request) {
	session := sessionFromContext(request)
	csrfToken, err := handler.service.RefreshCSRF(request.Context(), session)
	if err != nil {
		handler.internalError(w, request, "session refresh failed")
		return
	}
	writeJSON(w, http.StatusOK, toSessionResponse(session.User, csrfToken))
}

func (handler *AuthHandler) Logout(w http.ResponseWriter, request *http.Request) {
	cookie, _ := request.Cookie(handler.cookie.Name)
	if cookie == nil || handler.service.RevokeSession(request.Context(), cookie.Value) != nil {
		writeError(w, request, http.StatusUnauthorized, "AUTHENTICATION_REQUIRED", "Authentication is required")
		return
	}
	http.SetCookie(w, handler.sessionCookie("", -1))
	w.WriteHeader(http.StatusNoContent)
}

func (handler *AuthHandler) ListUsers(w http.ResponseWriter, request *http.Request) {
	users, err := handler.service.ListUsers(request.Context(), userFromRequest(request))
	if err != nil {
		handler.writeAdminError(w, request, err)
		return
	}
	response := make([]userResponse, 0, len(users))
	for _, user := range users {
		response = append(response, toUserResponse(user))
	}
	writeJSON(w, http.StatusOK, userListResponse{Users: response})
}

func (handler *AuthHandler) CreateUser(w http.ResponseWriter, request *http.Request) {
	var input createUserRequest
	if err := decodeJSON(w, request, &input); err != nil {
		writeError(w, request, http.StatusBadRequest, "INVALID_REQUEST", "Request body must be valid")
		return
	}
	user, err := handler.service.CreateUser(
		request.Context(), userFromRequest(request), input.Email, input.Password, input.Role,
	)
	if err != nil {
		handler.writeAdminError(w, request, err)
		return
	}
	writeJSON(w, http.StatusCreated, toUserResponse(user))
}

func (handler *AuthHandler) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		cookie, err := request.Cookie(handler.cookie.Name)
		if err != nil {
			writeError(w, request, http.StatusUnauthorized, "AUTHENTICATION_REQUIRED", "Authentication is required")
			return
		}
		session, err := handler.service.ValidateSession(request.Context(), cookie.Value)
		if err != nil {
			http.SetCookie(w, handler.sessionCookie("", -1))
			writeError(w, request, http.StatusUnauthorized, "AUTHENTICATION_REQUIRED", "Authentication is required")
			return
		}
		ctx := auth.WithUser(request.Context(), session.User)
		ctx = context.WithValue(ctx, authSessionContextKey{}, session)
		next.ServeHTTP(w, request.WithContext(ctx))
	})
}

func (handler *AuthHandler) RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if err := handler.service.RequireCSRF(sessionFromContext(request), request.Header.Get(csrfHeader)); err != nil {
			writeError(w, request, http.StatusForbidden, "CSRF_TOKEN_INVALID", "CSRF token is invalid")
			return
		}
		next.ServeHTTP(w, request)
	})
}

func (handler *AuthHandler) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		user := userFromRequest(request)
		if err := auth.RequireAdmin(user, user.OrganisationID); err != nil {
			writeError(w, request, http.StatusForbidden, "FORBIDDEN", "Operation is not permitted")
			return
		}
		next.ServeHTTP(w, request)
	})
}

func (handler *AuthHandler) sessionCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: handler.cookie.Name, Value: value, Path: "/", Domain: handler.cookie.Domain,
		MaxAge: maxAge, HttpOnly: true, Secure: handler.cookie.Secure, SameSite: handler.cookie.SameSite,
	}
}

func (handler *AuthHandler) writeAdminError(w http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, auth.ErrForbidden):
		writeError(w, request, http.StatusForbidden, "FORBIDDEN", "Operation is not permitted")
	case errors.Is(err, auth.ErrEmailConflict):
		writeError(w, request, http.StatusConflict, "EMAIL_CONFLICT", "Email is already registered")
	default:
		if strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "email") ||
			strings.Contains(err.Error(), "role") {
			writeError(w, request, http.StatusBadRequest, "INVALID_USER", "User details are invalid")
			return
		}
		handler.internalError(w, request, "admin user operation failed")
	}
}

func (handler *AuthHandler) internalError(w http.ResponseWriter, request *http.Request, message string) {
	handler.logger.Error(message, "request_id", requestIDFromContext(request.Context()))
	writeError(w, request, http.StatusInternalServerError, "INTERNAL_ERROR", "The request could not be completed")
}

func userFromRequest(request *http.Request) auth.User {
	user, _ := auth.UserFromContext(request.Context())
	return user
}

func sessionFromContext(request *http.Request) auth.Session {
	session, _ := request.Context().Value(authSessionContextKey{}).(auth.Session)
	return session
}

func toSessionResponse(user auth.User, csrfToken string) sessionResponse {
	return sessionResponse{User: toUserResponse(user), CSRFToken: csrfToken}
}

func toUserResponse(user auth.User) userResponse {
	return userResponse{
		PublicID: user.ID.String(), Email: user.Email, Role: user.Role,
		OrganisationName: user.OrganisationName,
	}
}
