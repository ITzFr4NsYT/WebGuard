package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

type targetStoreStub struct {
	create func(context.Context, target.CreateParams) (target.Target, error)
	list   func(context.Context) ([]target.Target, error)
	get    func(context.Context, uuid.UUID) (target.Target, error)
	delete func(context.Context, uuid.UUID) error
}

func (stub targetStoreStub) Create(ctx context.Context, params target.CreateParams) (target.Target, error) {
	return stub.create(ctx, params)
}

func (stub targetStoreStub) List(ctx context.Context) ([]target.Target, error) {
	return stub.list(ctx)
}

func (stub targetStoreStub) GetByPublicID(ctx context.Context, id uuid.UUID) (target.Target, error) {
	return stub.get(ctx, id)
}

func (stub targetStoreStub) DeleteByPublicID(ctx context.Context, id uuid.UUID) error {
	return stub.delete(ctx, id)
}

func TestTargetCreate(t *testing.T) {
	publicID := uuid.New()
	store := defaultTargetStoreStub()
	store.create = func(_ context.Context, params target.CreateParams) (target.Target, error) {
		if params.NormalisedURL != "https://example.com/audit" || params.Hostname != "example.com" ||
			!params.AuthorisationConfirmed {
			t.Fatalf("Create() params = %#v", params)
		}
		return target.Target{
			PublicID:               publicID,
			DisplayName:            params.DisplayName,
			OriginalURL:            params.OriginalURL,
			NormalisedURL:          params.NormalisedURL,
			Hostname:               params.Hostname,
			Environment:            params.Environment,
			Owner:                  params.Owner,
			AuthorisationConfirmed: true,
			CreatedAt:              time.Now(),
			UpdatedAt:              time.Now(),
		}, nil
	}
	handler := testRouter(store)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/targets", strings.NewReader(
		`{"displayName":"Example","url":"HTTPS://EXAMPLE.COM/audit#fragment","environment":"test","authorisationConfirmed":true}`,
	))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), publicID.String()) ||
		!strings.Contains(response.Body.String(), `"normalisedUrl":"https://example.com/audit"`) {
		t.Fatalf("body = %s", response.Body.String())
	}
	if response.Header().Get("X-Request-ID") == "" {
		t.Fatal("response did not include X-Request-ID")
	}
}

func TestTargetCreateRejectsInvalidRequests(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		wantCode    string
	}{
		{name: "missing content type", body: `{}`, wantCode: "INVALID_REQUEST"},
		{name: "unknown field", contentType: "application/json", body: `{"unknown":true}`, wantCode: "INVALID_REQUEST"},
		{name: "multiple objects", contentType: "application/json", body: `{}` + `{}`, wantCode: "INVALID_REQUEST"},
		{name: "authorisation required", contentType: "application/json", body: `{"displayName":"Example","url":"https://example.com","environment":"test"}`, wantCode: "AUTHORISATION_REQUIRED"},
		{name: "credentials rejected", contentType: "application/json", body: `{"displayName":"Example","url":"https://user:secret@example.com","environment":"test","authorisationConfirmed":true}`, wantCode: "CREDENTIALS_NOT_ALLOWED"},
		{name: "control characters rejected", contentType: "application/json", body: `{"displayName":"Example","url":"https://example.com/\u000a","environment":"test","authorisationConfirmed":true}`, wantCode: "INVALID_URL"},
		{name: "oversized body", contentType: "application/json", body: `{"displayName":"` + strings.Repeat("a", maxTargetRequestBytes) + `"}`, wantCode: "INVALID_REQUEST"},
	}

	handler := testRouter(defaultTargetStoreStub())
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/targets", strings.NewReader(test.body))
			if test.contentType != "" {
				request.Header.Set("Content-Type", test.contentType)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)

			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"`+test.wantCode+`"`) {
				t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
			}
			requestID := response.Header().Get("X-Request-ID")
			if requestID == "" || !strings.Contains(response.Body.String(), requestID) {
				t.Fatalf("request ID missing from response: headers=%v body=%s", response.Header(), response.Body.String())
			}
		})
	}
}

func TestTargetRoutes(t *testing.T) {
	publicID := uuid.New()
	item := target.Target{PublicID: publicID, DisplayName: "Example", AuthorisationConfirmed: true}
	store := defaultTargetStoreStub()
	store.list = func(context.Context) ([]target.Target, error) { return []target.Target{item}, nil }
	store.get = func(_ context.Context, id uuid.UUID) (target.Target, error) {
		if id != publicID {
			t.Fatalf("GetByPublicID() ID = %s", id)
		}
		return item, nil
	}
	store.delete = func(_ context.Context, id uuid.UUID) error {
		if id != publicID {
			t.Fatalf("DeleteByPublicID() ID = %s", id)
		}
		return nil
	}
	handler := testRouter(store)

	for _, test := range []struct {
		method     string
		path       string
		wantStatus int
		wantBody   string
	}{
		{method: http.MethodGet, path: "/api/v1/targets", wantStatus: http.StatusOK, wantBody: publicID.String()},
		{method: http.MethodGet, path: "/api/v1/targets/" + publicID.String(), wantStatus: http.StatusOK, wantBody: publicID.String()},
		{method: http.MethodDelete, path: "/api/v1/targets/" + publicID.String(), wantStatus: http.StatusNoContent},
		{method: http.MethodGet, path: "/api/v1/targets/not-a-uuid", wantStatus: http.StatusBadRequest, wantBody: "INVALID_TARGET_ID"},
	} {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(test.method, test.path, nil))
			if response.Code != test.wantStatus || !strings.Contains(response.Body.String(), test.wantBody) {
				t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestTargetErrorsAreSanitised(t *testing.T) {
	store := defaultTargetStoreStub()
	store.list = func(context.Context) ([]target.Target, error) {
		return nil, errors.New("postgres password=secret at C:\\internal\\repository.go")
	}
	var logs bytes.Buffer
	handler := NewRouter(
		pingerFunc(func(context.Context) error { return nil }),
		store,
		time.Second,
		slog.New(slog.NewTextHandler(&logs, nil)),
	)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil))

	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "INTERNAL_ERROR") {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	for _, sensitive := range []string{"postgres", "password", "repository.go", "secret"} {
		if strings.Contains(response.Body.String(), sensitive) {
			t.Fatalf("response disclosed %q: %s", sensitive, response.Body.String())
		}
	}
	if !strings.Contains(logs.String(), "target operation failed") {
		t.Fatal("internal error was not logged")
	}
}

func defaultTargetStoreStub() targetStoreStub {
	return targetStoreStub{
		create: func(context.Context, target.CreateParams) (target.Target, error) {
			return target.Target{}, errors.New("unexpected create")
		},
		list: func(context.Context) ([]target.Target, error) { return []target.Target{}, nil },
		get: func(context.Context, uuid.UUID) (target.Target, error) {
			return target.Target{}, target.ErrNotFound
		},
		delete: func(context.Context, uuid.UUID) error { return target.ErrNotFound },
	}
}

func testRouter(store targetStore) http.Handler {
	return NewRouter(
		pingerFunc(func(context.Context) error { return nil }),
		store,
		time.Second,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
}
