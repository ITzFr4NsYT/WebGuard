package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/target"
)

const maxTargetRequestBytes = 16 * 1024

type targetStore interface {
	Create(context.Context, target.CreateParams) (target.Target, error)
	List(context.Context) ([]target.Target, error)
	GetByPublicID(context.Context, uuid.UUID) (target.Target, error)
	DeleteByPublicID(context.Context, uuid.UUID) error
}

type TargetHandler struct {
	store  targetStore
	logger *slog.Logger
}

type createTargetRequest struct {
	DisplayName            string  `json:"displayName"`
	URL                    string  `json:"url"`
	Environment            string  `json:"environment"`
	Owner                  *string `json:"owner"`
	AuthorisationConfirmed bool    `json:"authorisationConfirmed"`
}

type targetResponse struct {
	PublicID               string    `json:"publicId"`
	DisplayName            string    `json:"displayName"`
	OriginalURL            string    `json:"originalUrl"`
	NormalisedURL          string    `json:"normalisedUrl"`
	Hostname               string    `json:"hostname"`
	Environment            string    `json:"environment"`
	Owner                  *string   `json:"owner"`
	AuthorisationConfirmed bool      `json:"authorisationConfirmed"`
	CreatedAt              time.Time `json:"createdAt"`
	UpdatedAt              time.Time `json:"updatedAt"`
}

type targetListResponse struct {
	Targets []targetResponse `json:"targets"`
}

func NewTargetHandler(store targetStore, logger *slog.Logger) *TargetHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &TargetHandler{store: store, logger: logger}
}

func (handler *TargetHandler) Create(w http.ResponseWriter, request *http.Request) {
	var input createTargetRequest
	if err := decodeJSON(w, request, &input); err != nil {
		writeError(w, request, http.StatusBadRequest, "INVALID_REQUEST", "Request body must be a valid target")
		return
	}

	owner := input.Owner
	if _, authenticated := auth.UserFromContext(request.Context()); authenticated {
		owner = nil
	}
	params, err := target.NewCreateParams(target.RegistrationInput{
		DisplayName:            input.DisplayName,
		URL:                    input.URL,
		Environment:            input.Environment,
		Owner:                  owner,
		AuthorisationConfirmed: input.AuthorisationConfirmed,
	})
	if err != nil {
		handler.writeTargetError(w, request, err)
		return
	}

	created, err := handler.store.Create(request.Context(), params)
	if err != nil {
		handler.writeTargetError(w, request, err)
		return
	}
	writeJSON(w, http.StatusCreated, toTargetResponse(created))
}

func (handler *TargetHandler) List(w http.ResponseWriter, request *http.Request) {
	targets, err := handler.store.List(request.Context())
	if err != nil {
		handler.writeTargetError(w, request, err)
		return
	}
	response := make([]targetResponse, 0, len(targets))
	for _, item := range targets {
		response = append(response, toTargetResponse(item))
	}
	writeJSON(w, http.StatusOK, targetListResponse{Targets: response})
}

func (handler *TargetHandler) Get(w http.ResponseWriter, request *http.Request) {
	publicID, ok := handler.parsePublicID(w, request)
	if !ok {
		return
	}
	item, err := handler.store.GetByPublicID(request.Context(), publicID)
	if err != nil {
		handler.writeTargetError(w, request, err)
		return
	}
	writeJSON(w, http.StatusOK, toTargetResponse(item))
}

func (handler *TargetHandler) Delete(w http.ResponseWriter, request *http.Request) {
	publicID, ok := handler.parsePublicID(w, request)
	if !ok {
		return
	}
	if err := handler.store.DeleteByPublicID(request.Context(), publicID); err != nil {
		handler.writeTargetError(w, request, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (handler *TargetHandler) parsePublicID(w http.ResponseWriter, request *http.Request) (uuid.UUID, bool) {
	publicID, err := uuid.Parse(request.PathValue("targetId"))
	if err != nil || publicID == uuid.Nil {
		writeError(w, request, http.StatusBadRequest, "INVALID_TARGET_ID", "Target identifier is invalid")
		return uuid.Nil, false
	}
	return publicID, true
}

func (handler *TargetHandler) writeTargetError(w http.ResponseWriter, request *http.Request, err error) {
	var validationErr *target.ValidationError
	switch {
	case errors.As(err, &validationErr):
		writeError(w, request, http.StatusBadRequest, string(validationErr.Code), validationErr.Message)
	case errors.Is(err, target.ErrInvalid):
		writeError(w, request, http.StatusBadRequest, "INVALID_TARGET", "Target is invalid")
	case errors.Is(err, target.ErrNotFound):
		writeError(w, request, http.StatusNotFound, "TARGET_NOT_FOUND", "Target was not found")
	default:
		handler.logger.Error("target operation failed",
			"request_id", requestIDFromContext(request.Context()),
			"error", err,
		)
		writeError(w, request, http.StatusInternalServerError, "INTERNAL_ERROR", "The request could not be completed")
	}
}

func decodeJSON(w http.ResponseWriter, request *http.Request, destination any) error {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("content type must be application/json")
	}
	request.Body = http.MaxBytesReader(w, request.Body, maxTargetRequestBytes)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON object")
	}
	return nil
}

func toTargetResponse(item target.Target) targetResponse {
	return targetResponse{
		PublicID:               item.PublicID.String(),
		DisplayName:            item.DisplayName,
		OriginalURL:            item.OriginalURL,
		NormalisedURL:          item.NormalisedURL,
		Hostname:               item.Hostname,
		Environment:            item.Environment,
		Owner:                  item.Owner,
		AuthorisationConfirmed: item.AuthorisationConfirmed,
		CreatedAt:              item.CreatedAt,
		UpdatedAt:              item.UpdatedAt,
	}
}
