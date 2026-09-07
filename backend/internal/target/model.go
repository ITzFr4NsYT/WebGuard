package target

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

var ErrInvalid = errors.New("invalid target")

type Target struct {
	ID                     int64
	PublicID               uuid.UUID
	OrganisationID         uuid.UUID
	OwnerUserID            uuid.UUID
	DisplayName            string
	OriginalURL            string
	NormalisedURL          string
	Hostname               string
	Environment            string
	Owner                  *string
	AuthorisationConfirmed bool
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

type CreateParams struct {
	DisplayName            string
	OriginalURL            string
	NormalisedURL          string
	Hostname               string
	Environment            string
	Owner                  *string
	AuthorisationConfirmed bool
}

type RegistrationInput struct {
	DisplayName            string
	URL                    string
	Environment            string
	Owner                  *string
	AuthorisationConfirmed bool
}

func NewCreateParams(input RegistrationInput) (CreateParams, error) {
	normalised, err := NormaliseURL(input.URL)
	if err != nil {
		return CreateParams{}, err
	}
	params := CreateParams{
		DisplayName:            strings.TrimSpace(input.DisplayName),
		OriginalURL:            normalised.Original,
		NormalisedURL:          normalised.Normalised,
		Hostname:               normalised.Hostname,
		Environment:            strings.TrimSpace(input.Environment),
		Owner:                  input.Owner,
		AuthorisationConfirmed: input.AuthorisationConfirmed,
	}
	if params.Owner != nil {
		trimmed := strings.TrimSpace(*params.Owner)
		params.Owner = &trimmed
	}
	if err := params.validate(); err != nil {
		return CreateParams{}, err
	}
	return params, nil
}

func (params CreateParams) validate() error {
	required := []struct {
		name  string
		value string
		limit int
	}{
		{name: "display name", value: params.DisplayName, limit: 200},
		{name: "original URL", value: params.OriginalURL, limit: 2048},
		{name: "normalised URL", value: params.NormalisedURL, limit: 2048},
		{name: "hostname", value: params.Hostname, limit: 253},
		{name: "environment", value: params.Environment, limit: 50},
	}
	for _, field := range required {
		if strings.TrimSpace(field.value) == "" || utf8.RuneCountInString(field.value) > field.limit {
			return validationError(ValidationInvalidField, field.name, field.name+" is required and exceeds its allowed length")
		}
	}

	if params.Owner != nil {
		if strings.TrimSpace(*params.Owner) == "" || utf8.RuneCountInString(*params.Owner) > 200 {
			return validationError(ValidationInvalidField, "owner", "owner must be omitted or contain at most 200 characters")
		}
	}
	if !params.AuthorisationConfirmed {
		return validationError(ValidationAuthorisationRequired, "authorisationConfirmed", "authorisation must be explicitly confirmed")
	}

	normalised, err := NormaliseURL(params.OriginalURL)
	if err != nil {
		return err
	}
	if normalised.Normalised != params.NormalisedURL || normalised.Hostname != params.Hostname {
		return validationError(ValidationInvalidURL, "url", "normalised URL fields are inconsistent")
	}

	return nil
}
