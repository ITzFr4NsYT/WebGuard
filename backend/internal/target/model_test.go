package target

import (
	"errors"
	"strings"
	"testing"
)

func TestCreateParamsValidation(t *testing.T) {
	owner := "Platform team"
	valid := CreateParams{
		DisplayName:            "Example",
		OriginalURL:            "https://example.com/path",
		NormalisedURL:          "https://example.com/path",
		Hostname:               "example.com",
		Environment:            "production",
		Owner:                  &owner,
		AuthorisationConfirmed: true,
	}

	tests := []struct {
		name   string
		mutate func(*CreateParams)
	}{
		{name: "missing display name", mutate: func(params *CreateParams) { params.DisplayName = "" }},
		{name: "oversized hostname", mutate: func(params *CreateParams) { params.Hostname = strings.Repeat("a", 254) }},
		{name: "empty owner", mutate: func(params *CreateParams) { empty := " "; params.Owner = &empty }},
		{name: "authorisation not confirmed", mutate: func(params *CreateParams) { params.AuthorisationConfirmed = false }},
		{name: "credentials in original URL", mutate: func(params *CreateParams) { params.OriginalURL = "https://user:secret@example.com" }},
		{name: "credentials in normalised URL", mutate: func(params *CreateParams) { params.NormalisedURL = "https://user@example.com" }},
		{name: "malformed URL", mutate: func(params *CreateParams) { params.OriginalURL = "https://example.com/%zz" }},
	}

	if err := valid.validate(); err != nil {
		t.Fatalf("valid parameters rejected: %v", err)
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			params := valid
			test.mutate(&params)
			if err := params.validate(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("validate() error = %v, want ErrInvalid", err)
			}
		})
	}
}
