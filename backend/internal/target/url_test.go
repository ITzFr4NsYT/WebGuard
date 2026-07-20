package target

import (
	"errors"
	"strings"
	"testing"
)

func TestNormaliseURL(t *testing.T) {
	tests := []struct {
		name           string
		raw            string
		wantURL        string
		wantHostname   string
		wantCode       ValidationCode
		wantValidation bool
	}{
		{
			name:         "normalises scheme host and fragment",
			raw:          "HTTPS://EXAMPLE.COM:8443/audit?q=1#section",
			wantURL:      "https://example.com:8443/audit?q=1",
			wantHostname: "example.com",
		},
		{
			name:         "canonicalises international hostname",
			raw:          "https://BÜCHER.example/path",
			wantURL:      "https://xn--bcher-kva.example/path",
			wantHostname: "xn--bcher-kva.example",
		},
		{
			name:         "accepts IP literal for later classification",
			raw:          "http://[2001:db8::1]/",
			wantURL:      "http://[2001:db8::1]/",
			wantHostname: "2001:db8::1",
		},
		{name: "requires explicit scheme", raw: "example.com", wantCode: ValidationUnsupportedScheme, wantValidation: true},
		{name: "rejects unsupported scheme", raw: "file://example.com/path", wantCode: ValidationUnsupportedScheme, wantValidation: true},
		{name: "rejects credentials", raw: "https://user:secret@example.com", wantCode: ValidationCredentialsNotAllowed, wantValidation: true},
		{name: "rejects missing hostname", raw: "https:///path", wantCode: ValidationInvalidURL, wantValidation: true},
		{name: "rejects malformed hostname", raw: "https://-example.com", wantCode: ValidationInvalidURL, wantValidation: true},
		{name: "rejects malformed escape", raw: "https://example.com/%zz", wantCode: ValidationInvalidURL, wantValidation: true},
		{name: "rejects CRLF", raw: "https://example.com/\r\nheader", wantCode: ValidationInvalidURL, wantValidation: true},
		{name: "rejects oversized URL", raw: "https://example.com/" + strings.Repeat("a", MaxURLLength), wantCode: ValidationInvalidURL, wantValidation: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := NormaliseURL(test.raw)
			if test.wantValidation {
				var validationErr *ValidationError
				if !errors.As(err, &validationErr) {
					t.Fatalf("NormaliseURL() error = %v, want ValidationError", err)
				}
				if validationErr.Code != test.wantCode {
					t.Fatalf("ValidationError.Code = %q, want %q", validationErr.Code, test.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormaliseURL() error = %v", err)
			}
			if result.Normalised != test.wantURL || result.Hostname != test.wantHostname || result.Original != test.raw {
				t.Fatalf("NormaliseURL() = %#v", result)
			}
		})
	}
}

func TestNewCreateParams(t *testing.T) {
	owner := " Platform team "
	params, err := NewCreateParams(RegistrationInput{
		DisplayName:            " Example ",
		URL:                    "HTTPS://EXAMPLE.COM/path#fragment",
		Environment:            " production ",
		Owner:                  &owner,
		AuthorisationConfirmed: true,
	})
	if err != nil {
		t.Fatalf("NewCreateParams() error = %v", err)
	}
	if params.DisplayName != "Example" || params.Environment != "production" ||
		params.NormalisedURL != "https://example.com/path" || params.Hostname != "example.com" ||
		params.Owner == nil || *params.Owner != "Platform team" {
		t.Fatalf("NewCreateParams() = %#v", params)
	}
}
