package target

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const MaxURLLength = 2048

type ValidationCode string

const (
	ValidationInvalidURL            ValidationCode = "INVALID_URL"
	ValidationUnsupportedScheme     ValidationCode = "UNSUPPORTED_SCHEME"
	ValidationCredentialsNotAllowed ValidationCode = "CREDENTIALS_NOT_ALLOWED"
	ValidationAuthorisationRequired ValidationCode = "AUTHORISATION_REQUIRED"
	ValidationInvalidField          ValidationCode = "INVALID_FIELD"
)

type ValidationError struct {
	Code    ValidationCode
	Field   string
	Message string
}

func (err *ValidationError) Error() string {
	return err.Message
}

func (err *ValidationError) Unwrap() error {
	return ErrInvalid
}

type NormalisedURL struct {
	Original   string
	Normalised string
	Hostname   string
}

func NormaliseURL(raw string) (NormalisedURL, error) {
	if raw == "" || utf8.RuneCountInString(raw) > MaxURLLength {
		return NormalisedURL{}, validationError(ValidationInvalidURL, "url", "URL is required and must be at most 2048 characters")
	}
	for _, character := range raw {
		if character <= '\x1f' || character == '\x7f' {
			return NormalisedURL{}, validationError(ValidationInvalidURL, "url", "URL contains invalid control characters")
		}
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Opaque != "" {
		return NormalisedURL{}, validationError(ValidationInvalidURL, "url", "URL is malformed")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return NormalisedURL{}, validationError(ValidationUnsupportedScheme, "url", "URL must use http or https")
	}
	if parsed.User != nil {
		return NormalisedURL{}, validationError(ValidationCredentialsNotAllowed, "url", "URL must not contain credentials")
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return NormalisedURL{}, validationError(ValidationInvalidURL, "url", "URL must include a valid hostname")
	}

	hostname, err := normaliseHostname(parsed.Hostname())
	if err != nil {
		return NormalisedURL{}, validationError(ValidationInvalidURL, "url", "URL must include a valid hostname")
	}
	port := parsed.Port()
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return NormalisedURL{}, validationError(ValidationInvalidURL, "url", "URL contains an invalid port")
		}
	}

	parsed.Scheme = scheme
	parsed.Fragment = ""
	if port != "" {
		parsed.Host = net.JoinHostPort(hostname, port)
	} else if net.ParseIP(hostname) != nil && strings.Contains(hostname, ":") {
		parsed.Host = "[" + hostname + "]"
	} else {
		parsed.Host = hostname
	}

	normalised := parsed.String()
	if utf8.RuneCountInString(normalised) > MaxURLLength {
		return NormalisedURL{}, validationError(ValidationInvalidURL, "url", "Normalised URL must be at most 2048 characters")
	}
	return NormalisedURL{
		Original:   raw,
		Normalised: normalised,
		Hostname:   hostname,
	}, nil
}

func normaliseHostname(hostname string) (string, error) {
	hostname = strings.TrimSuffix(strings.ToLower(hostname), ".")
	if hostname == "" || strings.Contains(hostname, "%") {
		return "", errors.New("empty or scoped hostname")
	}
	if address := net.ParseIP(hostname); address != nil {
		return address.String(), nil
	}

	ascii, err := idna.Lookup.ToASCII(hostname)
	if err != nil || len(ascii) > 253 {
		return "", errors.New("invalid international hostname")
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname label")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') &&
				character != '-' {
				return "", fmt.Errorf("invalid hostname character %q", character)
			}
		}
	}
	return ascii, nil
}

func validationError(code ValidationCode, field, message string) error {
	return &ValidationError{Code: code, Field: field, Message: message}
}
