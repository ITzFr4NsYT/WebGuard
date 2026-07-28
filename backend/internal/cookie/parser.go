// Package cookie extracts bounded, value-free security observations from
// Set-Cookie response headers.
package cookie

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	MaxObservations     = 64
	MaxHeaderBytes      = 8192
	MaxNameLength       = 256
	MaxAttributeLength  = 1024
	MaxSourceURLLength  = 2048
	MaxAttributeNotices = 16
)

// Observation contains only cookie metadata used for security analysis.
// The cookie value and unrecognised attribute values are never retained.
type Observation struct {
	Name                  string
	SourceURL             string
	Domain                string
	Path                  string
	SameSite              string
	Expires               time.Time
	MaxAge                int64
	Secure                bool
	HTTPOnly              bool
	Partitioned           bool
	DomainPresent         bool
	PathPresent           bool
	SameSitePresent       bool
	ExpiresPresent        bool
	MaxAgePresent         bool
	Malformed             bool
	DuplicateAttributes   []string
	ConflictingAttributes []string
}

// ParseAll parses every supplied header while retaining at most
// MaxObservations safe observations.
func ParseAll(rawHeaders []string, sourceURL string) []Observation {
	capacity := min(len(rawHeaders), MaxObservations)
	result := make([]Observation, 0, capacity)
	for _, raw := range rawHeaders {
		observation := Parse(raw, sourceURL)
		if len(result) < MaxObservations {
			result = append(result, observation)
		}
	}
	return result
}

// Parse extracts a value-free observation from one Set-Cookie header.
func Parse(raw, sourceURL string) Observation {
	result := Observation{SourceURL: minimiseURL(sourceURL)}
	if len(raw) > MaxHeaderBytes {
		raw = raw[:MaxHeaderBytes]
		result.Malformed = true
	}
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		result.Malformed = true
		return result
	}

	pair := parts[0]
	separator := strings.IndexByte(pair, '=')
	if separator <= 0 {
		result.Malformed = true
	} else {
		name := strings.TrimSpace(pair[:separator])
		result.Name = clean(name, MaxNameLength)
		if result.Name != name || !validName(name) {
			result.Malformed = true
		}
	}

	seen := make(map[string]string)
	for _, rawAttribute := range parts[1:] {
		parseAttribute(&result, rawAttribute, seen)
	}
	return result
}

// CloneObservations returns a deep copy suitable for crossing trust boundaries.
func CloneObservations(input []Observation) []Observation {
	if input == nil {
		return nil
	}
	result := make([]Observation, len(input))
	for index, observation := range input {
		result[index] = observation
		result[index].DuplicateAttributes = append([]string(nil), observation.DuplicateAttributes...)
		result[index].ConflictingAttributes = append([]string(nil), observation.ConflictingAttributes...)
	}
	return result
}

func parseAttribute(result *Observation, raw string, seen map[string]string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		result.Malformed = true
		return
	}
	name, value, hasValue := strings.Cut(raw, "=")
	name = strings.ToLower(strings.TrimSpace(name))
	value = strings.TrimSpace(value)
	if name == "" || !validName(name) {
		result.Malformed = true
		return
	}

	canonicalValue, recognised, valid := canonicalAttribute(name, value, hasValue)
	if !recognised {
		return
	}
	if previous, exists := seen[name]; exists {
		appendNotice(&result.DuplicateAttributes, name)
		if previous != canonicalValue {
			appendNotice(&result.ConflictingAttributes, name)
		}
	}
	seen[name] = canonicalValue
	if !valid {
		result.Malformed = true
		return
	}

	switch name {
	case "secure":
		result.Secure = true
	case "httponly":
		result.HTTPOnly = true
	case "partitioned":
		result.Partitioned = true
	case "domain":
		result.DomainPresent = true
		result.Domain = clean(value, MaxAttributeLength)
	case "path":
		result.PathPresent = true
		result.Path = clean(value, MaxAttributeLength)
	case "samesite":
		result.SameSitePresent = true
		result.SameSite = canonicalValue
	case "expires":
		result.ExpiresPresent = true
		result.Expires, _ = http.ParseTime(value)
	case "max-age":
		result.MaxAgePresent = true
		result.MaxAge, _ = strconv.ParseInt(value, 10, 64)
	}
}

func canonicalAttribute(name, value string, hasValue bool) (string, bool, bool) {
	switch name {
	case "secure", "httponly", "partitioned":
		if hasValue {
			return clean(value, MaxAttributeLength), true, false
		}
		return "", true, true
	case "domain", "path":
		canonical := clean(value, MaxAttributeLength)
		return canonical, true, hasValue && value != "" && canonical == value
	case "samesite":
		canonical := strings.ToLower(value)
		switch canonical {
		case "strict", "lax", "none":
			return canonical, true, hasValue
		default:
			return canonical, true, false
		}
	case "expires":
		parsed, err := http.ParseTime(value)
		if err != nil || !hasValue {
			return clean(value, MaxAttributeLength), true, false
		}
		return parsed.UTC().Format(time.RFC3339), true, true
	case "max-age":
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil || !hasValue {
			return clean(value, MaxAttributeLength), true, false
		}
		return strconv.FormatInt(parsed, 10), true, true
	default:
		return "", false, true
	}
}

func appendNotice(target *[]string, name string) {
	for _, existing := range *target {
		if existing == name {
			return
		}
	}
	if len(*target) < MaxAttributeNotices {
		*target = append(*target, name)
	}
}

func validName(value string) bool {
	if value == "" {
		return false
	}
	return strings.IndexFunc(value, func(character rune) bool {
		return unicode.IsControl(character) || unicode.IsSpace(character) ||
			strings.ContainsRune("()<>@,;:\\\"/[]?={}", character)
	}) < 0
}

func clean(value string, maximum int) string {
	value = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, value)
	runes := []rune(value)
	if len(runes) > maximum {
		return string(runes[:maximum])
	}
	return value
}

func minimiseURL(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return clean(parsed.String(), MaxSourceURLLength)
}
