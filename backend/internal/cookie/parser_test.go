package cookie

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseRetainsOnlySecurityMetadata(t *testing.T) {
	const sentinel = "COOKIE_VALUE_SENTINEL_7f3d"
	observation := Parse(
		"__Host-session="+sentinel+"; Secure; HttpOnly; SameSite=None; Path=/; Max-Age=3600; Partitioned; Priority="+sentinel,
		"https://user:password@example.com/account?token="+sentinel+"#fragment",
	)

	if observation.Name != "__Host-session" || observation.SourceURL != "https://example.com/account" ||
		!observation.Secure || !observation.HTTPOnly || !observation.Partitioned ||
		observation.SameSite != "none" || observation.Path != "/" ||
		!observation.MaxAgePresent || observation.MaxAge != 3600 || observation.Malformed {
		t.Fatalf("observation = %#v", observation)
	}
	assertAbsent(t, observation, sentinel)

	invalidSource := Parse("session="+sentinel, "https://example.com/%zz?token="+sentinel)
	if invalidSource.SourceURL != "" {
		t.Fatalf("invalid source URL was retained: %#v", invalidSource)
	}
	assertAbsent(t, invalidSource, sentinel)
}

func TestParseToleratesMalformedDuplicateAndConflictingAttributes(t *testing.T) {
	observation := Parse(
		"session=value; Domain=example.com; DOMAIN=other.example; Path=/one; path=/two; "+
			"SameSite=invalid; Max-Age=not-a-number; Expires=not-a-date; Secure; Secure=yes; ; Unknown=ignored",
		"https://example.com/",
	)

	if !observation.Malformed {
		t.Fatal("malformed attributes were not reported")
	}
	for _, name := range []string{"domain", "path", "secure"} {
		if !contains(observation.DuplicateAttributes, name) ||
			!contains(observation.ConflictingAttributes, name) {
			t.Fatalf("%s conflict missing from %#v", name, observation)
		}
	}
	if observation.SameSitePresent || observation.MaxAgePresent || observation.ExpiresPresent ||
		!observation.Secure {
		t.Fatalf("invalid attributes were accepted: %#v", observation)
	}
}

func TestParseCanonicalisesDatesAndDuplicateEquivalentAttributes(t *testing.T) {
	observation := Parse(
		"id=value; SameSite=Lax; samesite=lax; Max-Age=00060; max-age=60; "+
			"Expires=Wed, 09 Jun 2027 10:18:14 GMT",
		"https://example.com/",
	)

	if observation.Malformed || observation.SameSite != "lax" || observation.MaxAge != 60 ||
		!observation.Expires.Equal(time.Date(2027, 6, 9, 10, 18, 14, 0, time.UTC)) {
		t.Fatalf("observation = %#v", observation)
	}
	if len(observation.DuplicateAttributes) != 2 || len(observation.ConflictingAttributes) != 0 {
		t.Fatalf("duplicate notices = %#v, conflicts = %#v",
			observation.DuplicateAttributes, observation.ConflictingAttributes)
	}
}

func TestParseAllBoundsObservationsAndFields(t *testing.T) {
	raw := make([]string, MaxObservations+20)
	for index := range raw {
		raw[index] = strings.Repeat("n", MaxNameLength+20) + "=secret; Domain=" +
			strings.Repeat("d", MaxAttributeLength+20)
	}
	observations := ParseAll(raw, "https://example.com/"+strings.Repeat("p", MaxSourceURLLength+20))

	if len(observations) != MaxObservations {
		t.Fatalf("observations = %d, want %d", len(observations), MaxObservations)
	}
	for _, observation := range observations {
		if len([]rune(observation.Name)) != MaxNameLength ||
			len([]rune(observation.SourceURL)) != MaxSourceURLLength ||
			observation.DomainPresent || !observation.Malformed {
			t.Fatalf("unbounded or invalid observation = %#v", observation)
		}
	}

	const sentinel = "OVERSIZED_COOKIE_SENTINEL"
	oversized := Parse(
		"session=discarded; Unknown="+strings.Repeat("x", MaxHeaderBytes)+sentinel,
		"https://example.com/",
	)
	if !oversized.Malformed || oversized.Name != "session" {
		t.Fatalf("oversized observation = %#v", oversized)
	}
	assertAbsent(t, oversized, sentinel)
}

func TestCloneObservationsProvidesDeepIsolation(t *testing.T) {
	input := []Observation{{
		Name:                  "session",
		DuplicateAttributes:   []string{"path"},
		ConflictingAttributes: []string{"domain"},
	}}
	cloned := CloneObservations(input)

	input[0].Name = "changed"
	input[0].DuplicateAttributes[0] = "changed"
	input[0].ConflictingAttributes[0] = "changed"
	if cloned[0].Name != "session" || cloned[0].DuplicateAttributes[0] != "path" ||
		cloned[0].ConflictingAttributes[0] != "domain" {
		t.Fatalf("clone aliases source: %#v", cloned)
	}
	cloned[0].DuplicateAttributes[0] = "clone-change"
	if input[0].DuplicateAttributes[0] == "clone-change" {
		t.Fatal("source aliases clone")
	}
}

func TestParseMalformedCookiePairNeverTreatsWholeHeaderAsName(t *testing.T) {
	const sentinel = "VALUE_ONLY_SENTINEL"
	observation := Parse(sentinel+"; Secure", "https://example.com/")
	if !observation.Malformed || observation.Name != "" || !observation.Secure {
		t.Fatalf("observation = %#v", observation)
	}
	assertAbsent(t, observation, sentinel)
}

func assertAbsent(t *testing.T, value any, sentinel string) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal observation: %v", err)
	}
	if strings.Contains(string(encoded), sentinel) || strings.Contains(fmt.Sprintf("%#v", value), sentinel) {
		t.Fatalf("sentinel retained in observation: %s", encoded)
	}
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
