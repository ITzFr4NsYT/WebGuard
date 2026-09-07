package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterEvaluatesRequestsAtomicallyAndExpires(t *testing.T) {
	now := time.Date(2026, time.July, 28, 12, 0, 0, 0, time.UTC)
	limiter := newWithClock(10, func() time.Time { return now })
	user := Request{Key: "user:one", Limit: 2, Window: time.Minute}
	ip := Request{Key: "ip:127.0.0.1", Limit: 1, Window: 30 * time.Second}

	if allowed, _ := limiter.Allow(user, ip); !allowed {
		t.Fatal("first request was rejected")
	}
	if allowed, retry := limiter.Allow(user, ip); allowed || retry != 30*time.Second {
		t.Fatalf("second request = allowed %t, retry %s; want rejected for 30s", allowed, retry)
	}

	// Rejection is atomic: the user counter was not consumed by the failed IP check.
	now = now.Add(30 * time.Second)
	if allowed, _ := limiter.Allow(user, ip); !allowed {
		t.Fatal("request after IP window expiry was rejected")
	}
	if allowed, retry := limiter.Allow(user); allowed || retry != 30*time.Second {
		t.Fatalf("user limit = allowed %t, retry %s; want rejected for 30s", allowed, retry)
	}

	now = now.Add(30 * time.Second)
	if allowed, _ := limiter.Allow(user); !allowed {
		t.Fatal("request after user window expiry was rejected")
	}
}

func TestLimiterKeepsKeysIndependentAndBoundsStorage(t *testing.T) {
	now := time.Date(2026, time.July, 28, 12, 0, 0, 0, time.UTC)
	limiter := newWithClock(2, func() time.Time { return now })
	policy := func(key string) Request {
		return Request{Key: key, Limit: 1, Window: time.Hour}
	}

	if allowed, _ := limiter.Allow(policy("user:one")); !allowed {
		t.Fatal("first key was rejected")
	}
	now = now.Add(time.Second)
	if allowed, _ := limiter.Allow(policy("user:two")); !allowed {
		t.Fatal("second key was rejected")
	}
	now = now.Add(time.Second)
	if allowed, _ := limiter.Allow(policy("user:three")); !allowed {
		t.Fatal("third key was rejected")
	}
	if len(limiter.entries) != 2 {
		t.Fatalf("entry count = %d, want 2", len(limiter.entries))
	}
	if _, exists := limiter.entries["user:one"]; exists {
		t.Fatal("oldest key was not evicted")
	}
	if allowed, _ := limiter.Allow(policy("user:two")); allowed {
		t.Fatal("independent retained key did not keep its limit")
	}
}
