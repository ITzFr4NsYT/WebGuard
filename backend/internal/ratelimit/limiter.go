package ratelimit

import (
	"sync"
	"time"
)

const defaultMaximumEntries = 10_000

// Request describes one fixed-window limit to evaluate atomically with other requests.
type Request struct {
	Key    string
	Limit  int
	Window time.Duration
}

type entry struct {
	count     int
	expiresAt time.Time
	lastSeen  time.Time
}

// Limiter is a bounded, process-local fixed-window limiter.
type Limiter struct {
	mu         sync.Mutex
	entries    map[string]entry
	maxEntries int
	now        func() time.Time
}

// New constructs a limiter suitable for a single API process.
func New(maxEntries int) *Limiter {
	return newWithClock(maxEntries, time.Now)
}

func newWithClock(maxEntries int, now func() time.Time) *Limiter {
	if maxEntries <= 0 {
		maxEntries = defaultMaximumEntries
	}
	return &Limiter{
		entries:    make(map[string]entry),
		maxEntries: maxEntries,
		now:        now,
	}
}

// Allow evaluates all requests atomically. It returns the longest retry delay
// when any request is over its limit. Invalid or empty requests are ignored.
func (limiter *Limiter) Allow(requests ...Request) (bool, time.Duration) {
	if limiter == nil {
		return true, 0
	}

	now := limiter.now()
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	var retryAfter time.Duration
	for _, request := range requests {
		if request.Key == "" || request.Limit <= 0 || request.Window <= 0 {
			continue
		}
		current, exists := limiter.entries[request.Key]
		if !exists || !now.Before(current.expiresAt) {
			continue
		}
		if current.count >= request.Limit {
			if retry := current.expiresAt.Sub(now); retry > retryAfter {
				retryAfter = retry
			}
		}
	}
	if retryAfter > 0 {
		return false, retryAfter
	}

	for _, request := range requests {
		if request.Key == "" || request.Limit <= 0 || request.Window <= 0 {
			continue
		}
		current, exists := limiter.entries[request.Key]
		if !exists || !now.Before(current.expiresAt) {
			limiter.ensureCapacity(now)
			current = entry{expiresAt: now.Add(request.Window)}
		}
		current.count++
		current.lastSeen = now
		limiter.entries[request.Key] = current
	}
	return true, 0
}

func (limiter *Limiter) ensureCapacity(now time.Time) {
	if len(limiter.entries) < limiter.maxEntries {
		return
	}
	for key, current := range limiter.entries {
		if !now.Before(current.expiresAt) {
			delete(limiter.entries, key)
		}
	}
	if len(limiter.entries) < limiter.maxEntries {
		return
	}

	var oldestKey string
	var oldest time.Time
	for key, current := range limiter.entries {
		if oldestKey == "" || current.lastSeen.Before(oldest) {
			oldestKey = key
			oldest = current.lastSeen
		}
	}
	delete(limiter.entries, oldestKey)
}
