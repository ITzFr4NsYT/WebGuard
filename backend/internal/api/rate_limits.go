package api

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/auth"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/ratelimit"
)

// RateLimits configures process-local login and scan submission controls.
type RateLimits struct {
	Limiter            *ratelimit.Limiter
	LoginAttempts      int
	LoginWindow        time.Duration
	ScanAttempts       int
	ScanWindow         time.Duration
	ScanTargetCooldown time.Duration
}

func (limits RateLimits) allowLoginIP(request *http.Request) (bool, time.Duration) {
	if limits.Limiter == nil {
		return true, 0
	}
	return limits.Limiter.Allow(
		ratelimit.Request{
			Key:    "login:ip:" + directPeerIP(request),
			Limit:  limits.LoginAttempts,
			Window: limits.LoginWindow,
		},
	)
}

func (limits RateLimits) recordLoginFailure(email string) (bool, time.Duration) {
	if limits.Limiter == nil {
		return true, 0
	}
	return limits.Limiter.Allow(ratelimit.Request{
		Key:    "login:account:" + opaqueKey(strings.ToLower(strings.TrimSpace(email))),
		Limit:  limits.LoginAttempts,
		Window: limits.LoginWindow,
	})
}

func (limits RateLimits) allowScan(
	request *http.Request,
	user auth.User,
	targetID uuid.UUID,
) (bool, time.Duration) {
	if limits.Limiter == nil {
		return true, 0
	}
	return limits.Limiter.Allow(
		ratelimit.Request{
			Key:    "scan:user:" + user.ID.String(),
			Limit:  limits.ScanAttempts,
			Window: limits.ScanWindow,
		},
		ratelimit.Request{
			Key:    "scan:ip:" + directPeerIP(request),
			Limit:  limits.ScanAttempts,
			Window: limits.ScanWindow,
		},
		ratelimit.Request{
			Key:    "scan:target:" + user.ID.String() + ":" + targetID.String(),
			Limit:  limits.ScanAttempts,
			Window: limits.ScanWindow,
		},
		ratelimit.Request{
			Key:    "scan:cooldown:" + user.ID.String() + ":" + targetID.String(),
			Limit:  1,
			Window: limits.ScanTargetCooldown,
		},
	)
}

func writeRateLimit(
	w http.ResponseWriter,
	request *http.Request,
	retryAfter time.Duration,
	code, message string,
) {
	seconds := int(math.Ceil(retryAfter.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, request, http.StatusTooManyRequests, code, message)
}

func directPeerIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil {
		return host
	}
	return request.RemoteAddr
}

func opaqueKey(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
