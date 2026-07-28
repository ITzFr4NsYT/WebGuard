package scan

import (
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/certificate"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/findings"
)

const ScannerVersion = "0.1"

var (
	ErrInvalid       = errors.New("invalid scan")
	ErrNotFound      = errors.New("scan not found")
	ErrNotAuthorised = errors.New("target is not authorised for scanning")
	ErrUnavailable   = errors.New("scan capacity is unavailable")
)

type Status string

const (
	StatusQueued    Status = "queued"
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

type Scan struct {
	ID              int64
	PublicID        uuid.UUID
	TargetID        int64
	TargetPublicID  uuid.UUID
	Status          Status
	InitialURL      string
	FinalURL        *string
	FinalHTTPStatus *int
	ResolvedIP      netip.Addr
	ErrorCode       *string
	ErrorMessage    *string
	ScannerVersion  string
	StartedAt       time.Time
	CompletedAt     *time.Time
	CreatedAt       time.Time
}

type HTTPTransaction struct {
	ID                int64
	ScanID            int64
	Sequence          int
	RequestURL        string
	Method            string
	ResolvedIP        netip.Addr
	ResponseStatus    int
	ResponseHeaders   http.Header
	ResponseTimestamp time.Time
	RedirectLocation  string
	Duration          time.Duration
	TLSUsed           bool
	CrossHost         bool
	HTTPSDowngrade    bool
}

type Outcome struct {
	Status          Status
	FinalURL        string
	FinalHTTPStatus int
	ResolvedIP      netip.Addr
	ErrorCode       string
	ErrorMessage    string
	Transactions    []HTTPTransaction
	Certificates    []certificate.Observation
	Findings        []findings.Finding
}
