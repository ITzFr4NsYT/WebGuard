# WebGuard Auditor

WebGuard Auditor is a defensive web security configuration auditing platform for
authorised targets. The repository contains target registration and a bounded
scan workflow: a Go API, React frontend, PostgreSQL, versioned migrations,
syntax-only URL normalisation, IP/DNS destination validation, pinned outbound
HTTP connections, fully revalidated manual redirects, persisted scan
transactions, and a deterministic versioned rules engine with constrained,
immutable finding persistence. Phase 11 adds a bounded deterministic Content
Security Policy (CSP) parser and 13 CSP rules to the ten Phase 10 header and
transport rules.

Scanning is available only for registered targets whose authorisation was
confirmed. Production scans evaluate HTTPS enforcement and downgrade behavior,
HSTS presence, syntax, and max-age, X-Content-Type-Options, Referrer-Policy,
X-Frame-Options, Server, X-Powered-By, and CSP. CSP checks cover missing
enforcement; report-only policy without enforcement; missing `default-src`,
`object-src`, `base-uri`, or `frame-ancestors`; unsafe inline or dynamic
evaluation; wildcard, plain HTTP, and broad scheme sources; duplicate
directives; and invalid or suspicious syntax. Persisted findings can be
retrieved and displayed in the frontend. Authentication, exports, and reporting
remain later work, so this local-development prototype is not approved for
public deployment.

## Prerequisites

- Docker Engine with Docker Compose
- Go 1.26.5 or later for backend development
- Node.js 24 and npm 11 for frontend development

## Start locally

The Compose defaults are for local development only. To choose your own local
database password, copy `.env.example` to `.env` and replace the placeholder
before starting:

```powershell
docker compose up --build --detach
docker compose ps
```

Compose runs the versioned migrations as a hardened one-shot service before the
API starts. The `migrate` service should exit with status 0 while the remaining
services become healthy.

Open:

- Frontend: http://127.0.0.1:5173
- API liveness: http://127.0.0.1:8080/health/live
- API readiness: http://127.0.0.1:8080/health/ready

Liveness reports whether the API process is running. Readiness returns HTTP 200
only when PostgreSQL is reachable; database errors are not returned to clients.

## Target registration API

The frontend provides target registration, listing, and deletion. Registration
requires an explicit authorisation acknowledgement. The backend is authoritative
for validation and accepts only bounded HTTP or HTTPS URLs without embedded
credentials or control characters. It removes fragments and canonicalises host
names without resolving DNS.

## Destination validation foundation

`backend/internal/scanner/dns` provides an injectable resolver and a production
system resolver with a required timeout. `backend/internal/scanner/validation`
validates every returned address, rejects empty, blocked, and mixed DNS answer
sets, and returns only canonical connection candidates. It retains the
canonical hostname so a later HTTP transport can use it for TLS verification
and HTTP host handling while dialing a validated IP directly.

This module is used by scan execution and is not exposed as an independent API.

## Safe outbound HTTP client

`backend/internal/scanner/httpclient` performs one controlled `GET` or `HEAD`
transaction using a destination-validation snapshot. It dials only validated
IP candidates while retaining the canonical hostname for HTTP Host and TLS
certificate verification. The client does not inherit proxy settings or follow
redirects, and it enforces connection, TLS, response-header, overall-request,
header-size, and body-size limits.

The client uses `WebGuard-Auditor/0.1 authorised-security-assessment` as its
identifiable user agent. Redirects are followed only by the separate scanner
orchestrator, which treats every hop as a new untrusted destination, resolves
relative locations, re-runs URL/DNS/IP validation, detects loops and downgrade
metadata, and follows at most five redirects.

## Scan workflow

The scan API runs synchronously under a scan-wide deadline and a bounded
process-local concurrency limit. It persists a terminal scan status and ordered
HTTP transaction metadata, including partial chains on safe failures. Response
bodies and complete cookie/authentication values are never stored; sensitive
headers are redacted and URL query values are omitted from scan records.

## Rules and findings

`backend/internal/rules` provides versioned rule metadata, deterministic
registration/execution, cloned scan inputs, and safe evaluator failure handling.
`backend/internal/findings` requires bounded evidence, explanation, impact,
remediation, severity, confidence, and references while removing URL queries
and fragments, stripping control characters, and redacting secret-like
evidence.

Migration `00003_create_findings.sql` stores rule IDs and versions in constrained
finding rows and rejects updates to historical findings. Scan completion writes
transactions, findings, and terminal state atomically. The production registry
contains the ten deterministic Phase 10 header/transport rules plus 13 Phase 11
CSP rules. The CSP parser handles multiple enforced and report-only header
fields as separate policies and uses the first occurrence of a duplicate
directive while emitting a diagnostic. Parsing is capped at 16 headers per
type, 8192 bytes per header, 32768 bytes total, 128 directives per policy, 256
tokens per directive, 1024 bytes per token, and 128 diagnostics; each CSP rule
emits at most 64 findings. CSP evidence redacts nonce and hash values, URL
queries, and secret-like text. Findings use only bounded, minimised/redacted
scan data and remain subject to human interpretation.

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/targets` | Validate and register an authorised target |
| `GET` | `/api/v1/targets` | List registered targets, newest first |
| `GET` | `/api/v1/targets/{targetId}` | Retrieve a target by public UUID |
| `DELETE` | `/api/v1/targets/{targetId}` | Delete a target |
| `POST` | `/api/v1/targets/{targetId}/scans` | Run and persist a bounded scan |
| `GET` | `/api/v1/targets/{targetId}/scans` | List scans for a target |
| `GET` | `/api/v1/scans/{scanId}` | Retrieve a scan result |
| `GET` | `/api/v1/scans/{scanId}/transactions` | Retrieve ordered HTTP transactions |
| `GET` | `/api/v1/scans/{scanId}/findings` | Retrieve ordered persisted security findings |

Example registration:

```powershell
$body = @{
  displayName = "Example"
  url = "https://example.com"
  environment = "production"
  authorisationConfirmed = $true
} | ConvertTo-Json

Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/targets" -ContentType "application/json" -Body $body
```

Errors use a stable envelope containing `error.code`, `error.message`, and
`error.requestId`. Internal database and stack details are not returned.

Stop the services while preserving local database data:

```powershell
docker compose down
```

Remove local database data only when a full reset is intended:

```powershell
docker compose down --volumes
```

## Backend checks

```powershell
cd backend
gofmt -w .
go vet ./...
go test ./...
go build -o bin/webguard-api ./cmd/api
go build -o bin/webguard-migrate ./cmd/migrate
go mod verify
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Run the PostgreSQL-backed migration and repository tests against a disposable
or local development database:

```powershell
$env:WEBGUARD_TEST_DATABASE_URL = "postgres://webguard:webguard-local-only@localhost:5432/webguard?sslmode=disable"
go test ./internal/target ./internal/scan -run "TestPhase2Database|TestScanRepositoryIntegration" -v
```

The dedicated migration command applies all pending migrations with `up` and
rolls back exactly one version with `down`:

```powershell
go run ./cmd/migrate up
go run ./cmd/migrate down
```

Do not run the integration tests or rollback command against a shared or
production database.

## Frontend checks

```powershell
cd frontend
npm ci
npm run format:check
npm run lint
npm run typecheck
npm test
npm run build
npm audit --audit-level=high
```

## Configuration

| Variable | Purpose | Default |
| --- | --- | --- |
| `WEBGUARD_HTTP_ADDRESS` | API listen address | `:8080` |
| `WEBGUARD_DATABASE_URL` | PostgreSQL connection URL | Local development URL |
| `WEBGUARD_DATABASE_PING_TIMEOUT` | Readiness database timeout | `2s` |
| `WEBGUARD_SHUTDOWN_TIMEOUT` | Graceful API shutdown timeout | `10s` |
| `WEBGUARD_SCANNER_CONNECT_TIMEOUT` | Complete validated-candidate connection timeout | `5s` |
| `WEBGUARD_SCANNER_TLS_HANDSHAKE_TIMEOUT` | TLS handshake timeout | `5s` |
| `WEBGUARD_SCANNER_RESPONSE_HEADER_TIMEOUT` | Response-header timeout | `10s` |
| `WEBGUARD_SCANNER_REQUEST_TIMEOUT` | Overall single-request deadline | `30s` |
| `WEBGUARD_SCANNER_MAX_RESPONSE_HEADER_BYTES` | Maximum response-header bytes | `65536` |
| `WEBGUARD_SCANNER_MAX_RESPONSE_BODY_BYTES` | Maximum response-body bytes | `1048576` |
| `WEBGUARD_SCANNER_DNS_TIMEOUT` | Per-resolution DNS timeout | `5s` |
| `WEBGUARD_SCANNER_SCAN_TIMEOUT` | Overall multi-hop scan deadline | `2m` |
| `WEBGUARD_SCANNER_MAX_REDIRECTS` | Redirects followed per scan, capped at five | `5` |
| `WEBGUARD_SCANNER_MAX_CONCURRENT_SCANS` | Process-local concurrent scan limit | `4` |
| `WEBGUARD_TEST_DATABASE_URL` | Explicit database used by integration tests | None |
| `VITE_API_PROXY_TARGET` | Vite development proxy destination | `http://localhost:8080` |

Do not commit `.env` files or real credentials. The Compose fallback password is
explicitly local-only and must not be used for shared or hosted deployments.

## Project governance

- [`PROJECT_SPEC.md`](Development%20Documents/PROJECT_SPEC.md)
- [`DEVELOPMENT_PLAN.md`](Development%20Documents/DEVELOPMENT_PLAN.md)
- [`SECURITY_REQUIREMENTS.md`](Development%20Documents/SECURITY_REQUIREMENTS.md)
- [`SECURITY_TRACEABILITY_MATRIX.md`](Development%20Documents/SECURITY_TRACEABILITY_MATRIX.md)
- [`THREAT_MODEL.md`](Development%20Documents/THREAT_MODEL.md)
- [`SECURITY.md`](Development%20Documents/SECURITY.md)
- [`SECURITY_REVIEW.md`](Development%20Documents/SECURITY_REVIEW.md)
- [`HANDOFF.md`](Development%20Documents/HANDOFF.md)

## Phase 11 verification status

Against baseline commit `786e543`, the Go formatting check, `go mod verify`,
`go vet ./...`, the serial uncached `WEBGUARD_TEST_DATABASE_URL` suite
(`go test -p 1 ./... -count=1`, including `internal/csp`), and both backend
builds passed. Frontend format, lint, type-check, 9 tests, build, and
`npm audit` passed with 0 vulnerabilities. Compose configuration and image
builds passed, Gitleaks found no leaks, and IDE lint diagnostics were clear. A
dedicated AI security review found no medium, high, or critical issues.

`govulncheck` was not rerun successfully for Phase 11 and remains blocked from
the baseline Windows sandbox attempt. Hosted CI and human review remain
pending. No security requirement is promoted to Verified and no threat is
promoted to Mitigated. CSP findings describe a defence-in-depth control and do
not prove XSS or exploitability. Phase 11 is complete; Phase 12 is the next
planned phase but is not assigned. The stop-at-phase-boundary rule remains in
force.
