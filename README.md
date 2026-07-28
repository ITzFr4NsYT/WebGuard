# WebGuard Auditor

WebGuard Auditor is a defensive web security configuration auditing platform for
authorised targets. The repository contains target registration and a bounded
scan workflow: a Go API, React frontend, PostgreSQL, versioned migrations,
syntax-only URL normalisation, IP/DNS destination validation, pinned outbound
HTTP connections, fully revalidated manual redirects, persisted scan
transactions, and a deterministic versioned rules engine with constrained,
immutable finding persistence. Phases 11–14 add bounded CSP, value-free cookie,
controlled CORS, and TLS certificate analysis. Phase 15 adds versioned,
persisted posture scores and a focused analyst results interface. Phase 16 adds
timestamped same-target scan history and deterministic persisted-result
comparison. The
production registry contains 47 rules: ten header/transport, 13 CSP, ten
cookie, seven contextual CORS, and seven TLS rules.

Scanning is available only for registered targets whose authorisation was
confirmed. Production scans evaluate HTTPS enforcement and downgrade behavior,
HSTS presence, syntax, and max-age, X-Content-Type-Options, Referrer-Policy,
X-Frame-Options, Server, X-Powered-By, and CSP. CSP checks cover missing
enforcement; report-only policy without enforcement; missing `default-src`,
`object-src`, `base-uri`, or `frame-ancestors`; unsafe inline or dynamic
evaluation; wildcard, plain HTTP, and broad scheme sources; duplicate
directives; and invalid or suspicious syntax. Ten cookie checks cover missing
Secure, HttpOnly, and SameSite attributes; SameSite=None without Secure; broad
Domain and root Path scope; __Secure- and __Host- prefix violations; conflicting
same-name scopes; and long-lived sensitive-looking cookies. Controlled CORS
analysis adds exactly two credential-free requests to the final canonical URL:
a `GET` with `Origin: https://attacker.invalid` and an `OPTIONS` request with
that origin plus fixed `GET`/`Content-Type` preflight headers. The destination
is validated again before each request, redirects are not followed, and only
bounded CORS response metadata enters the in-memory rule context. Seven
contextual rules cover wildcard origin, attacker-origin reflection,
credentials, missing `Vary: Origin`, broad methods, broad headers, and
inconsistent preflight behavior. A wildcard alone is informational rather than
critical. Persisted findings can be retrieved and displayed in the generic
findings UI. Every HTTPS redirect attempt also retains bounded leaf-certificate
metadata, including failed verification attempts, and evaluates validity,
hostname, trust, self-signing, 30-day expiry, and reliably detectable weak
cryptography without weakening TLS verification or issuing extra requests.
The results interface displays the overall and six category scores, transparent
root-deduplicated deductions, filterable finding details, redirect history,
value-free cookie attributes, bounded TLS observations, and explicit tool
limitations. Scan history includes timestamps and available scores, and two
distinct completed scans for the selected target can be compared without
altering history. Authentication, exports, and reporting remain later work, so
this local-development prototype is not approved for public deployment.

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

Successful verified handshakes expose bounded leaf-certificate metadata from
the existing connection state. Typed TLS verification failures expose only
available certificate metadata and a stable error category; raw certificate
errors, DER data, and complete chains are not stored.

The client uses `WebGuard-Auditor/0.1 authorised-security-assessment` as its
identifiable user agent. Redirects are followed only by the separate scanner
orchestrator, which treats every hop as a new untrusted destination, resolves
relative locations, re-runs URL/DNS/IP validation, detects loops and downgrade
metadata, and follows at most five redirects.

## Scan workflow

The scan API runs synchronously under a scan-wide deadline and a bounded
process-local concurrency limit. It persists a terminal scan status, ordered
HTTP transaction metadata, bounded TLS certificate observations, immutable
versioned score snapshots, and bounded value-free cookie observations.
Transactions, findings, certificates, score data, cookie observations, and the
terminal state are committed atomically. Response bodies and complete
cookie/authentication values are never stored; sensitive headers are redacted
and URL query values are omitted from scan records.

## Rules and findings

`backend/internal/rules` provides versioned rule metadata, deterministic
registration/execution, cloned scan inputs, and safe evaluator failure handling.
`backend/internal/findings` requires bounded evidence, explanation, impact,
remediation, severity, confidence, and references while removing URL queries
and fragments, stripping control characters, and redacting secret-like
evidence.

Migration `00003_create_findings.sql` stores rule IDs and versions in constrained
finding rows and rejects updates to historical findings. Scan completion writes
transactions, findings, and terminal state atomically. Migration
`00004_allow_multiple_rule_findings.sql` permits one rule to emit multiple
same-titled findings for distinct observations, while per-scan sequence
uniqueness remains enforced. Migration
`00005_create_tls_certificate_observations.sql` stores at most six constrained,
immutable leaf-certificate observations per scan and keeps them atomic with
transactions, findings, and terminal state. The production registry
contains the ten deterministic Phase 10 header/transport rules, 13 Phase 11 CSP
rules, ten Phase 12 cookie rules, seven Phase 13 CORS rules, and seven Phase 14
TLS rules. Migration `00006_create_score_and_cookie_snapshots.sql` adds
normalised, constrained, immutable score/category/deduction snapshots and
bounded value-free cookie observations. New completed scans use scoring model
version 1: start at 100; deduct 25/15/8/3/0 for
Critical/High/Medium/Low/Informational root issues; clamp scores to 0–100; and
produce the six planned category scores. Explicit root mappings prevent
overlapping findings from being penalised twice. Existing scans are not
silently rescored and report score unavailable. The CSP parser handles multiple enforced
and report-only header
fields as separate policies and uses the first occurrence of a duplicate
directive while emitting a diagnostic. Parsing is capped at 16 headers per
type, 8192 bytes per header, 32768 bytes total, 128 directives per policy, 256
tokens per directive, 1024 bytes per token, and 128 diagnostics; each CSP rule
emits at most 64 findings. CSP evidence redacts nonce and hash values, URL
queries, and secret-like text. Findings use only bounded, minimised/redacted
scan data and remain subject to human interpretation. At every response hop,
the cookie parser extracts only bounded security metadata into value-free
in-memory observations (at most 64 observations, 8192 bytes per header, 256
characters per name, and 1024 per retained attribute). Raw `Set-Cookie` values
are redacted before transaction persistence. Phase 12 originally used the
observations only for validated value-free findings; Phase 15 additionally
persists bounded value-free observation snapshots for summaries and
comparison.

Phase 13 CORS probes reuse the pinned, timeout- and size-bounded HTTP client but
are not redirect transactions. They run only after a successful baseline scan,
against that scan's final URL, with fresh destination validation immediately
before each request and automatic redirects disabled. No cookies,
`Authorization`, or proxy credentials are sent. Probe bodies, arbitrary
headers, and probe records are not persisted; only status and bounded relevant
CORS headers are cloned into rule evaluation. Results are route-specific and
unauthenticated, so they do not establish access to authenticated or sensitive
data and may vary by route, origin, method, or authentication state.

Phase 14 does not perform separate TLS probes, cipher-suite enumeration,
revocation or certificate-transparency validation, or a complete cryptographic
assessment. Certificate fields are control-stripped and bounded; DNS names are
deduplicated and sorted. The seven rules cover expired and not-yet-valid
certificates, hostname mismatch, untrusted chains, self-signed leaf
certificates, expiry within 30 days, and MD2/MD5/SHA-1 signatures or RSA keys
below 2048 bits. Phase 15 exposes the persisted observations through a
versioned API and dedicated inert frontend summary without expanding the
Phase 14 collection scope.

## Scan history and comparison

`backend/internal/compare` is a read-only service over persisted scan records.
`GET /api/v1/scans/compare?base={scanId}&current={scanId}` accepts two distinct
completed scans belonging to the same target. It compares only stored score,
finding, response-header, value-free cookie, redirect, and certificate
snapshots; it does not rescan, recompute historical scores, or mutate either
scan.

Findings are classified deterministically as new, resolved, changed, or
unchanged. Matching uses stable rule-family identity, affected URL, and bounded
rule-specific identity evidence. Rule-version, severity, confidence, evidence,
and guidance differences remain visible as changes, while conservative
fallbacks avoid silently matching unrelated multi-instance findings.
Pre-Phase 15 scores and cookie snapshots are explicitly unavailable. Cookie
availability is deliberately inferred from score-snapshot presence: migration
6 introduced both atomically, so a snapshot-era scan with zero cookies remains
available as an empty comparison.

The frontend exposes timestamped same-target history, distinct-scan selectors,
score movement, all four finding classifications, and persisted header, cookie,
redirect, and certificate differences. Historical target-controlled strings
are rendered as inert React text.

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
| `GET` | `/api/v1/scans/{scanId}/score` | Retrieve the immutable score snapshot or explicit historical unavailability |
| `GET` | `/api/v1/scans/{scanId}/cookies` | Retrieve bounded value-free cookie observations |
| `GET` | `/api/v1/scans/{scanId}/certificates` | Retrieve bounded TLS certificate observations |
| `GET` | `/api/v1/scans/compare?base={scanId}&current={scanId}` | Compare two distinct completed scans for the same target |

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

## Phase 16 completion and verification

Phase 16 — Scan History and Comparison and Milestone 7 are complete at the
local implementation boundary from Phase 15 commit `22b04aa`. Local evidence
passed: clean Go formatting, module verification, vet, uncached full Go tests,
API/migrate builds, migrations through 6, PostgreSQL target/scan integration,
the real PostgreSQL comparison integration (including no mutation and
cross-target rejection), frontend format/lint/typecheck/Vitest 20/20/build/audit,
`govulncheck` with no vulnerabilities, Compose configuration and all three
image builds, Docker Gitleaks 8.28.0 `--no-git --redact`, clean IDE diagnostics,
and a dedicated AI security review with no medium, high, or critical defects.

Hosted CI and human security review remain incomplete. Controls remain
Implemented rather than Verified, TM-007 remains Partially Mitigated, and the
application remains loopback-only. Phase 17 — Export and Reporting is next in
the plan but is not assigned. No Phase 16 commit is claimed by this
documentation update.
