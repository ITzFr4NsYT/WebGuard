# WebGuard Auditor — Session Handoff

## 1. Session Metadata

- **Date:** 2026-07-20
- **Agent or model:** GPT-5.6 Sol
- **Branch:** `master`
- **Latest commit:** `fc0ddb4` — Phase 5 DNS and destination validation baseline
- **Session objective:** Implement Phase 6 — Safe Outbound HTTP Client only.

## 2. Current Project Status

- **Current development area:** Scanner safe outbound HTTP foundation
- **Current objective:** Pinned validated-IP connections, TLS/Host preservation, proxy and redirect restrictions, bounded requests, typed safe errors, tests, and security evidence
- **Objective status:** Complete
- **Last completed objective:** Phase 6 — Safe Outbound HTTP Client
- **Next recommended objective:** Phase 7 — Safe Redirect Handling, only after human review and explicit assignment in a new session
- **Overall repository state:** Operational target workflow plus isolated, tested IP, DNS, destination validation, and single-hop HTTP client; no public scan API, redirect following, or scan orchestration exists

## 3. Repository State

### Implemented components

- Go 1.26 API using `net/http`, `log/slog`, and `pgx/v5`.
- Environment-backed configuration with validated addresses, PostgreSQL URLs, and bounded durations.
- Process liveness and database-backed readiness endpoints.
- React 19, TypeScript 6, and Vite 8 target registration and management UI with readiness status.
- PostgreSQL 18, backend, and frontend Compose services.
- Go and frontend unit tests, formatting, linting, type-checking, builds, dependency checks, and CI workflow.
- Embedded versioned PostgreSQL migrations and a hardened one-shot migration service.
- Authorised-target model and parameterised pgx repository with create, list, retrieve, and delete operations.
- Syntax-only HTTP/HTTPS URL normalisation with typed errors, IDNA hostname canonicalisation, and no DNS or HTTP calls.
- Versioned target CRUD API with bounded JSON parsing, request IDs, and sanitised error envelopes.
- PostgreSQL integration tests for migration rollback, persistence, CRUD operations, and database constraints.
- Standard-library-only IPv4/IPv6 classifier with canonicalisation, stable blocked reason codes, mapped-address protection, fail-closed IPv6 policy, and boundary tests.
- Injectable DNS resolver interface and system resolver with caller cancellation, a mandatory timeout capped at 30 seconds, typed safe failures, and deterministic deduplication.
- Destination validator that handles literals, blocks localhost-style and ambiguous numeric names, validates every answer, rejects mixed or empty responses, and returns only canonical candidates with the hostname retained.
- Isolated single-hop HTTP client with copied candidate snapshots, deterministic validated-IP fallback, canonical URL checks, preserved HTTP Host and TLS verification, no proxy or redirect following, bounded responses, and typed safe errors.
- Centrally validated scanner connection, TLS, response-header, overall-request, header-size, and body-size limits.

### Components not implemented

- Redirect validation, scan orchestration/API/persistence, rules, authentication, and reports.

### Application entry points

- Backend: `backend/cmd/api/main.go`
- Frontend: `frontend/src/main.tsx`
- Local environment: `docker-compose.yml`

### Local service layout

- Frontend: `127.0.0.1:5173`; proxies `/health` and `/api` to the backend inside Compose.
- Backend: `127.0.0.1:8080`; serves health and `/api/v1/targets` endpoints.
- PostgreSQL: `127.0.0.1:5432`; readiness dependency for the backend.

## 4. Work Completed

- Initialised the Git repository without creating a commit.
- Added backend configuration, database pool, health handlers, router, server lifecycle, and tests.
- Added the frontend shell, API readiness state, accessibility semantics, and tests.
- Added pinned container image tags, non-root application containers, local-only port bindings, and health checks.
- Added `.env.example`, `.gitignore`, CI, security documentation, README, AI log, and traceability evidence.
- Confirmed no scanner or outbound request functionality was introduced.
- Added reversible embedded migrations and a dedicated `webguard-migrate` command.
- Added the bounded target table, opaque UUID public IDs, timestamps, and mandatory true authorisation confirmation.
- Added target creation and public-ID retrieval using parameterised pgx queries.
- Added unit and PostgreSQL integration tests and a CI PostgreSQL service.
- Added a migration-gated Compose startup sequence without granting migration responsibility to the API process.
- Added typed URL validation and normalisation for explicit HTTP/HTTPS URLs, credentials, hostnames, control characters, length, fragments, casing, ports, IP literals, and IDNA.
- Added target list/delete persistence, four versioned target endpoints, 16 KiB request bounds, request IDs, and safe error mapping.
- Added the authorised target form, client-side convenience validation, target list/delete UI, same-origin API client, and proxy configuration.
- Added Phase 3 domain, API, database, and frontend tests and updated traceability for SR-001, SR-003, SR-017, and SR-018.
- Added an isolated scanner validation package using `net/netip` and explicit IANA/RFC prefixes with no new dependency.
- Added deterministic classification for private, unique-local, loopback, link-local, multicast, unspecified, reserved, documentation, benchmark, carrier-grade NAT, mapped IPv4, and known metadata destinations.
- Added Phase 4 category, boundary, malformed-input, canonicalisation, mapped-bypass, and representative public-address tests.
- Completed a separate adversarial review, corrected an IPv6 fail-open gap and missing current-range coverage, and updated SR-004 evidence.
- Committed the reviewed Phase 1 through Phase 4 baseline as `54ec3ed` after explicit approval.
- Added the resolver interface and timeout-bounded production implementation without adding dependencies.
- Added typed DNS timeout, cancellation, lookup-failure, and empty-result errors that do not expose raw resolver details.
- Added destination validation for literals and hostnames, all-answer IP classification, mixed-answer rejection, localhost blocking, candidate deduplication, and hostname preservation.
- Added focused resolver and destination tests for public-only, private-only, mixed, empty, failed, malformed, mapped, cancellation, timeout, and safe-error behavior.
- Committed the reviewed Phase 5 baseline as `fc0ddb4` before beginning Phase 6.
- Added a custom per-request transport that dials only copied and revalidated candidates while preserving hostname identity for HTTP and TLS.
- Added GET/HEAD restrictions, the identifiable WebGuard user agent, disabled proxy inheritance, disabled redirect following, TLS 1.2 minimum verification, layered timeouts, bounded response headers/bodies, and connection cleanup.
- Added Phase 6 tests for pinning, rebinding, candidate mutation, fallback, proxy variables, redirects, TLS trust/hostname checks, timeouts, limits, cancellation, cleanup, canonical URLs, and safe errors.

## 5. Architecture and Security Decisions

- Liveness has no database dependency; readiness performs a bounded database ping.
- Database failures return only `{"status":"unavailable"}` and never raw dependency errors.
- The browser calls same-origin `/health`; Vite proxies it to the backend, so an application-wide permissive CORS policy is unnecessary.
- The backend runtime runs as an unprivileged user with a read-only filesystem, dropped capabilities, and `no-new-privileges`.
- Compose ports bind to loopback only. The fallback database password is explicitly local-only.
- PostgreSQL 18 data is mounted at `/var/lib/postgresql`, matching the current official image layout.
- No redirect handling, public scan API, persistence, or scanner orchestration exists.
- Migrations run in a separate one-shot process before API startup, allowing hosted deployments to separate DDL and runtime privileges.
- Target persistence rejects unconfirmed authorisation and credential-bearing or malformed URLs before database access.
- The target schema stores only Phase 2 registration fields, bounds untrusted text, and keeps owner optional.
- URL registration is syntax-only. IP literals are accepted for Phase 4 classification; registration never resolves or contacts a target.
- Backend validation is authoritative. Request bodies are bounded and unknown JSON fields, extra JSON values, missing authorisation, and malformed targets are rejected.
- Public responses expose UUID identifiers, not internal database IDs. API failures use stable codes, generic dependency messages, and request IDs.
- IP classification is isolated under `backend/internal/scanner/validation` and is not connected to target registration, DNS, API behavior, or outbound networking.
- IP parsing is strict and fail-closed: ambiguous legacy IPv4 forms, scoped IPv6, hostnames, and malformed literals are invalid rather than public.
- IPv4-mapped IPv6 is unmapped before policy evaluation; blocked mapped forms receive a stable reason code.
- Known metadata endpoints are classified before their broader local ranges. IPv6 outside the current IANA `2000::/3` global-unicast allocation is blocked by default.
- DNS is performed only through the injected resolver boundary. The production resolver applies both caller cancellation and its own bounded timeout.
- Any blocked or invalid DNS answer rejects the complete result, including mixed public and blocked responses.
- Localhost-style and ambiguous digits-and-dots hostnames are rejected before DNS; direct IP literals are classified without DNS.
- Validated destinations separate the canonical hostname from candidate IPs; the Phase 6 client dials returned candidates directly while retaining the hostname for TLS verification and HTTP Host handling.
- DNS caching is intentionally not introduced. Each validation call represents one lookup snapshot; candidates remain immutable for that result.
- The HTTP client copies and revalidates each destination snapshot, then ignores the transport-supplied hostname and dials candidates directly in resolver order.
- Each request uses a fresh transport with proxy inheritance disabled and keep-alives disabled, preventing cross-snapshot connection reuse.
- The canonical URL hostname must match the destination hostname. TLS verifies that hostname and cannot be disabled through production configuration.
- Phase 6 returns redirect responses without following them; Phase 7 must revalidate every redirect hop before any new connection.
- Responses are collected within configured header/body limits under an overall deadline and closed before the client returns.

## 6. Database and Migration State

- **Current migration version:** 1 (`00001_create_targets.sql`)
- **Schema changes:** `targets` table and Goose version metadata
- **Persistence:** Named Compose volume `postgres-data`
- **Migration execution:** Dedicated `webguard-migrate up|down` binary; Compose runs `up` before the API
- **Known concerns:** The Compose fallback credential is local-only. Hosted deployments should use separate migration and runtime database roles.

## 7. API State

| Method | Path | Status | Notes |
| --- | --- | --- | --- |
| GET | `/health/live` | Implemented and tested | Returns 200 while the API process is serving |
| GET | `/health/ready` | Implemented and tested | Returns 200 with PostgreSQL and 503 without it |
| POST | `/api/v1/targets` | Implemented and tested | Validates and registers an authorised target |
| GET | `/api/v1/targets` | Implemented and tested | Lists targets newest first |
| GET | `/api/v1/targets/{targetId}` | Implemented and tested | Retrieves by public UUID |
| DELETE | `/api/v1/targets/{targetId}` | Implemented and tested | Hard-deletes by public UUID |

Errors use `error.code`, `error.message`, and `error.requestId`; internal
dependency details are not returned.

## 8. Frontend State

- `frontend/src/App.tsx` renders readiness, target registration, and target management states.
- `frontend/src/features/targets/` contains the accessible form and plain-text target list.
- `frontend/src/api/client.ts` handles the versioned API and safe error fallbacks.
- `frontend/src/App.test.tsx` contains 6 tests covering readiness, authorisation, create/delete, and raw-error non-disclosure.
- Scanner actions and unsafe HTML rendering remain absent.

## 9. Tests and Validation

| Command or check | Result | Notes |
| --- | --- | --- |
| `gofmt -l .` | Passed | No unformatted backend files |
| `go vet ./...` | Passed | No findings |
| `go test ./...` | Passed | Uncached PostgreSQL-backed API, configuration, URL, migration, and CRUD repository tests |
| `go build ./cmd/api` | Passed | Local backend build |
| `go build ./cmd/migrate` | Passed | Dedicated migration binary build |
| `go mod verify` | Passed | All modules verified |
| `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` | Passed | No vulnerabilities found |
| `TestNormaliseURL` / `TestNewCreateParams` | Passed | URL schemes, credentials, hosts, controls, length, fragments, IDNA, and canonicalisation |
| Target API tests | Passed | CRUD routes, body bounds, authorisation, request IDs, and sanitised dependency failures |
| `TestPhase2Database` | Passed | Migration up/down/up, create/list/retrieve/delete, public IDs, not-found behavior, and authorisation constraints |
| `npm run format:check` | Passed | Prettier |
| `npm run lint` | Passed | ESLint, zero warnings |
| `npm run typecheck` | Passed | TypeScript project build |
| `npm test` | Passed | 6 tests |
| `npm run build` | Passed | Vite production build |
| `npm audit --audit-level=high` | Passed | 0 vulnerabilities |
| `docker compose config --quiet` | Passed | Compose configuration valid |
| `docker compose up --build --detach` | Passed | Migration completed; frontend, backend, and PostgreSQL started |
| Compose migration service | Passed | Exited 0 before API startup; migration version 1 current |
| Compose health checks | Passed | PostgreSQL, backend, and frontend healthy |
| Gitleaks 8.28.0 workspace scan | Passed | No leaks found |
| Target API proxy exercise | Passed | Created, listed, retrieved, and deleted a target; fragment/casing normalisation confirmed |
| Static no-network review | Passed | Target package contains no DNS resolver, dialer, or HTTP client |
| Phase 4 focused tests | Passed | IPv4/IPv6 blocked categories, explicit range boundaries, mapped forms, malformed inputs, normalisation, metadata precedence, and public positives |
| Phase 4 adversarial review | Passed after correction | Initial IPv6 fail-open and range-coverage findings were corrected; follow-up found no critical, high, or medium issues |
| Phase 4 static no-network review | Passed | Scanner validation package contains no resolver, dialer, or HTTP client |
| Final Phase 4 backend suite | Passed | Formatting, module verification, vet, uncached PostgreSQL-backed tests, command builds, vulnerability scan, and IDE diagnostics |
| Phase 5 resolver tests | Passed | Timeout bounds, cancellation, lookup failure, empty results, deduplication, and safe error text |
| Phase 5 destination tests | Passed | Public, private, mixed, empty, failed, localhost, literal, malformed, mapped, and invalid-answer cases |
| `TestRejectMixedDNSResults` | Passed | A blocked answer rejects the complete candidate set regardless of answer order |
| Phase 5 static network review | Passed | Intended DNS resolver exists; no HTTP client, dialer, TLS transport, or API integration exists |
| Phase 5 adversarial review SR-005-01 | Passed | No critical, high, or medium findings; suggested test hardening added |
| Final Phase 5 backend suite | Passed | Formatting, vet, uncached tests, command builds, module verification, vulnerability scan, and IDE diagnostics |
| Phase 6 pinned-dial tests | Passed | Exact candidate IP/port, ordered fallback, IPv6 formatting, Host/user-agent preservation, and snapshot-copy behavior |
| Phase 6 rebinding test | Passed | Resolver changes after validation cannot alter the dialed candidate |
| Phase 6 proxy/redirect test | Passed | HTTP/HTTPS proxy variables are ignored and 3xx responses are not followed |
| Phase 6 TLS tests | Passed | Trusted hostname succeeds; untrusted and hostname-mismatched certificates fail safely |
| Phase 6 limit tests | Passed | Connect, TLS, header, overall deadlines, header/body caps, cancellation, and closure are enforced |
| Phase 6 safe-error tests | Passed | Stable typed errors omit hostnames, IPs, URLs, certificate details, and dependency messages |
| Phase 6 security review SR-005-02 | Passed | No critical, high, or medium findings; candidate-copy and canonical-URL hardening added |
| Final Phase 6 backend suite | Passed | Formatting, module verification, vet, uncached PostgreSQL-backed tests, both builds, vulnerability scan, and IDE diagnostics |
| Final Phase 6 frontend suite | Passed | Format, lint, type-check, 6 tests, build, and high-severity audit with 0 vulnerabilities |
| Final Phase 6 Compose build | Passed | Configuration valid and backend, migrate, and frontend images built |
| Final Phase 6 Gitleaks scan | Passed | Gitleaks 8.28.0 found no workspace leaks |

### Checks not run

- Hosted GitHub Actions: not run because no remote exists.
- Container vulnerability scan: not configured in baseline CI and not run locally.
- End-to-end browser automation: not configured; the target workflow was exercised through the live frontend proxy.

## 10. Dependencies and Configuration

### Significant dependencies

- Backend: `github.com/jackc/pgx/v5` for PostgreSQL pooling and parameterised access, `github.com/pressly/goose/v3` for migrations, `github.com/google/uuid` for public target/request identifiers, and `golang.org/x/net/idna` for hostname canonicalisation.
- Frontend: React, Vite, TypeScript, Vitest, Testing Library, ESLint, and Prettier.

### Environment variables

| Variable | Purpose | Required | Secret |
| --- | --- | --- | --- |
| `WEBGUARD_HTTP_ADDRESS` | API listen address | No | No |
| `WEBGUARD_DATABASE_URL` | PostgreSQL connection URL | No for local defaults | Yes in shared environments |
| `WEBGUARD_DATABASE_PING_TIMEOUT` | Readiness timeout | No | No |
| `WEBGUARD_SHUTDOWN_TIMEOUT` | Graceful shutdown timeout | No | No |
| `WEBGUARD_SCANNER_CONNECT_TIMEOUT` | Complete validated-candidate connection timeout | No | No |
| `WEBGUARD_SCANNER_TLS_HANDSHAKE_TIMEOUT` | TLS handshake timeout | No | No |
| `WEBGUARD_SCANNER_RESPONSE_HEADER_TIMEOUT` | Response-header timeout | No | No |
| `WEBGUARD_SCANNER_REQUEST_TIMEOUT` | Overall single-request deadline | No | No |
| `WEBGUARD_SCANNER_MAX_RESPONSE_HEADER_BYTES` | Maximum response-header bytes | No | No |
| `WEBGUARD_SCANNER_MAX_RESPONSE_BODY_BYTES` | Maximum response-body bytes | No | No |
| `WEBGUARD_TEST_DATABASE_URL` | Explicit database for integration tests | Yes for database tests | Yes |
| `POSTGRES_DB` | Local database name | No | No |
| `POSTGRES_USER` | Local database user | No | No |
| `POSTGRES_PASSWORD` | Local database password | No | Yes |
| `VITE_API_PROXY_TARGET` | Development proxy target | No | No |

## 11. Known Issues or Inconsistencies

- npm prints `Unknown env config "devdir"` on this workstation. The setting is outside this repository and did not affect checks.
- The first npm install stalled and a native optional dependency was temporarily corrupt; a diagnostic reinstall corrected it and platform-neutral container installation passed.
- `SR-015` and `SR-025` are marked Implemented, not Verified, because hosted CI and human review evidence do not exist yet.
- `SR-018` and `SR-019` are marked Implemented, not Verified, because hosted CI and human review evidence do not exist yet.
- `SR-001`, `SR-003`, and `SR-017` are marked Implemented, not Verified; SR-001 requires manual authorisation-control review and hosted CI has not run.
- `SR-004` now has destination-integration evidence but remains Implemented because human review is pending.
- `SR-005`, `SR-008`, `SR-009`, and `SR-010` are Implemented, not Verified, because human review and hosted CI evidence remain pending.
- `SR-007` and `SR-024` are In progress: Phase 6 provides request limits, cancellation, and cleanup, while redirect limits and scan-level concurrency remain later work.
- Gitleaks is not installed on the workstation PATH; the pinned 8.28.0 container completed the scan instead.

## 12. Blockers and Incomplete Work

No Phase 6 blocker or partial deliverable remains. The client is intentionally
not connected to target registration or a public scan API. TM-002 remains In
progress until the isolated validated connection is integrated and human
reviewed. Redirects remain disabled until Phase 7 supplies complete per-hop
validation.

## 13. Recommended Next Actions

1. Complete human review of the Phase 5 and Phase 6 resolver, destination, pinning, TLS, proxy, limit, and error-handling controls.
2. Review and commit the uncommitted Phase 6 work only if explicitly requested.
3. Begin Phase 7 only in a separately assigned session, with complete URL, DNS, IP, and connection revalidation for every redirect hop.

## 14. Useful Commands

```powershell
docker compose up --build --detach
docker compose ps
docker compose down

cd backend
$env:WEBGUARD_TEST_DATABASE_URL = "postgres://<test-user>:<test-password>@localhost:5432/<test-database>?sslmode=disable"
go test ./...
go vet ./...
go run ./cmd/migrate up
go run ./cmd/migrate down

cd ..\frontend
npm ci
npm run lint
npm run typecheck
npm test
npm run build
```

## 15. Important File Map

| Area | Path | Purpose |
| --- | --- | --- |
| Backend entry | `backend/cmd/api/main.go` | Process lifecycle and HTTP server |
| Backend API | `backend/internal/api/` | Health and target routing, request IDs, errors, and handlers |
| Configuration | `backend/internal/config/config.go` | Environment parsing and validation |
| Database | `backend/internal/database/postgres.go` | PostgreSQL pool creation |
| Migrations | `backend/migrations/`, `backend/cmd/migrate/main.go` | Embedded schema versions and dedicated runner |
| Target domain | `backend/internal/target/` | URL normalisation, target model, repository, and tests |
| DNS resolver | `backend/internal/scanner/dns/` | Resolver interface, bounded production resolver, typed errors, and tests |
| Scanner validation | `backend/internal/scanner/validation/` | IP policy, all-answer destination validation, candidate output, and tests |
| Outbound HTTP client | `backend/internal/scanner/httpclient/` | Pinned transport, TLS/Host identity, limits, typed errors, and tests |
| Frontend workflow | `frontend/src/App.tsx`, `frontend/src/features/targets/` | Readiness and authorised target management |
| Local environment | `docker-compose.yml` | Migration-gated local service stack |
| CI | `.github/workflows/ci.yml` | Quality and security checks |
| Traceability | `Development Documents/WebGuard_Auditor_Security_Traceability_Matrix.md` | Security evidence status |

## 16. Documentation Updated

- [x] README.md
- [x] HANDOFF.md
- [x] SECURITY.md
- [x] Security traceability matrix
- [x] SECURITY_REVIEW.md
- [x] Environment-variable documentation
- [x] AI_DEVELOPMENT_LOG.md
- [ ] Project specification
- [x] Threat model
- [x] Target API documentation
- [x] Phase 5 DNS and destination-validation evidence
- [x] Phase 6 outbound HTTP and validated-dial evidence

## 17. Final Checklist

- [x] Repository inspected after changes
- [x] Completed and incomplete work distinguished
- [x] Relevant tests, builds, and scans run
- [x] Failing attempts and corrections documented
- [x] Security-sensitive decisions documented
- [x] No known secrets or sensitive target data added
- [x] Phase 7 identified without starting it
