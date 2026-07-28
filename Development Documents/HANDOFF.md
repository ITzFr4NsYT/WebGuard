# WebGuard Auditor — Session Handoff

## 1. Session Metadata

- **Date:** 2026-07-28
- **Agent or model:** GPT-5 Codex
- **Branch:** `master`
- **Baseline commit:** `786e543`
- **Session objective:** Implement and document Phase 14 TLS certificate analysis.

## 2. Current Project Status

- **Current development area:** Phase 14 complete; Milestone 6 preparation
- **Current objective:** Stop at the completed Phase 14 boundary
- **Objective status:** Complete
- **Last completed objective:** Phase 14 — TLS Certificate Analysis
- **Next planned objective:** Phase 15, not assigned
- **Overall repository state:** Operational target and synchronous scan workflows, 47 production rules (ten header/transport, 13 CSP, ten cookie, seven CORS, seven TLS), constrained immutable finding and TLS-observation persistence, a findings GET API, and safe generic frontend findings display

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
- Deterministic versioned rule interface, registry, executor, and isolated evaluation context.
- Bounded finding model with required evidence, severity/confidence types, URL minimisation, control-character removal, and secret-like evidence redaction.
- Migration 3 `findings` table with rule-version preservation, database constraints, and update rejection for historical rows.
- Atomic persistence of transactions, findings, and terminal scan state.
- Deterministic ten-rule production registry covering HTTPS
  enforcement/downgrade, HSTS presence/syntax/max-age,
  X-Content-Type-Options, Referrer-Policy, X-Frame-Options, Server, and
  X-Powered-By.
- Bounded deterministic CSP parser for multiple enforced and report-only header
  fields, with first-directive-wins duplicate handling and diagnostics.
- Thirteen registered CSP rules covering missing enforcement; report-only
  without enforcement; missing `default-src`, `object-src`, `base-uri`, and
  `frame-ancestors`; unsafe inline/eval, wildcard, plain HTTP, and broad scheme
  sources; duplicate directives; and invalid or suspicious syntax.
- Bounded cookie parser that examines `Set-Cookie` at every response hop and
  retains only value-free in-memory observations: names, source URLs, relevant
  attributes, expiry metadata, and bounded malformed/duplicate diagnostics.
- Ten registered cookie rules covering missing Secure, HttpOnly, and SameSite;
  SameSite=None without Secure; broad Domain and root Path scope; __Secure- and
  __Host- prefix violations; conflicting same-name scopes; and long-lived
  sensitive-looking cookies.
- `Set-Cookie` is redacted before transaction persistence. Cookie observations
  are not persisted; only validated, bounded, value-free findings follow the
  existing findings persistence and API path.
- Controlled CORS prober issuing exactly two credential-free requests to the
  successful baseline scan's final canonical URL: attacker-origin `GET` and a
  fixed `OPTIONS` preflight for `GET` plus `Content-Type`.
- Fresh destination validation before each CORS request, strict pinned dialing,
  no automatic redirects, no credentials, and no probe persistence.
- Bounded relevant-only CORS metadata cloned into rule evaluation, with safe
  partial/unavailable behavior.
- Seven contextual CORS rules covering wildcard origin, attacker-origin
  reflection, credentials, missing `Vary: Origin`, broad methods, broad
  headers, and inconsistent preflight behavior. Wildcard alone is
  informational, never critical.
- Bounded leaf-certificate observations collected from every existing HTTPS
  redirect attempt, including typed verification failures, with no additional
  network request and no insecure TLS option.
- Seven TLS rules covering expiry, not-yet-valid dates, hostname mismatch,
  untrusted chains, self-signed leaf certificates, expiry within 30 days, and
  reliably detectable weak signatures or RSA keys.
- Migration 5 constrained immutable TLS certificate observations and atomic
  persistence with transactions, findings, and terminal scan state.
- Ordered persisted findings retrieval through
  `GET /api/v1/scans/{scanId}/findings`.
- Frontend findings loading, error, empty, and detail display with inert
  rendering of hostile values.

### Components not implemented

- Phase 15 and later work, authentication and tenant isolation, rate limiting,
  exports, reports, comparison, background/distributed workers, and demo target.

### Application entry points

- Backend: `backend/cmd/api/main.go`
- Frontend: `frontend/src/main.tsx`
- Local environment: `docker-compose.yml`

### Local service layout

- Frontend: `127.0.0.1:5173`; proxies `/health` and `/api` to the backend inside Compose.
- Backend: `127.0.0.1:8080`; serves health, target, scan, transaction, and finding endpoints.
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
- Added Phase 9 finding types and validation with required bounded evidence,
  narratives, references, severity, confidence, and query-free affected URLs.
- Added deterministic versioned rule registration/execution with duplicate
  rejection, cloned inputs, stable ordering, and safe panic/error handling.
- Added migration `00003_create_findings.sql` with constrained immutable finding
  rows and rule-version preservation.
- Extended scan completion to evaluate rules and atomically persist HTTP
  transactions, findings, and terminal scan state.
- Wired production to an intentional empty registry; no real rule, findings
  endpoint, or findings UI was added.
- Added Phase 9 unit, service, and PostgreSQL integration coverage and review
  record SR-026-01. Subsequent human review was completed on 2026-07-20.
- Added ten Phase 10 production header/transport rules with deterministic,
  bounded, final-transaction evaluation and focused test coverage.
- Added production-rule finding persistence evidence and ordered findings
  retrieval through the versioned GET API.
- Added frontend findings display and tests proving hostile script- and
  image-like finding values remain inert.
- Recorded Phase 10 validation and AI-assisted review SR-026-02 without
  promoting any requirement to Verified or threat to Mitigated.
- Added the Phase 11 CSP parser with deterministic handling of separate
  enforced and report-only policies and first-duplicate-wins diagnostics.
- Registered 13 bounded passive CSP rules and added focused parser/rule tests.
- Added nonce/hash/query/credential/secret evidence redaction and defence-in-
  depth wording that makes no XSS or exploitability claim.
- Recorded Phase 11 validation and dedicated AI security review SR-026-03,
  which found no medium, high, or critical issues, without promoting any
  requirement to Verified or threat to Mitigated.
- Added the Phase 12 bounded, deterministic, value-free cookie parser and ten
  production cookie rules, with all-hop extraction before header redaction.
- Added parser, rule, redirect, scan-service, findings redaction, API,
  conditional PostgreSQL repository, and generic findings UI regression
  coverage proving sentinel cookie values do not cross persistence or response
  boundaries.
- Marked Phase 12 complete and, under explicit user authorisation, transitioned
  in the same session to Phase 13.
- Completed Phase 13's two-request CORS prober, safe rule-only observation
  pipeline, seven contextual rules, and focused security tests.
- Completed final verification and Milestone 5.
- Added bounded, deterministic leaf-certificate observation extraction from
  successful verified connections and typed TLS verification failures.
- Propagated observations through failed redirect attempts, scan outcomes, and
  cloned rule contexts without adding a probe or bypassing TLS verification.
- Added migration 5 and parameterised repository persistence/retrieval for at
  most six immutable certificate observations per scan.
- Added seven versioned TLS rules and raised the deterministic production
  registry from 40 to 47 rules.
- Updated the frontend lockfile from vulnerable transitive
  `brace-expansion` 5.0.7 to 5.0.8 after the current audit reported a
  high-severity denial-of-service advisory.
- Completed Phase 14 implementation and local non-PostgreSQL verification;
  Phase 15 is next but not assigned.

## 5. Architecture and Security Decisions

- Liveness has no database dependency; readiness performs a bounded database ping.
- Database failures return only `{"status":"unavailable"}` and never raw dependency errors.
- The browser calls same-origin `/health`; Vite proxies it to the backend, so an application-wide permissive CORS policy is unnecessary.
- The backend runtime runs as an unprivileged user with a read-only filesystem, dropped capabilities, and `no-new-privileges`.
- Compose ports bind to loopback only. The fallback database password is explicitly local-only.
- PostgreSQL 18 data is mounted at `/var/lib/postgresql`, matching the current official image layout.
- Scan routes remain local-development only; Compose binds them to loopback and
  no authentication or tenant boundary exists yet.
- Migrations run in a separate one-shot process before API startup, allowing hosted deployments to separate DDL and runtime privileges.
- Target persistence rejects unconfirmed authorisation and credential-bearing or malformed URLs before database access.
- The target schema stores only Phase 2 registration fields, bounds untrusted text, and keeps owner optional.
- URL registration is syntax-only. IP literals are accepted for Phase 4 classification; registration never resolves or contacts a target.
- Backend validation is authoritative. Request bodies are bounded and unknown JSON fields, extra JSON values, missing authorisation, and malformed targets are rejected.
- Public responses expose UUID identifiers, not internal database IDs. API failures use stable codes, generic dependency messages, and request IDs.
- IP classification remains separate from registration but is enforced by
  destination validation before every scan and redirect connection.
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
- Phase 14 reads certificate metadata only from the existing verified
  connection or Go's typed verification failure. It performs no independent
  handshake, retry, trust decision, or additional request.
- Only the leaf certificate is retained. Raw DER, raw verification errors,
  intermediate/root certificates, OCSP data, and SCTs are excluded.
- Certificate observations are capped at the six requests permitted by the
  five-redirect limit. Subject/issuer, serial, DNS names, algorithms, URLs, and
  categories are bounded and control-stripped before rule evaluation.
- A fixed observation timestamp makes validity and 30-day expiry evaluation
  deterministic. Self-signing requires matching raw issuer/subject plus a
  valid signature by the leaf key; a self-signed finding suppresses the
  redundant generic untrusted-chain finding.
- Weak cryptography is deliberately limited to reliably detectable
  certificate metadata: MD2, MD5, and SHA-1 signatures and RSA keys below
  2048 bits. Phase 14 is not a cipher-suite, revocation, CT, or comprehensive
  cryptographic assessment.
- The Phase 6 client remains single-hop. The redirect follower manually resolves
  and revalidates every hop before invoking it, with a hard maximum of five.
- Responses are collected within configured header/body limits under an overall deadline and closed before the client returns.
- Rules execute after bounded scan collection against deep-cloned input.
  Production registers 40 deterministic rules: ten Phase 10 header/transport,
  13 CSP, ten cookie, and seven contextual CORS rules.
- Finding construction is the mandatory validation/redaction boundary. Rule ID,
  version, evidence, explanation, impact, remediation, and references are
  required; values are bounded before database access.
- Rule failures use a stable scan-analysis failure and do not expose raw rule
  errors. Successful findings are persisted in the same transaction as HTTP
  transactions and terminal scan state.
- Historical finding rows reject updates. Existing cascade deletion remains the
  target/scan retention behavior and is not an append-only archive guarantee.
- Header rules inspect only the final bounded transaction; HSTS rules apply only
  to HTTPS final responses. HTTPS downgrade analysis uses recorded redirect
  metadata.
- CSP header fields are located case-insensitively. Up to 16 enforced and 16
  report-only values are parsed as separate policies under a shared 32768-byte
  cap, with 8192 bytes per header, 128 directives per policy, 256 tokens per
  directive, 1024 bytes per token, and 128 diagnostics.
- CSP semantics retain the first duplicate directive and diagnose later
  occurrences. Each CSP rule emits no more than 64 findings.
- CSP evidence redacts nonce/hash payloads, URL queries/fragments, credentials,
  and secret-like text. CSP is defence in depth and a finding does not prove XSS
  or exploitability.
- Cookie parsing is capped at 64 observations, 8192 bytes per header, 256
  characters per name, 1024 per retained attribute, and 16 duplicate/conflict
  notices. Cookie values and unrecognised attribute values are never retained.
- Cookie observations exist only in cloned in-memory rule context and are
  collected for every redirect/final response hop. Persisted transaction
  headers contain only `[REDACTED]` for `Set-Cookie`; only findings are
  persisted from cookie analysis.
- CORS probing occurs only after a successful baseline scan and uses that
  scan's final canonical URL. Exactly two requests are permitted: credential-
  free `GET` with `Origin: https://attacker.invalid`, then credential-free
  `OPTIONS` with fixed `GET` and `Content-Type` preflight headers.
- URL/DNS/IP destination validation runs independently before each CORS
  request. The existing pinned client retains TLS verification, disabled proxy
  inheritance, all request/response limits, and no redirect following.
- CORS probe bodies, credentials, arbitrary headers, methods, and results are
  not persisted. At most two observations containing only bounded status and
  relevant headers are cloned into rule evaluation.
- CORS findings are route-specific, unauthenticated configuration signals.
  Behavior may differ by route, origin, method, or authentication state; a
  wildcard alone is informational rather than critical.
- Finding API errors use the existing sanitised envelope, and React renders
  finding values as text without raw HTML.

## 6. Database and Migration State

- **Current migration version:** 5 (`00005_create_tls_certificate_observations.sql`)
- **Schema changes:** `targets`, `scans`, `http_transactions`, `findings`, and `tls_certificate_observations` tables plus Goose metadata
- **Persistence:** Named Compose volume `postgres-data`
- **Migration execution:** Dedicated `webguard-migrate up|down` binary; Compose runs `up` before the API
- **Finding identity correction:** Migration 4 permits distinct observations to
  produce same-titled findings from one rule while retaining per-scan sequence
  uniqueness.
- **TLS observation persistence:** Migration 5 stores ordered bounded leaf
  metadata with database constraints and an update-rejection trigger.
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
| POST | `/api/v1/targets/{targetId}/scans` | Implemented and tested | Runs a bounded synchronous scan and returns its persisted terminal result |
| GET | `/api/v1/targets/{targetId}/scans` | Implemented and tested | Lists scans for a target |
| GET | `/api/v1/scans/{scanId}` | Implemented and tested | Retrieves a scan by public UUID |
| GET | `/api/v1/scans/{scanId}/transactions` | Implemented and tested | Retrieves ordered redirect/HTTP transactions |
| GET | `/api/v1/scans/{scanId}/findings` | Implemented and tested | Retrieves ordered persisted security findings |

Errors use `error.code`, `error.message`, and `error.requestId`; internal
dependency details are not returned.

## 8. Frontend State

- `frontend/src/App.tsx` renders readiness, target registration/management, scan triggering, and scan results.
- `frontend/src/features/targets/` contains the accessible form and plain-text target list.
- `frontend/src/api/client.ts` handles the versioned API and safe error fallbacks.
- `frontend/src/features/scans/` contains the scan action and plain-text result/transaction views.
- `frontend/src/features/scans/ScanResults.tsx` renders persisted finding
  details, evidence, and references as text.
- The frontend suite contains 10 tests, including safe findings failures and
  hostile script/image-like transaction and finding data rendered inertly.
- The generic findings component test covers cookie-category findings and
  redacted evidence without introducing a cookie-specific UI or exposing a
  cookie value.

## 9. Tests and Validation

| Command or check | Result | Notes |
| --- | --- | --- |
| `gofmt -l .` | Passed | No unformatted backend files |
| `go vet ./...` | Passed | No findings |
| `go test ./...` | Passed | Complete local backend suite; conditional PostgreSQL tests skipped without `WEBGUARD_TEST_DATABASE_URL` |
| Phase 14 certificate model | Passed | Runtime-generated certificates cover bounds, sanitisation, DNS-name ordering/deduplication, metadata, stable failures, and deep cloning |
| Phase 14 HTTP/redirect path | Passed | Verified success, unknown authority, hostname mismatch, no observation on connection failure, every-hop ordering, failed-attempt retention, and clone isolation |
| Phase 14 TLS rules | Passed | Seven rule IDs, 30-day boundaries, overlap suppression, weak signatures/RSA keys, deterministic caps, and cancellation |
| Phase 14 service integration | Passed | Failed-handshake observations reach cloned rule context and persisted outcome |
| Phase 14 PostgreSQL integration | Conditional / not run | Migration 5 schema, constraints, immutability, retrieval, and atomic rollback tests exist; Docker/PostgreSQL was unavailable |
| `go build ./cmd/api` | Passed | Local backend build |
| `go build ./cmd/migrate` | Passed | Dedicated migration binary build |
| `go mod verify` | Passed | All modules verified |
| `govulncheck ./...` | Passed | Final Phase 12–13 run reported no vulnerabilities; supersedes the earlier Windows sandbox block |
| Phase 14 `govulncheck ./...` | Passed | No Go vulnerabilities found |
| `TestNormaliseURL` / `TestNewCreateParams` | Passed | URL schemes, credentials, hosts, controls, length, fragments, IDNA, and canonicalisation |
| Target API tests | Passed | CRUD routes, body bounds, authorisation, request IDs, and sanitised dependency failures |
| `TestPhase2Database` | Passed | Migration up/down/up, create/list/retrieve/delete, public IDs, not-found behavior, and authorisation constraints |
| `npm run format:check` | Passed | Prettier |
| `npm run lint` | Passed | ESLint, zero warnings |
| `npm run typecheck` | Passed | TypeScript project build |
| `npm test` | Passed | Current frontend Vitest suite: 10/10 tests |
| `npm run build` | Passed | Vite production build |
| `npm audit --audit-level=high` | Passed after correction | Current audit initially found vulnerable transitive `brace-expansion` 5.0.7; lockfile update to 5.0.8 produced 0 vulnerabilities |
| `docker compose config --quiet` | Passed | Compose configuration valid |
| Phase 14 Compose/image checks | Not run | Docker Desktop Linux engine was not running |
| Phase 14 migration service | Not run | Migration 5 could not be applied without Docker/PostgreSQL |
| Live duplicate-finding regression | Passed | The authorised test target completed with HTTP 200 after migration 4; two stale `running` scan rows created by the former constraint failure were deleted at the user's request |
| Compose health checks | Passed | PostgreSQL, backend, and frontend healthy |
| Gitleaks | Passed via Docker | Local executable unavailable; Docker scan covered six commits and found no leaks |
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
| Phase 7 redirect suite | Passed | Unsafe loopback/private/link-local/metadata/mixed destinations blocked before HTTP; relative, loop, five-hop, cross-host, downgrade, cancellation, redaction, and safe-error cases passed |
| Phase 8 service/API suite | Passed | Authorisation, deadlines, cancellation, partial failure, panic recovery, concurrency, safe errors, retrieval, and ordering passed |
| Phase 8 repository baseline | Passed | Migration 2 originally covered parameterised scan/transaction persistence, redaction, and rollback before Phase 9 extended the test |
| Final backend suite | Passed | Formatting, module verification, vet, uncached serial PostgreSQL-backed tests, both command builds, and vulnerability scan |
| Final frontend suite | Passed | Clean install, format, lint, type-check, 8 tests, build, and audit with 0 vulnerabilities |
| Security review SR-006-01 | Passed | No medium, high, or critical findings; two hardening recommendations implemented |
| Historical Phase 7–8 Compose/Gitleaks checks | Passed | At that earlier boundary, migration 2 applied and the then-available workspace scan found no leaks; this is not a Phase 9 Gitleaks result |
| Live scan API exercise | Passed | Created authorised target, completed a scan, retrieved one transaction, and cleaned up |
| Phase 9 finding model suite | Passed | Required fields, bounds, control removal, query omission, reference normalisation, and secret-like evidence redaction |
| Phase 9 rules suite | Passed | Version metadata, duplicate rejection, deterministic ordering, cloned input, required evidence, empty registry, and safe failures |
| Phase 9 scan integration | Passed | Rule execution and safe failure mapping integrated with terminal scan completion |
| `TestScanRepositoryIntegration` | Passed | PostgreSQL migration 3, immutable constrained finding rows, parameterised writes, and atomic transaction/finding/terminal-state rollback |
| Final Phase 9 backend suite | Passed | gofmt, `go test ./...`, vet, API and migrate builds, module verification, and govulncheck with no vulnerabilities |
| Final Phase 9 frontend suite | Passed | Format, lint, type-check, 8 tests, build, and npm audit with 0 vulnerabilities |
| Final Phase 9 Compose checks | Passed | Compose configuration and all image builds passed |
| Phase 9 IDE lint | Passed | No diagnostics |
| Phase 10 production rules | Passed | Ten deterministic HTTPS, HSTS, and response-header rules; malformed-input, bounds, final-transaction, and redaction coverage |
| Phase 10 findings persistence/API | Passed | Production-rule findings persisted and ordered GET API retrieval/error paths passed |
| Phase 10 hostile-markup UI | Passed | Transaction and finding script/image-like values rendered inertly |
| Final Phase 10 backend suite | Passed | Formatting, module verification, vet, serial uncached PostgreSQL-backed tests, and both command builds |
| Final Phase 10 frontend suite | Passed | Format, lint, type-check, 9 tests, build, and audit with 0 vulnerabilities |
| Final Phase 10 Compose checks | Passed | Compose configuration and image builds passed |
| Final Phase 10 Gitleaks scan | Passed | No leaks found |
| Phase 10 vulnerability analysis | Incomplete | `govulncheck` latest baseline attempt blocked by Windows sandbox `Access denied`; not counted as a pass |
| Phase 11 CSP parser | Passed | Deterministic multi-header enforced/report-only parsing, first-duplicate-wins semantics, syntax diagnostics, limits, and adversarial input |
| Phase 11 CSP rules | Passed | All 13 registered rules, deterministic output, cancellation, per-rule finding caps, and nonce/hash/query/secret evidence redaction |
| Final Phase 11 backend suite | Passed | Formatting, module verification, vet, serial uncached PostgreSQL-backed tests including `internal/csp`, and both command builds |
| Final Phase 11 frontend suite | Passed | Format, lint, type-check, 9 tests, build, and audit with 0 vulnerabilities |
| Final Phase 11 Compose checks | Passed | Compose configuration and image builds passed |
| Final Phase 11 Gitleaks scan | Passed | No leaks found |
| Phase 11 IDE lint | Passed | No diagnostics |
| Phase 11 AI security review SR-026-03 | Passed | No medium, high, or critical issues; subsequent human review completed 2026-07-20 |
| Phases 1–11 human review | Completed | All implemented work through Phase 11 was manually reviewed on 2026-07-20 |
| Phase 11 vulnerability analysis | Incomplete | `govulncheck` was not rerun successfully and remains blocked from the baseline Windows sandbox attempt |
| Phase 12 backend suite | Passed | Exact reported command: `go test ./...`; cookie parser, ten rules, all-hop pipeline, value-free findings/API, and service coverage passed |
| Phase 12 conditional database test | Conditional / skipped without configuration | `TestScanRepositoryIntegration` runs only when `WEBGUARD_TEST_DATABASE_URL` is set; this checkpoint does not claim a new PostgreSQL-backed pass |
| Phase 12 frontend Vitest suite | Passed | Exact reported result: 10/10 tests, including the generic findings UI cookie/redaction test |
| Phase 12 hosted CI | Not run | No hosted CI evidence exists for this checkpoint |
| Phase 12 vulnerability checkpoint | Superseded | The earlier blocked `govulncheck` status was superseded by the successful final Phase 12–13 run |
| Phase 13 CORS prober | Passed | Exactly two credential-free final-URL requests; per-request validation; fixed GET/OPTIONS headers; no redirects, credentials, or persistence; bounded metadata |
| Phase 13 CORS rules | Passed | Seven contextual rules; public wildcard, credential reflection, preflight, hostile-input, determinism, cancellation, and no-Critical coverage |
| Phase 13 service integration | Passed | Final-URL orchestration, rule-only cloned observations, optional failure, cancellation, baseline-failure skip, and persistence exclusion |
| Production registry | Passed | 47 deterministic production rules |
| Final Phase 12–13 backend suite | Passed | `go test ./...`, vet, clean gofmt, module verification, API/migrate builds, and `govulncheck` with no vulnerabilities |
| Final Phase 12–13 frontend suite | Passed | Prettier, ESLint, typecheck, Vitest 10/10, build, and npm audit with 0 vulnerabilities |
| Final Phase 12–13 Compose checks | Passed | Compose configuration and image builds passed |
| Final Phase 12–13 Gitleaks | Passed via Docker | Six commits scanned; no leaks; local executable unavailable |
| Final IDE lint | Passed | No diagnostics |
| Final `git diff --check` | Passed with warnings | No whitespace errors; LF/CRLF warnings only |
| Phase 13 AI security review SR-026-05 | Passed | No critical, high, or medium defect identified; not represented as human review |

### Checks not run

- Hosted GitHub Actions: not run because no remote exists.
- Container vulnerability scan: not configured in baseline CI and not run locally.
- End-to-end browser automation: not configured; the scan workflow was exercised through the live API and covered by React integration tests.
- Phase 14 PostgreSQL-backed migration/repository tests, Compose image builds,
  and Docker Gitleaks: Docker Desktop was not running and
  `WEBGUARD_TEST_DATABASE_URL` was not configured.
- PostgreSQL integration tests: skipped because
  `WEBGUARD_TEST_DATABASE_URL` was not configured.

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
| `WEBGUARD_SCANNER_DNS_TIMEOUT` | Per-resolution DNS timeout | No | No |
| `WEBGUARD_SCANNER_SCAN_TIMEOUT` | Overall multi-hop scan deadline | No | No |
| `WEBGUARD_SCANNER_MAX_REDIRECTS` | Redirect cap, hard-limited to five | No | No |
| `WEBGUARD_SCANNER_MAX_CONCURRENT_SCANS` | Process-local scan concurrency | No | No |
| `WEBGUARD_TEST_DATABASE_URL` | Explicit database for integration tests | Yes for database tests | Yes |
| `POSTGRES_DB` | Local database name | No | No |
| `POSTGRES_USER` | Local database user | No | No |
| `POSTGRES_PASSWORD` | Local database password | No | Yes |
| `VITE_API_PROXY_TARGET` | Development proxy target | No | No |

## 11. Known Issues or Inconsistencies

- npm prints `Unknown env config "devdir"` on this workstation. The setting is outside this repository and did not affect checks.
- The first npm install stalled and a native optional dependency was temporarily corrupt; a diagnostic reinstall corrected it and platform-neutral container installation passed.
- `SR-015` and `SR-025` are marked Implemented, not Verified, because hosted CI
  and other documented verification evidence do not exist yet.
- `SR-018` and `SR-019` are marked Implemented, not Verified, despite completed
  human review because hosted CI and other evidence gaps remain.
- `SR-001`, `SR-003`, and `SR-017` are marked Implemented, not Verified; their
  implemented Phase 1–11 scope was manually reviewed, but hosted CI has not run.
- `SR-004` has destination-integration and completed human-review evidence but
  remains Implemented because other verification gaps remain.
- Human review of the Phase 5–6 networking baseline and the Phase 7–8 controls
  is complete. The controls remain Implemented, not automatically Verified,
  where hosted CI or other evidence is outstanding.
- `SR-006`, `SR-007`, and `SR-024` now have redirect, deadline, cancellation,
  failure-isolation, and process-local concurrency evidence.
- Authentication, tenant isolation, shared/distributed concurrency, and
  rate-limiting controls remain deferred or planned for later phases.
- All implemented work through Phase 11 was manually reviewed on 2026-07-20.
  Phases 12–13 have implementation, local verification, and separate Phase 13
  AI-review evidence, but no additional human-review or hosted-CI claim.
  Controls remain Implemented or Ongoing, not automatically Verified
  or Mitigated, because hosted CI, tooling, product-scope, deployment, and other
  documented evidence gaps remain.
- Phase 14 has implementation, local Go/frontend verification, and AI-assisted
  review SR-026-07. It has no completed human review, hosted-CI result, or
  PostgreSQL-backed migration 5 execution evidence.
- CSP findings are defence-in-depth configuration signals that can require
  context and may produce false positives or negatives; they do not prove XSS
  or exploitability. Reports and SR-022 report generation do not exist.
- Hosted CI has not run. Final `govulncheck` passed with no vulnerabilities,
  superseding the earlier Phase 12 blocked checkpoint.
- Baseline commit for Phase 11 is `786e543`; completed Phase 11 was committed as
  `dbe4857`.

## 12. Blockers and Incomplete Work

Phases 12–14 and Milestone 5 are complete. Hosted CI is pending. Migration 5
and its repository integration tests are implemented but were not executed
against PostgreSQL because Docker Desktop was unavailable. The material release
boundary remains operational:
without authentication and tenant controls, this build must remain loopback-only
and must not be deployed publicly or on a shared network.

## 13. Recommended Next Actions

1. Stop at Phase 15 until it is explicitly assigned.
2. Run migration 5 and the conditional PostgreSQL suite when Docker or
   `WEBGUARD_TEST_DATABASE_URL` is available; rerun Compose image builds and
   Docker Gitleaks.
3. Run hosted CI and add container vulnerability scanning before release.
4. Complete human review of Phases 12–14 and commit only if explicitly
   requested.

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
| Backend API | `backend/internal/api/` | Health, target, scan, and transaction routing with safe errors |
| Configuration | `backend/internal/config/config.go` | Environment parsing and validation |
| Database | `backend/internal/database/postgres.go` | PostgreSQL pool creation |
| Migrations | `backend/migrations/`, `backend/cmd/migrate/main.go` | Embedded schema versions and dedicated runner |
| Target domain | `backend/internal/target/` | URL normalisation, target model, repository, and tests |
| DNS resolver | `backend/internal/scanner/dns/` | Resolver interface, bounded production resolver, typed errors, and tests |
| Scanner validation | `backend/internal/scanner/validation/` | IP policy, all-answer destination validation, candidate output, and tests |
| Outbound HTTP client | `backend/internal/scanner/httpclient/` | Pinned transport, TLS/Host identity, limits, typed errors, and tests |
| Redirect follower | `backend/internal/scanner/redirects/` | Manual per-hop revalidation, limits, chain metadata, and tests |
| Scan domain | `backend/internal/scan/` | Lifecycle service, redaction, concurrency, persistence, and tests |
| Scan migration | `backend/migrations/00002_create_scans.sql` | Scan and HTTP transaction schema |
| Finding domain | `backend/internal/findings/` | Bounded/redacted finding model and tests |
| CSP parser | `backend/internal/csp/` | Bounded deterministic enforced/report-only policy parsing and diagnostics |
| Cookie parser | `backend/internal/cookie/` | Bounded value-free `Set-Cookie` observations |
| CORS prober | `backend/internal/scanner/cors/` | Two bounded credential-free final-URL probes with per-request validation |
| TLS certificate model | `backend/internal/certificate/` | Bounded leaf metadata and stable verified/failure observations |
| Rules engine | `backend/internal/rules/` | Versioned registry, deterministic executor, 47 production rules, and tests |
| Findings migration | `backend/migrations/00003_create_findings.sql` | Constrained immutable finding schema |
| Finding identity migration | `backend/migrations/00004_allow_multiple_rule_findings.sql` | Allows distinct same-titled rule observations while preserving sequence identity |
| TLS observation migration | `backend/migrations/00005_create_tls_certificate_observations.sql` | Constrained immutable per-scan leaf-certificate metadata |
| Findings API | `backend/internal/api/scans.go`, `backend/internal/api/router.go` | Ordered persisted findings retrieval and safe errors |
| Frontend workflow | `frontend/src/App.tsx`, `frontend/src/features/targets/`, `frontend/src/features/scans/` | Targets, scan actions, transactions, and safe finding display |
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
- [x] Phase 7 redirect and SSRF evidence
- [x] Phase 8 scan lifecycle, persistence, API, and frontend evidence
- [x] Phase 9 rules engine, findings, migration 3, and review evidence
- [x] Phase 10 production rules, findings API/UI, validation, and review evidence
- [x] Phase 11 CSP parser, 13 rules, validation, and review evidence
- [x] Phase 12 cookie parser, ten rules, redaction/persistence boundaries, and local test evidence
- [x] Phase 13 CORS prober, seven contextual rules, non-persistence, and final verification evidence
- [x] Phase 14 TLS observation model, seven rules, migration 5, local verification, and AI review evidence

## 17. Final Checklist

- [x] Repository inspected after changes
- [x] Completed and incomplete work distinguished
- [x] Relevant tests, builds, and scans run
- [x] Failing attempts and corrections documented
- [x] Security-sensitive decisions documented
- [x] No known secrets or sensitive target data added
- [x] Normal human-review and stop-at-phase-boundary rules preserved
- [x] Human review of implemented Phases 1–11 recorded complete
- [x] Phase 12 recorded complete
- [x] Phase 13 and Milestone 5 recorded complete
- [x] Phase 14 recorded complete
- [x] Phase 15 recorded next and not assigned
- [x] No commit created
