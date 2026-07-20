# AI Development Log

## Task

Implement Phase 1, the repository foundation, without scanner functionality.

## AI contribution

Created the Go API and database configuration, process liveness and
database-backed readiness endpoints, React/Vite application shell, PostgreSQL
Compose service, container builds, automated tests, CI workflow, secure
configuration templates, and foundation documentation.

## Human verification

Human review is pending. The implementation has not been treated as manually
reviewed or released.

## Problems identified

- The first npm installation stalled and was terminated before a successful retry.
- npm initially installed a broken optional Windows Rolldown binding. A temporary
  direct platform dependency repaired the local installation but broke Linux
  container builds, so the direct dependency was removed after regenerating the
  lock state.
- PostgreSQL 18 requires the persistent volume at `/var/lib/postgresql`, not the
  older `/var/lib/postgresql/data` mount point.
- The non-root frontend container initially lacked permission for Vite's temporary
  config file.

## Corrections

- Retried npm installation with diagnostics and retained the platform-neutral lock
  file.
- Corrected the PostgreSQL 18 volume mount and recreated the failed containers
  without deleting the named volume.
- Made `/app` and copied frontend files owned by the non-root `node` user.
- Rebuilt and rechecked all Compose services after each container correction.

## Tests and evidence

- `go test ./...`
- `go vet ./...`
- `go build ./cmd/api`
- `go mod verify`
- `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`
- `npm run format:check`
- `npm run lint`
- `npm run typecheck`
- `npm test`
- `npm run build`
- `npm audit --audit-level=high`
- `docker compose config --quiet`
- `docker compose up --build --detach`
- Confirmed all three Compose services reported healthy.
- Confirmed liveness returned 200 while PostgreSQL was stopped and readiness
  returned 503, then restored PostgreSQL and healthy readiness.
- Gitleaks 8.28.0 scanned the workspace with `--no-git --redact`; no leaks were
  found.

---

## Phase 2 — Database Foundation and Target Model

### Task

Implement versioned PostgreSQL migrations and the authorised-target model and
repository without adding an HTTP target API or scanner functionality.

### AI contribution

Added embedded Goose migrations, a dedicated migration command, a constrained
target schema, an opaque public identifier, a parameterised pgx repository, and
unit and PostgreSQL integration tests. Added a hardened one-shot Compose
migration service and PostgreSQL-backed CI coverage.

### Human verification

Human review is pending. SR-018 and SR-019 are recorded as Implemented, not
Verified, and hosted CI has not run.

### Security decisions

- The API process does not run migrations; the dedicated migration process can
  be assigned separate database privileges in a hosted environment.
- Target creation requires authorisation confirmation to be explicitly true in
  repository validation and in a database constraint.
- Credential-bearing or malformed target URLs are rejected before persistence.
  Full URL validation and normalisation remain Phase 3 work.
- Required target fields have database and repository length bounds. Owner is
  optional, and no scan, response, credential, or report data is stored.
- Every repository query uses pgx positional parameters.

### Problems and corrections

- Gitleaks was not available on the workstation PATH. The pinned Gitleaks 8.28.0
  container was used instead and completed without findings.

### Tests and evidence

- `gofmt -l .`
- `go mod verify`
- `go vet ./...`
- `go test ./...` with `WEBGUARD_TEST_DATABASE_URL` set
- `go build -trimpath ./cmd/api`
- `go build -trimpath ./cmd/migrate`
- `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`
- `TestCreateParamsValidation`
- `TestPhase2Database`, including migration up/down/up, repository
  create/retrieve, unknown identifiers, credential rejection, and database
  authorisation constraints
- Frontend format, lint, type-check, test, build, and high-severity dependency
  audit regression checks
- `docker compose config --quiet`
- `docker compose up --build --detach`
- Confirmed PostgreSQL, backend, and frontend healthy and the migration service
  exited successfully.
- Gitleaks 8.28.0 container scan with `--no-git --redact`; no leaks found.

---

## Phase 3 — Target Validation and API

### Task

Implement syntax-only target URL validation, the versioned target CRUD API, and
the authorised-target frontend workflow without DNS resolution, outbound HTTP,
or scanner functionality.

### AI contribution

Added typed URL validation and normalisation with IDNA hostname
canonicalisation, repository list/delete operations, request IDs, bounded JSON
decoding, sanitised API error envelopes, and the four target endpoints. Added an
accessible React registration form, explicit authorisation acknowledgement,
target list/delete workflow, same-origin `/api` proxy, and frontend/API/domain/
database tests. Updated the environment template and Phase 3 documentation.

### Human verification

Human review is pending. SR-001, SR-003, and SR-017 are recorded as Implemented,
not Verified. Authorisation requires manual review evidence before SR-001 can be
marked Verified, and hosted CI has not run.

### Security decisions

- Registration performs parsing and normalisation only. IP literals remain
  syntactically valid for Phase 4 classification; no resolver, dialer, or HTTP
  client exists in the target domain.
- Backend validation is authoritative. Authorisation confirmation is enforced
  by the API/domain boundary, repository validation, and database constraint.
- Target request bodies are limited to 16 KiB, unknown JSON fields and multiple
  JSON objects are rejected, and only public UUIDs are exposed.
- API failures return stable codes and request IDs. Dependency errors are logged
  server-side and replaced with generic client messages.
- International hostnames use the IDNA lookup profile and are stored in ASCII
  form. URL fragments are removed from the normalised URL.

### Problems and corrections

- The workstation PowerShell version did not accept `&&`; checks were rerun with
  compatible command forms.
- An initial `cmd set` form printed the process environment instead of setting
  the integration-test variable. The uncached database suite was rerun with a
  PowerShell environment assignment and passed.
- The environment template still named an unused `VITE_API_BASE_URL`; it was
  aligned with the implemented `VITE_API_PROXY_TARGET`.

### Tests and evidence

- `TestNormaliseURL`, including schemes, credentials, malformed hosts, control
  characters, length, fragments, host casing, IPv6, and IDNA
- `TestNewCreateParams` and `TestCreateParamsValidation`
- `TestTargetCreate`, `TestTargetCreateRejectsInvalidRequests`,
  `TestTargetRoutes`, and `TestTargetErrorsAreSanitised`
- `TestPhase2Database`, extended with list/delete/not-found coverage
- `gofmt`, `go mod verify`, `go vet ./...`, `go test ./...` with
  `WEBGUARD_TEST_DATABASE_URL`, both Go builds, and `govulncheck`: passed
- Frontend format, lint, type-check, 6 tests, build, and high-severity dependency
  audit: passed with 0 vulnerabilities
- `docker compose config --quiet` and `docker compose up --build --detach`:
  passed; migration exited 0 and PostgreSQL, backend, and frontend became healthy
- Created, listed, retrieved, and deleted a target through the frontend `/api`
  proxy; host casing and fragment normalisation were confirmed
- Static target-package review found no DNS resolver, dialer, or HTTP client
- Gitleaks 8.28.0 read-only container scan with `--no-git --redact`: no leaks
  found

---

## Phase 4 — IP Classification

### Task

Implement a deterministic IPv4 and IPv6 classification module with stable
blocked-address reason codes and comprehensive tests, without adding DNS,
outbound HTTP, API integration, persistence, or frontend behavior.

### AI contribution

Added a standard-library-only scanner validation package that strictly parses
and canonicalises IP addresses, unmaps IPv4-mapped IPv6 forms, and blocks
private, local, metadata, documentation, benchmark, carrier-grade NAT,
multicast, reserved, and other special-purpose destinations. Added
table-driven category, boundary, malformed-input, mapped-address, and public
address tests.

### Human verification

Human review is pending. SR-004 is recorded as Implemented, not Verified.
Destination integration and DNS behavior remain Phase 5 work.

### Security decisions

- Classification uses `net/netip` and explicit auditable prefixes without new
  dependencies.
- Textual parsing is strict. Ambiguous legacy forms such as `127.1`, integer
  IPv4, hexadecimal IPv4, leading-zero IPv4, bracketed literals, and scoped
  IPv6 are invalid and therefore cannot be treated as public addresses.
- Blocked IPv4-mapped IPv6 addresses are unmapped before classification and
  receive a stable mapped-address reason.
- Known metadata endpoints take precedence over their broader link-local,
  carrier-grade NAT, or unique-local categories.
- IPv6 fails closed outside the current IANA `2000::/3` global-unicast
  allocation, with more-specific documentation, benchmark, and reserved
  ranges classified first.
- Target registration remains syntax-only. The classifier is intentionally not
  connected to target CRUD, DNS, or outbound networking.

### Problems identified

- The first adversarial review found that the initial IPv6 denylist could
  allow deprecated site-local and unallocated IPv6 space outside the current
  global-unicast allocation.
- The same review identified the RFC 9780 dummy prefix, additional known cloud
  metadata endpoints, compact mapped forms, and explicit range-boundary tests
  as missing coverage.

### Corrections

- Added a fail-closed IPv6 public-allocation gate and regression tests for
  deprecated, reserved, and unallocated IPv6 addresses.
- Added the RFC 9780 dummy prefix, AWS, Google, Alibaba, and container
  credential metadata addresses, and precedence tests.
- Expanded explicit IPv6 prefix boundaries, mapped IPv4 categories, compact
  mapped notation, and legacy IPv4 rejection tests.
- A follow-up adversarial review found no remaining critical, high, or medium
  issues. Its final low-severity `::/96` boundary-test suggestion was also
  implemented.

### Tests and evidence

- Pre-change baseline: `gofmt -l .`, `go mod verify`, `go vet ./...`,
  uncached PostgreSQL-backed `go test ./...`, command builds, and
  `govulncheck`: passed.
- `TestClassifyBlockedIPv4Ranges`
- `TestClassifyBlockedIPv6Ranges`
- `TestClassifyIPv6ExplicitRangeBoundaries`
- `TestClassifyBlockedIPv4MappedIPv6`
- `TestClassifyPublicAddresses`
- `TestClassifyInvalidAddresses`
- Final `gofmt`, `go mod verify`, `go vet ./...`, uncached PostgreSQL-backed
  `go test ./...`, command builds, and `govulncheck`: passed.
- IDE diagnostics reported no errors in the new package.
- Static package search found no resolver, dialer, or HTTP client use.

---

## Phase 5 — DNS Resolution and Destination Validation

### Task

Implement timeout-bounded DNS resolution and destination validation that
returns only validated connection candidates, without adding an HTTP client,
scan API, persistence, or frontend behavior.

### AI contribution

Added an injectable resolver interface, a system resolver with a mandatory
bounded timeout, typed and sanitised DNS failures, and deterministic address
deduplication. Added destination validation that handles public and blocked IP
literals, rejects localhost-style and ambiguous numeric hostnames, validates
every DNS answer through the Phase 4 classifier, rejects mixed answer sets, and
retains the canonical hostname separately from validated IP candidates.

### Human verification

Human review is pending. SR-005 is recorded as In progress because Phase 6 must
prove that the outbound transport dials a validated candidate without a second
DNS lookup. No HTTP connection exists in this phase.

### Security decisions

- Resolver calls use caller cancellation plus an independent timeout capped at
  30 seconds.
- DNS and destination error messages omit queried hostnames, returned
  addresses, and raw resolver details.
- A single blocked, invalid, or special-purpose answer rejects the complete DNS
  response; no partial candidate set is returned.
- Localhost-style names and ambiguous digits-and-dots hostnames are rejected
  before DNS.
- Public IPv4-mapped IPv6 answers are canonicalised and deduplicated as IPv4;
  blocked mapped forms remain rejected by the IP classifier.
- The returned hostname is for future TLS verification and HTTP Host handling.
  Future connection code must dial a returned candidate directly.

### Problems identified

- The first malformed-host test showed that scoped IPv6 text was parsed as an
  address and initially reported as a blocked destination rather than an
  invalid hostname.
- The existing documentation still described the repository as Phase 3 with no
  DNS module.

### Corrections

- Mapped an invalid literal classification to the typed invalid-hostname error
  and retained the regression case.
- Updated the README, security status, threat status, traceability evidence,
  and session handoff for the Phase 5 boundary.
- After the separate adversarial review, added destination-level typed DNS error
  passthrough, blocked mapped-answer, and IPv6 loopback literal tests.

### Tests and evidence

- `TestNewNetResolverRejectsUnsafeTimeouts`
- `TestNetResolverAppliesTimeout`
- `TestNetResolverPreservesCancellation`
- `TestNetResolverReturnsTypedSafeFailures`
- `TestNetResolverRejectsEmptyResults`
- `TestNetResolverDeduplicatesResultsInResolverOrder`
- `TestDestinationValidatorReturnsPublicCandidatesAndHostname`
- `TestDestinationValidatorRejectsPrivateOnlyResponse`
- `TestRejectMixedDNSResults`
- Destination tests for empty and failed DNS, localhost-style names, literals,
  malformed hosts, invalid resolver addresses, and mapped-address deduplication
- `gofmt -w .`, `go vet ./...`, uncached `go test ./...`, both command builds,
  `go mod verify`, and `govulncheck`: passed
- Static scanner review found the intended resolver and no HTTP client, dialer,
  TLS transport, or public scan integration
- Separate review SR-005-01 found no critical, high, or medium issues; residual
  Phase 6 pinning and human-review requirements are recorded in
  `SECURITY_REVIEW.md`
- IDE diagnostics reported no errors in the changed scanner packages

---

## Phase 6 — Safe Outbound HTTP Client

### Task

Implement an isolated, single-hop HTTP client that connects only to validated
destination candidates while enforcing TLS, proxy, timeout, size, method,
redirect, cancellation, and safe-error controls.

### AI contribution

Added `backend/internal/scanner/httpclient` with per-request pinned transports,
ordered validated-candidate fallback, canonical URL checks, preserved HTTP Host
and TLS server name, an identifiable user agent, typed safe errors, and bounded
response collection. Added centrally validated scanner limits to configuration,
Compose, the environment template, and documentation.

### Human verification

Human review is pending. A separate AI-assisted security review found no
critical, high, or medium issues. SR-005, SR-008, SR-009, and SR-010 are
Implemented rather than Verified. SR-007 and SR-024 remain In progress because
redirect limits and scan-level concurrency belong to later phases.

### Security decisions

- Every request receives a fresh transport scoped to a copied destination
  snapshot; the dial path ignores the transport hostname and uses only
  validated candidates.
- The URL must remain in the canonical form produced by target normalisation,
  and its hostname must match the validated destination.
- Proxy inheritance and automatic redirects are disabled.
- TLS verification is enabled with the preserved hostname and a TLS 1.2
  minimum. No insecure TLS configuration option exists.
- Only GET and HEAD are accepted. Responses are read through fixed header/body
  limits and the connection is closed after the transaction.
- Error strings expose stable categories while wrapped causes remain restricted
  to trusted internal handling.

### Problems identified

- The first response-closure test read unconsumed request bytes and incorrectly
  reported that the connection remained open.
- The separate security review noted that the destination candidate slice was
  passed by value but still shared backing storage, and that the HTTP boundary
  relied on upstream canonical URL validation.

### Corrections

- Corrected the closure fixture to consume the request before checking for
  connection shutdown.
- Copied candidates before validation/dialing and added a mutation regression
  test.
- Re-ran target URL normalisation at the outbound boundary, required exact
  canonical form, and added non-canonical-host and invalid-port tests.

### Tests and evidence

- Pinning, ordered fallback, IPv6 port, HTTP Host, user-agent, and rebinding
  tests
- Proxy environment and disabled-redirect test
- Trusted, untrusted, and hostname-mismatched TLS tests
- Constructor, timeout, cancellation, header/body limit, closure, method, URL,
  and safe-error tests
- Focused scanner/config tests and uncached PostgreSQL-backed `go test ./...`
- `gofmt -l .`, `go mod verify`, `go vet ./...`, both command builds, and
  `govulncheck`: passed
- Frontend format, lint, type-check, 6 tests, build, and high-severity audit:
  passed with no vulnerabilities
- Compose configuration and all service builds: passed
- Gitleaks 8.28.0 workspace scan: no leaks found
- Static review found no default resolver, default transport, proxy
  inheritance, insecure TLS, automatic redirect, or shared HTTP client
- IDE diagnostics reported no errors in changed source and configuration files

---

## Phases 7–8 — Safe Redirects and Scan Lifecycle

### Task

Implement complete per-hop redirect validation and an end-to-end scan workflow
with bounded synchronous execution, PostgreSQL persistence, retrieval APIs, and
a basic safe-rendered frontend.

### AI contribution

Added a manual redirect follower that canonicalises relative locations and
re-runs URL, DNS, all-address IP, and pinned-connection validation for every
hop. Added five-redirect and loop limits, cross-host/downgrade metadata,
connected-address/timing capture, and sensitive-header redaction.

Added migration 2, the scan/transaction domain and parameterised repository,
transactional partial-result persistence, scan-wide deadlines, bounded
process-local concurrency, cancellation and panic recovery, four scan API
routes, scanner dependency wiring, and the scan results frontend.

### Human verification

The prerequisite Phase 5–6 networking review was confirmed complete before
work began. A separate AI-assisted review of the Phase 7–8 diff found no
medium, high, or critical issues. Manual review of this new diff and hosted CI
remain pending, so security-sensitive controls are recorded as Implemented
rather than Verified.

### Security decisions

- The Phase 6 HTTP client remains single-hop; only the redirect follower may
  advance a chain after complete destination revalidation.
- Redirect loops use canonical URLs and at most five redirects are followed.
- Scans run synchronously under an overall deadline and process-local semaphore.
- Related transaction writes and terminal state changes are atomic; completed
  hops survive safe target failures.
- Response bodies and URL query values are not stored. Cookie, authentication,
  API-key, and token headers are redacted before persistence.
- Target-controlled values are bounded and rendered through React text nodes.
- Missing targets and scan failures use stable sanitised API categories.

### Problems identified and corrections

- A pre-cancelled context could race with an available semaphore slot. Added an
  explicit cancellation check before acquisition and retained durable
  cancellation after a scan has been created.
- Adding migration 2 invalidated the Phase 2 assumption that one `down` removed
  the targets table. Updated the migration test to verify migration 2 rollback
  while retaining migration 1.
- The initial `go run ...govulncheck` attempt was denied when Windows tried to
  execute its temporary binary. Installed the same current tool through
  `go install` and reran it successfully.
- Security review recommended a target-specific 404 and broader secret-header
  handling; both were added with regression coverage.

### Tests and evidence

- Redirect tests cover loopback, private, link-local, metadata, mixed DNS,
  relative/scheme-relative locations, loops, exact and excessive five-hop
  chains, cross-host moves, downgrade metadata, cancellation, redaction, and
  safe errors.
- Scan service/API tests cover authorisation, deadlines, cancellation, partial
  results, panic recovery, semaphore capacity, sanitised errors, ordered
  retrieval, and hostile metadata.
- `TestScanRepositoryIntegration` passed against a disposable PostgreSQL
  database, including migration/schema checks, parameterised persistence,
  ordered retrieval, and transactional rollback.
- `gofmt -l .`, `go mod verify`, `go vet ./...`, full uncached Go tests, both Go
  builds, and `govulncheck`: passed with no vulnerabilities.
- Frontend clean install, format, lint, type-check, 8 tests, build, and
  high-severity audit: passed with 0 vulnerabilities.
- Compose configuration and all image builds passed; migration 2 applied and
  PostgreSQL, backend, and frontend became healthy.
- Live target creation, synchronous scan, scan retrieval, transaction retrieval,
  and cleanup passed (`completed`, one transaction).
- Gitleaks 8.28.0 scanned the workspace with `--no-git --redact`; no leaks found.
- IDE diagnostics reported no errors in changed backend or frontend paths.

---

## Phase 9 — Rules Engine Foundation

### Task

Implement the deterministic, versioned rules and findings foundation, integrate
it with scan completion and PostgreSQL persistence, and stop before adding any
header/transport rule, findings API, or findings UI.

### AI contribution

Added bounded severity, confidence, finding, and evidence models; versioned rule
metadata; a deterministic registry and executor; cloned evaluation inputs; and
safe rule failure handling. Added migration 3 for constrained immutable finding
rows and extended scan completion so HTTP transactions, findings, and terminal
state commit atomically.

Wired production to an explicit empty registry. The engine therefore executes
safely but produces no findings until a later phase registers real rules.

### Human verification

Human review is pending. Phase 9 controls are recorded as Implemented or
Ongoing, not Verified or Mitigated. The AI-assisted review in
`SECURITY_REVIEW.md` is not a substitute for human review. The normal
transition gated Phase 10 to a new explicitly assigned session after review;
Phase 10 subsequently proceeded under explicit user override, which did not
satisfy that review requirement.

### Security decisions

- Rule IDs and versions are validated and copied into every persisted finding.
- Registry order and per-rule finding order are deterministic; duplicate active
  rule IDs are rejected.
- Rules receive a cloned transaction/header context and cannot mutate the
  caller's scan result.
- Findings require non-empty evidence, explanation, impact, remediation, and
  references. Field, item-count, and encoded-JSON limits are enforced.
- Affected and reference URLs omit queries and fragments. Control characters
  are stripped and secret-like evidence keys or values are redacted.
- Rule errors and panics fail scan analysis with a stable safe category; raw
  rule errors are not persisted or returned.
- Migration 3 constrains stored values and blocks updates to historical finding
  rows. Deletion still follows the existing target/scan cascade lifecycle.
- Findings, transactions, and terminal scan state are persisted in one
  transaction and roll back together on failure.
- No security-header or transport checks, reports, scoring, findings API, or
  findings UI were added. SR-022 remains unimplemented.

### Problems identified and corrections

- Adding migration 3 made stale migration assertions refer to version 2.
  Integration evidence and documentation were corrected to migration 3.
- Existing handoff text still reported 6 frontend tests and an earlier migration
  state. It was corrected to the already-passing 8-test frontend suite and
  migration 3.
- Gitleaks was unavailable for this Phase 9 session. It was not run and is
  recorded as a hosted-CI/manual tool gap rather than a passing check.

### Tests and evidence

- `gofmt -l .`: passed.
- `go test ./...`: passed.
- `go vet ./...`: passed.
- `go build ./cmd/api` and `go build ./cmd/migrate`: passed.
- `go mod verify`: passed.
- `govulncheck`: passed with no vulnerabilities.
- Finding validation, bounds, redaction, URL minimisation, malformed/absent
  input, deterministic registry/execution, empty registry, panic/error, cloned
  context, scan integration, and atomic rollback tests: passed.
- `TestScanRepositoryIntegration`: passed against PostgreSQL with migration 3,
  including immutable finding rows and atomic transaction/finding/terminal-state
  rollback.
- Frontend format, lint, type-check, 8 tests, build, and `npm audit`: passed;
  audit reported 0 vulnerabilities.
- `docker compose config --quiet` and Compose image builds: passed.
- IDE lint diagnostics: none.
- Gitleaks: not run because the tool was unavailable.
- No commit was created.

---

## Phase 10 — Basic Header and Transport Checks

### Task

Starting from baseline commit `d572a6f`, add the first bounded production rules,
persist and retrieve their findings, and display findings safely in the
frontend.

### AI contribution

Added a deterministic production registry containing ten rules: HTTPS
enforcement, HTTPS downgrade detection, HSTS presence, HSTS syntax, HSTS
max-age, X-Content-Type-Options, Referrer-Policy, X-Frame-Options, Server
disclosure, and X-Powered-By disclosure.

Added `GET /api/v1/scans/{scanId}/findings` and frontend findings retrieval and
display. Extended PostgreSQL integration coverage to production-rule finding
persistence and frontend coverage to loading, empty, failure, and hostile
finding-markup states.

### Human verification

Human review is pending. Phase 10 controls remain Implemented or Ongoing, not
Verified or Mitigated. AI-assisted review record SR-026-02 does not replace
manual review. Phase 11 subsequently proceeded under explicit user override;
that override was not review evidence and did not change the security status.

### Security decisions

- Production rules remain passive and defensive; they do not exploit targets,
  execute JavaScript, fetch linked resources, or add HTTP methods.
- HTTPS downgrade detection uses recorded redirect metadata. Header rules
  inspect only the final bounded transaction.
- HSTS checks apply only to HTTPS final responses and separately report
  absence, malformed syntax, and weak max-age.
- Header names are handled case-insensitively, malformed/multiple values are
  bounded, and findings pass through the mandatory Phase 9 validation and
  redaction boundary.
- Server and X-Powered-By findings report information disclosure only and do
  not claim that a disclosed product/version is vulnerable.
- Persisted findings retain rule ID/version and remain immutable except for the
  documented target/scan cascade lifecycle.
- The findings endpoint uses the existing sanitised API error envelope.
- React renders finding content as text; no raw HTML rendering was introduced.
- Reports, exports, scoring, authentication, tenant isolation, rate limiting,
  and SR-022 report generation remain outside Phase 10.

### Problems identified and corrections

- `govulncheck` could not be counted as a Phase 10 pass. Its latest baseline
  attempt was blocked by Windows sandbox `Access denied`; this is recorded as a
  validation limitation rather than a vulnerability-free result.
- Phase 9 documentation still described an empty production registry and no
  findings API/UI. Phase 10 documentation was updated to reflect the ten rules,
  retrieval API, frontend display, and current review limitations.

### Tests and evidence

- `gofmt -l .`: passed.
- `go mod verify`: passed.
- `go vet ./...`: passed.
- With `WEBGUARD_TEST_DATABASE_URL` set,
  `go test -p 1 ./... -count=1`: passed.
- `go build ./cmd/api` and `go build ./cmd/migrate`: passed.
- Production-rule tests covering deterministic registration, HTTPS
  enforcement/downgrade, HSTS presence/syntax/max-age, final-response headers,
  malformed bounded input, and sensitive disclosure evidence: passed.
- Findings API and production-rule persistence tests: passed.
- Frontend format, lint, type-check, 9 tests, build, and `npm audit`: passed;
  audit reported 0 vulnerabilities.
- Hostile-markup finding and transaction rendering tests: passed with no
  injected script or image elements.
- `docker compose config` and Compose image builds: passed.
- Gitleaks: passed with no leaks.
- `govulncheck`: not passed for Phase 10; latest baseline attempt blocked by
  Windows sandbox `Access denied`.
- Hosted CI and human review: not completed.
- A dedicated AI-assisted security review found no medium, high, or critical
  security defects; separate human review remains pending.

---

## Phase 11 — Content Security Policy Analysis

### Task

Starting from baseline commit `786e543`, add bounded deterministic parsing and
defensive analysis of enforced and report-only Content Security Policy headers.

### AI contribution

Added a dedicated CSP parser and 13 registered rules: missing enforcement;
report-only without enforcement; missing `default-src`, `object-src`,
`base-uri`, or `frame-ancestors`; unsafe inline execution; unsafe dynamic
evaluation; wildcard sources; plain HTTP sources; broad scheme sources;
duplicate directives; and invalid or suspicious syntax.

The parser handles each enforced and report-only header field as a separate
policy. It preserves browser-compatible first-directive-wins behavior while
emitting diagnostics for duplicates. Processing is capped at 16 headers per
type, 8192 bytes per header, 32768 total bytes, 128 directives per policy, 256
tokens per directive, 1024 bytes per token, and 128 diagnostics. Each CSP rule
emits at most 64 findings.

### Human verification

Human review and hosted CI are pending. Phase 11 controls remain Implemented or
Ongoing, not Verified, and linked threats remain Implemented or Ongoing, not
Mitigated. The dedicated AI security review found no medium, high, or critical
issues but does not replace human review.

Phase 11 is complete. Phase 12 is the next planned phase but is not assigned;
the stop-at-phase-boundary rule remains in force.

### Security decisions

- CSP analysis remains passive and defensive and uses only the final bounded
  response transaction.
- Multiple enforced policies are retained independently, as are multiple
  report-only policies; report-only policy does not count as enforcement.
- The first occurrence of a duplicate directive is effective, with later
  occurrences represented by bounded diagnostics.
- Nonce and hash payloads, URL queries and fragments, credentials, and
  secret-like evidence are redacted before finding construction.
- CSP is described as defence in depth that complements, but does not replace,
  output encoding and secure input handling.
- No finding claims that missing or weak CSP proves XSS, script injection, or
  exploitability.

### Problems identified and corrections

- `govulncheck` was not rerun successfully. It remains blocked from the baseline
  Windows sandbox attempt and is not counted as a Phase 11 pass.
- Phase 10 documentation described only ten production rules and named Phase 11
  as next. Authoritative records were updated to include the 13 CSP rules and
  to stop before unassigned Phase 12.

### Tests and evidence

- `gofmt -l .`: passed.
- `go mod verify`: passed.
- `go vet ./...`: passed.
- With `WEBGUARD_TEST_DATABASE_URL` set,
  `go test -p 1 ./... -count=1`: passed, including `internal/csp`.
- `go build ./cmd/api` and `go build ./cmd/migrate`: passed.
- CSP parser and rule tests covering multi-header enforced/report-only
  handling, duplicates, syntax, limits, determinism, cancellation, adversarial
  input, and evidence redaction: passed.
- Frontend format, lint, type-check, 9 tests, build, and `npm audit`: passed;
  audit reported 0 vulnerabilities.
- `docker compose config` and Compose image builds: passed.
- Gitleaks: passed with no leaks.
- IDE lint diagnostics: none.
- Dedicated AI security review: no medium, high, or critical issues.
- `govulncheck`: not passed; not rerun successfully and remains blocked from the
  baseline Windows sandbox attempt.
- Hosted CI and human review: not completed.
