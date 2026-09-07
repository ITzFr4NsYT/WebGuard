# AI Development Log

## Task

Implement Phase 1, the repository foundation, without scanner functionality.

## AI contribution

Created the Go API and database configuration, process liveness and
database-backed readiness endpoints, React/Vite application shell, PostgreSQL
Compose service, container builds, automated tests, CI workflow, secure
configuration templates, and foundation documentation.

## Human verification

Human review of the implemented Phase 1 scope was completed on 2026-07-20. This
records subsequent manual review and does not imply release approval.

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

Human review of the implemented Phase 2 scope was completed on 2026-07-20.
SR-018 and SR-019 remain Implemented, not automatically Verified, because
hosted CI and other documented verification evidence remain outstanding.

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

Human review of the implemented Phase 3 scope, including the authorisation
control, was completed on 2026-07-20. SR-001, SR-003, and SR-017 remain
Implemented, not automatically Verified, because hosted CI and other documented
verification evidence remain outstanding.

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

Human review of the implemented Phase 4 scope was completed on 2026-07-20.
SR-004 remains Implemented, not automatically Verified. At this phase boundary,
destination integration and DNS behavior remained Phase 5 work; those later
implemented controls were also manually reviewed.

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

Human review of the implemented Phase 5 scope was completed on 2026-07-20. At
this phase boundary SR-005 remained In progress because Phase 6 still had to
prove that the outbound transport dialled a validated candidate without a
second DNS lookup. That later evidence and its human review are now recorded.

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
- Separate review SR-005-01 found no critical, high, or medium issues; the
  then-residual Phase 6 pinning requirement and subsequent completed human
  review are recorded in `SECURITY_REVIEW.md`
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

Human review of the implemented Phase 6 scope was completed on 2026-07-20. A
separate AI-assisted security review found no critical, high, or medium issues.
SR-005, SR-008, SR-009, and SR-010 remain Implemented rather than automatically
Verified because other evidence gaps remain. At this phase boundary SR-007 and
SR-024 remained In progress because redirect limits and scan-level concurrency
belonged to later phases.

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
medium, high, or critical issues. Human review of the implemented Phase 7–8
scope was completed on 2026-07-20. Hosted CI remains pending, so affected
security-sensitive controls are not automatically promoted to Verified.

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

Human review of the implemented Phase 9 scope was completed on 2026-07-20.
Phase 9 controls remain Implemented or Ongoing, not automatically Verified or
Mitigated, because other documented evidence and product-scope gaps remain.
The AI-assisted review in `SECURITY_REVIEW.md` remains separately identified;
the later manual review is the human-review evidence. Historically, Phase 10
proceeded under explicit user override before that human review was recorded.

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

Human review of the implemented Phase 10 scope was completed on 2026-07-20.
Phase 10 controls remain Implemented or Ongoing, not automatically Verified or
Mitigated, because other documented evidence and product-scope gaps remain.
AI-assisted review record SR-026-02 remains distinct from the later manual
review. Historically, Phase 11 proceeded under explicit user override before
that human review was recorded.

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
- Hosted CI: not completed. Human review was subsequently completed on
  2026-07-20.
- A dedicated AI-assisted security review found no medium, high, or critical
  security defects; subsequent human review was completed on 2026-07-20.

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

Human review of the implemented Phase 11 scope was completed on 2026-07-20;
hosted CI remains pending. Phase 11 controls remain Implemented or Ongoing, not
automatically Verified, and linked threats remain Implemented or Ongoing, not
automatically Mitigated, because other documented evidence, tooling,
deployment, and product-scope gaps remain. The dedicated AI security review
found no medium, high, or critical issues and remains distinct from the later
human review.

At the Phase 11 boundary, Phase 12 was the next planned phase but was not
assigned; the stop-at-phase-boundary rule remained in force. The later Phase 12
record below supersedes that historical transition state.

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
- Hosted CI: not completed. Human review was completed on 2026-07-20.

---

## Phase 12 — Cookie Security Analysis

### Task

Add bounded, deterministic `Set-Cookie` analysis without retaining, persisting,
returning, or displaying complete cookie values.

### AI contribution

Added `backend/internal/cookie`, which parses each response hop's `Set-Cookie`
fields into value-free in-memory observations. The parser retains only bounded
cookie names, minimised source URLs, relevant attributes, expiry metadata, and
bounded malformed/duplicate/conflict notices. It caps observations at 64,
headers at 8192 bytes, names at 256 characters, retained attributes at 1024
characters, and notices at 16.

Registered ten cookie rules for missing Secure, HttpOnly, and SameSite;
SameSite=None without Secure; explicit broad Domain; root Path; __Secure- and
__Host- prefix violations; conflicting same-name scope; and long-lived
sensitive-looking cookies. Findings are deterministic and capped at 64 per
rule.

Cookie metadata is extracted before headers are redacted, then passed through a
deep-cloned rule-only context for every hop. Raw `Set-Cookie` values are
redacted before transaction persistence. Cookie observations are not part of
the persisted scan outcome; only validated, bounded, value-free findings use
the existing atomic findings persistence, API, and generic findings UI.

### Human verification and transition

This historical checkpoint records implementation and the exact local tests
then reported. It does not promote SR-014 or SR-019 to Verified or TM-009 to
Mitigated beyond the available evidence. Phase 12 was complete, and the user
explicitly authorised a same-session transition to Phase 13. The later Phase 13
record supersedes this checkpoint's then-current assignment state.

### Security decisions

- Cookie values and unrecognised attribute values are discarded during parsing,
  not merely hidden at display time.
- Parsing occurs at every redirect and final response hop.
- Source URLs omit credentials, query strings, and fragments.
- `Set-Cookie` is redacted before persistence; observations exist only in
  memory for rule evaluation and only findings are persisted.
- Sensitive-cookie lifetime findings use bounded name heuristics with medium
  confidence and do not assert that every matching name is authentication data.
- The generic findings UI is reused and tested; no cookie-specific rendering
  path was introduced.
- The Phase 12 evidence links SR-014, SR-019, and TM-009.

### Tests and evidence

- Backend `go test ./...`: passed.
- Frontend Vitest: passed, 10/10 tests.
- The frontend test covers a cookie-category finding and redacted evidence in
  the generic findings component without exposing a sentinel cookie value.
- `TestScanRepositoryIntegration` is conditional on
  `WEBGUARD_TEST_DATABASE_URL`; without that variable it is skipped, so this
  checkpoint does not claim a new PostgreSQL-backed pass.
- Hosted CI: not run.
- `govulncheck`: not rerun; it remains blocked from the documented Windows
  sandbox attempt.
- No commit was created.

The final Phase 12–13 verification below supersedes this checkpoint's earlier
`govulncheck` block. The Phase 12 implementation and status limits otherwise
remain as recorded.

---

## Phase 13 — Controlled CORS Analysis

### Task

Add bounded, credential-free final-URL CORS observations and contextual rules
without following redirects, persisting probe transactions, or claiming
authenticated-route coverage.

### AI contribution

Extended the strict pinned HTTP client with controlled GET/HEAD/OPTIONS request
options and an allowlist of CORS request headers. Added a prober that makes
exactly two requests to the successful baseline scan's final canonical URL:
`GET` with `Origin: https://attacker.invalid`, then `OPTIONS` with that origin,
`Access-Control-Request-Method: GET`, and
`Access-Control-Request-Headers: Content-Type`.

The destination is validated independently immediately before each request.
The existing transport does not inherit proxies or follow redirects and retains
its TLS, timeout, header, and body bounds. The probes send no cookies,
authorization, or proxy credentials. They retain at most two responses and only
bounded status plus relevant CORS, `Vary`, and content-type metadata; bodies,
arbitrary headers, and raw errors are discarded.

Added seven contextual rules for wildcard origin, attacker-origin reflection,
credentials, missing `Vary: Origin`, broad methods, broad headers, and
inconsistent preflight behavior. The production registry now contains 40
rules. Findings explain the exact credential-free probe and its route-specific,
unauthenticated limits. Wildcard alone is informational and no CORS rule emits
Critical severity.

### Security review

A separate AI-assisted Phase 13 security review is recorded as SR-026-05. It
found no critical, high, or medium security defect in the reviewed scope. This
is not represented as a completed human review. SR-002 and relevant
trust-boundary controls remain Implemented rather than Verified, and linked
threats remain Implemented or Partially Mitigated rather than Mitigated where
hosted, human-review, deployment, authentication, or route-coverage evidence
remains incomplete.

### Security decisions

- Probes run only after a successful baseline scan and only against its final
  canonical URL.
- Each probe re-runs destination validation; automatic redirects remain
  disabled.
- Probe observations are cloned into rule evaluation only and are absent from
  the persisted scan outcome and `http_transactions`.
- Probe failure is optional analysis failure and does not turn a successful
  baseline scan into a failed or exploitative scan.
- Results are bounded, contextual signals; CORS behavior may differ by route,
  origin, method, and authentication state.
- The user explicitly authorised the same-session Phase 12-to-13 transition.

### Tests and final evidence

- Prober tests prove exactly two credential-free requests, per-request
  validation, fixed headers, final-URL use, metadata bounds, secret/body
  exclusion, partial/unavailable handling, panic recovery, cancellation, and
  clone isolation.
- Service tests prove rule-only transfer, no persistence, optional failure,
  baseline-failure skip, and cancellation.
- Rule tests cover all seven rules, public wildcard context, credentialed
  reflection, wildcard-plus-credentials browser rejection, missing `Vary`,
  inconsistent preflight, hostile input, determinism, cancellation, and no
  Critical severity.
- `go test ./...`, `go vet ./...`, clean `gofmt -l .`, `go mod verify`, and API
  and migrate builds: passed.
- Frontend Prettier, ESLint, typecheck, Vitest 10/10, build, and `npm audit`:
  passed; audit reported 0 vulnerabilities.
- Docker Compose configuration and image builds: passed.
- `govulncheck`: passed with no vulnerabilities, superseding the earlier
  Windows sandbox block.
- Local Gitleaks executable: unavailable. Docker Gitleaks: passed across six
  commits with no leaks.
- IDE lints: clean.
- `git diff --check`: clean aside from LF/CRLF warnings.
- `WEBGUARD_TEST_DATABASE_URL` was not configured; conditional PostgreSQL
  integration tests skipped.
- Hosted CI: not run.
- No commit was created.

### Completion and transition

Phases 12 and 13 and Milestone 5 are complete. Phase 14 is next but not
assigned, so work stops at that boundary.

---

## Post-Phase 13 corrective maintenance — duplicate finding persistence

**Date:** 2026-07-20
**Scope:** Correct a production-discovered persistence failure without starting
Phase 14.

### Problem and cause

An authorised live scan emitted multiple `cookie.broad_domain` findings for
distinct cookies with the same rule, version, affected URL, and title. The
`findings_result_unique` database constraint rejected the second row, rolled
back atomic scan completion, and left the previously created scan row in
`running` state.

### Correction

- Added migration `00004_allow_multiple_rule_findings.sql` to remove the
  over-restrictive result-identity constraint. The existing
  `(scan_id, sequence)` uniqueness constraint remains the stable per-scan
  finding identity.
- Extended `TestScanRepositoryIntegration` with two distinct cookies that
  intentionally produce same-titled `cookie.broad_domain` findings.
- Applied migration 4 through Compose.
- Deleted the two stale `running` scan rows at the user's explicit request.
- Retried the authorised target scan; it completed in under one second with
  HTTP 200 and persisted its findings.

### Verification

- `go test ./...`: passed.
- PostgreSQL-backed `TestScanRepositoryIntegration` on a disposable database:
  passed with migrations 1–4.
- Compose rebuild and migration: passed; services healthy.
- End-to-end authorised scan: completed successfully.
- No commit was created.

---

## Phase 14 — TLS Certificate Analysis

### Task

Collect, bound, persist, and evaluate basic TLS leaf-certificate metadata
without adding requests, weakening certificate verification, or beginning the
Phase 15 results interface.

### AI contribution

Added `internal/certificate` with deterministic leaf-certificate extraction
from successful verified connection state and Go's typed TLS/X.509 verification
errors. Integrated observations into the existing HTTP result, redirect chain,
scan outcome, cloned rule context, and atomic repository completion path.

Added migration 5 for constrained immutable TLS observation rows and seven
production rules covering expired and not-yet-valid certificates, hostname
mismatch, untrusted chains, self-signed leaf certificates, expiry within 30
days, and reliably detectable weak signature/RSA parameters. The registry now
contains 47 rules.

### Security decisions

- TLS verification remains enabled with the preserved hostname, system roots,
  TLS 1.2 minimum, pinned dialing, and no insecure configuration option.
- Phase 14 makes no independent TLS connection or retry. It observes only the
  existing HTTPS attempt, including typed verification failures.
- Only bounded leaf metadata is retained. Raw DER, raw errors, chain
  certificates, OCSP, SCTs, queries, and control characters are excluded.
- At most six observations are retained, matching the maximum initial request
  plus five redirects.
- Validity decisions use the observation timestamp. Approaching expiry is
  fixed at 30 days.
- Weak cryptography findings are restricted to MD2, MD5, or SHA-1 certificate
  signatures and RSA keys below 2048 bits; this is not a complete TLS or
  cipher-suite assessment.
- Self-signed certificates suppress the redundant generic untrusted-chain
  finding while retaining the dedicated self-signed finding.

### Problems and corrections

- The sandbox could not initialise the default Go build/module caches; focused
  and full Go checks were rerun with approved access to the normal caches.
- Existing untracked Phase 12–13 Go files were reported by `gofmt -l`; they
  were formatted before final verification.
- Docker Desktop was not running, so migration 5 and conditional PostgreSQL
  integration tests could not execute locally.
- The current npm audit found transitive `brace-expansion` 5.0.7 affected by a
  high-severity denial-of-service advisory. `npm audit fix` updated only the
  lockfile entry to 5.0.8; the repeated audit reported zero vulnerabilities.

### Tests and evidence

- Runtime-generated certificate tests cover bounds, control stripping,
  query removal, deterministic DNS-name handling, algorithms, key sizes,
  self-signing, stable failure categories, and deep cloning.
- HTTP-client and redirect tests cover verified success, unknown authority,
  hostname mismatch, no observation for connection failures, every-hop
  ordering, and failed-handshake retention.
- TLS rule tests cover all seven rule IDs, 30-day boundaries, overlap
  suppression, weak signatures and RSA keys, deterministic caps, and
  cancellation.
- Scan-service tests cover failed-handshake propagation into cloned rule
  context and persisted outcome.
- Conditional repository tests cover migration 5 presence, parameterised
  persistence/retrieval, database constraints, immutability, and atomic
  rollback, but were skipped without PostgreSQL.
- `go test ./...`, clean `gofmt -l .`, `go mod verify`, `go vet ./...`, and
  both command builds passed.
- `govulncheck` reported no vulnerabilities.
- Frontend format, lint, type-check, Vitest 10/10, build, and final audit with
  zero vulnerabilities passed.
- Compose configuration passed; Docker image builds, Docker Gitleaks,
  PostgreSQL integration, hosted CI, and human review remain outstanding.

### Completion and transition

Phase 14 is complete at the locally verified implementation boundary.
AI-assisted review SR-026-07 found no critical, high, or medium defect. This
does not claim human review, hosted CI, Docker image, Gitleaks, or PostgreSQL
verification. Phase 15 is next but not assigned, and no commit was created.

---

## Phase 15 — Scoring and Results Interface

### Task

Starting from the separately verified Phase 12–14 baseline commit `f5019ed`,
implement transparent, versioned scoring and the analyst-facing results
experience without beginning history comparison or reporting.

### AI contribution

Added `internal/scoring` model version 1. It starts overall and category scores
at 100, applies Critical/High/Medium/Low/Informational deductions of
25/15/8/3/0, clamps results to 0–100, emits all six planned categories, and
uses explicit root-issue mappings so overlapping findings are deducted once.

Migration 6 adds normalised immutable score snapshots, category scores,
deductions, associated rule IDs and affected URLs, plus bounded value-free
cookie observations. Completed scans atomically persist these records with
transactions, findings, TLS observations, and terminal state. Existing scans
remain valid and return score unavailable rather than being rescored.

Added score, cookie, and certificate GET resources with sanitised errors.
Refactored the React results view into focused score, findings/filter/detail,
redirect, cookie, TLS, and limitations components. All target-controlled values
remain React text; cookie values are absent from persistence, API types, and
display.

### Human verification

No Phase 15 human security review is claimed. SR-026-08 is an AI-assisted
implementation review and evidence record. Hosted CI and final combined Phase
15 checks are also pending, so linked controls remain Implemented rather than
Verified and TM-007 remains Partially Mitigated.

### Problems identified and corrections

- The historic Phase 14 session correctly recorded migration 5 and PostgreSQL
  integration as unavailable then. In this later session, migration 5 and the
  PostgreSQL integrations passed before the Phase 12–14 baseline was committed
  as `f5019ed`; both facts are retained without rewriting the historic record.
- Docker images were built successfully for baseline `f5019ed` before Phase 15.
  No Phase 15 image build is claimed.
- Historical scans have no score snapshot. The API and UI report this
  explicitly and never apply the current scoring model retroactively.

### Tests and evidence

- Full Go tests, `go vet ./...`, and clean Go formatting passed.
- Migration 6 applied, and the target then scan PostgreSQL repository
  integration suites passed sequentially through all six migrations.
- Scoring tests cover model version, severity deductions, six-category order,
  clamping, category mapping, and explicit root deduplication.
- Repository/API/service tests cover immutable normalised snapshots,
  value-free cookie observations, historical score unavailability, sanitised
  output, and atomic rollback.
- Frontend format, lint, typecheck, 15/15 tests, and production build passed.
  Tests cover filters, detail selection, error/empty/unavailable states,
  keyboard operation, score explanation, hostile markup, and cookie-value
  exclusion.
- Baseline `govulncheck` and current `npm audit` reported zero vulnerabilities.
- Hosted CI, human review, and final combined Phase 15 checks were not
  completed.

### Completion and transition

Phase 15 is complete at the local implementation boundary. The user explicitly
overrides the normal new-session rule and assigns Phase 16 next in this same
session, after a separate verified Phase 15 commit. This documentation task did
not create that commit.

---

## Phase 16 — Scan History and Comparison

### Task

Starting from Phase 15 commit `22b04aa`, implement timestamped scan history and
deterministic same-target comparison without beginning export or reporting.

### AI contribution

Added the read-only `backend/internal/compare` service and
`GET /api/v1/scans/compare?base={scanId}&current={scanId}`. The service requires
two distinct completed scans for one target and compares only persisted score,
finding, response-header, value-free cookie, redirect, and certificate data.

Finding matching uses stable rule-family identity, affected URL, and
rule-specific stable evidence. It deterministically reports new, resolved,
changed, and unchanged findings, retains both historical snapshots, shows rule
version changes as changed, and uses conservative sequence fallback for
multi-instance findings when stable evidence is incomplete. Historical scores
and cookies are explicitly unavailable when a scan predates migration 6.

Added typed frontend comparison support, timestamped score-aware same-target
history selectors, and focused score, finding, header, cookie, redirect, and
certificate movement views. Target-controlled historical values remain inert
React text.

### Human verification

No Phase 16 human security review or hosted-CI run is claimed. A dedicated AI
security review found no medium, high, or critical defect. Controls remain
Implemented rather than Verified, and TM-007 remains Partially Mitigated.

### Security decisions and caveats

- Comparison is read-only and never rescans, rewrites, or recomputes historical
  records.
- UUID, distinct-scan, same-target, and completed-scan validation is enforced
  by the API/service boundary.
- Cookie comparison availability is deliberately inferred from score-snapshot
  availability because migration 6 introduced both snapshots atomically. This
  distinguishes a post-migration zero-cookie scan (available and empty) from an
  older scan without cookie snapshots without adding a separate marker.
- Header comparison retains only persisted bounded headers and defensively
  rewrites any `Set-Cookie` value to `[REDACTED]`.
- Export and report generation remain unimplemented.

### Tests and evidence

- Clean `gofmt`, `go mod verify`, `go vet ./...`, uncached full Go tests, and
  API/migrate builds passed.
- Migrations through 6 and PostgreSQL target/scan integration passed.
- `TestComparisonRepositoryIntegration` passed against real PostgreSQL and
  verified every persisted comparison dimension, no history mutation, and
  cross-target rejection.
- Unit and API tests cover distinct/completed/same-target validation,
  deterministic ordering, rule-version changes, false-match resistance,
  unavailable old score/cookie snapshots, redacted headers, and camel-case API
  output.
- Frontend format, lint, typecheck, Vitest 20/20, production build, and audit
  passed; the audit reported zero vulnerabilities.
- Frontend tests cover distinct same-target selection, timestamps, score
  availability, all finding classifications, historical rule versions,
  unavailable snapshots, and inert hostile strings.
- `govulncheck` reported no vulnerabilities.
- Docker Compose configuration and backend, frontend, and migrate image builds
  passed.
- Docker Gitleaks 8.28.0 with `--no-git --redact` found no leaks.
- IDE diagnostics were clean.
- Hosted CI and human security review remain incomplete.

### Completion and transition

Phase 16 and Milestone 7 are complete at the local implementation boundary.
Phase 17 — Export and Reporting is next in the plan but is not assigned. Work
stops at this boundary, and no Phase 16 commit is claimed by this documentation
update.

---

## Phase 17 — Export and Reporting

### Task

Implement safe JSON and CSV scan exports plus a standalone printable HTML
report, then expose completed-scan export actions in the results interface.

### AI contribution

Added a shared read-only report model under `backend/internal/reports` that
loads persisted target, scan, transaction, finding, value-free cookie,
certificate, score, scanner-version, and rule-version data. Added JSON, CSV,
and `html/template` renderers plus API endpoints for `.json`, `.csv`, and
`.html`, including inline print mode.

CSV cells with formula-like prefixes are neutralised. Sensitive response
headers are defensively redacted, internal scan errors are excluded, HTML
target content is encoded, and HTML responses use `nosniff` and a restrictive
CSP. The frontend provides accessible JSON/CSV/HTML download and print links
only for completed scans.

### Tests and evidence

Focused Go report/API tests, `go vet` for affected packages, frontend export
and results tests, typecheck, and IDE diagnostics passed. Tests cover JSON
evidence and redaction, formula-like CSV fields, malicious HTML strings,
response security headers, sanitised internal errors, encoded export URLs, and
incomplete-scan gating.

Manual spreadsheet inspection and human review were subsequently confirmed
complete on 2026-07-28. The live Phase 18 flow later supplied PostgreSQL export
integration and the final combined checks. Hosted CI remains pending. No commit
is claimed.

---

## Phase 18 — Demonstration Target

### Task

Add an isolated deterministic HTTPS target with documented weak and secure
profiles, then integrate it without weakening the scanner's default SSRF or TLS
policy.

### AI contribution

Added a non-root `demo-target` container with nine documented profiles and a
same-target comparison fixture. The service generates its CA and server key at
runtime; only the public CA is shared. Compose binds demo ports to loopback and
applies a read-only root filesystem, dropped capabilities, and
`no-new-privileges`.

Added paired default-off demo hostname/CA configuration. The destination
validator and strict HTTP client independently require the exact normalised
hostname before permitting private or unique-local candidates. Metadata,
loopback, IP literals, other private hosts, off-host redirects, and TLS hostname
or chain failures remain blocked.

### Tests and evidence

Profile contract, generated-certificate, configuration, destination-validator,
and strict-client tests passed. A gated live Compose test scanned weak and
secure states of one registered target, observed fewer findings and a higher
score, compared resolved findings, and exported JSON.

Final backend formatting/module/vet/uncached tests/builds, PostgreSQL
integrations, frontend format/lint/typecheck/Vitest 22/22/build/audit, demo
tests, `govulncheck`, Compose config/build/health, Docker Gitleaks, diff checks,
and IDE diagnostics passed. Subsequent human review was confirmed complete on
2026-07-28; hosted CI remains pending. No commit was requested or created.

---

## Phase 19 — Identity and Access Management

### Task

Add local accounts and enforce organisation/user ownership across all existing
target, scan, comparison, and export workflows.

### AI contribution

Added Argon2id passwords; opaque, hash-only sessions; rotating hash-only CSRF;
HttpOnly cookies with `Secure`/`SameSite=Strict` defaults; bootstrap
administration; admin/member RBAC; audit events; and login/admin frontend
flows. Migration 7 adds identity and ownership tables/columns and adopts legacy
records. New ownership is derived from the authenticated server session.

Repository predicates enforce organisation/user scope for targets and scans,
which carries through comparison and export access. Organisation admins can
manage and access same-organisation records; members are limited to their own.

### Review and evidence

A read-only AI-assisted adversarial review found no medium, high, or critical
issue; no human review is claimed. Auth/unit/config tests, target/scan tenant
PostgreSQL integrations, and
`TestPhase19AuthenticatedRouterPostgresOwnership` passed. The latter uses real
HTTP and PostgreSQL and covers same-user, cross-user, and cross-organisation
target, scan, comparison, export, and CSRF behavior. Full Go tests/vet/builds,
frontend 27/27, live Playwright 1/1, and Compose build/health passed.

Low caveats are predictable loopback Compose bootstrap credentials and its
plain-HTTP `Secure=false` override, global email uniqueness as an admin-level
existence signal, login/rate limiting deferred to Phase 21, and a bootstrap-
conflict test gap. SR-020 and TM-012 have local implementation evidence but are
not Verified because hosted CI and human review remain absent.

---

## Phase 20 — CI/CD and Security Automation

### Task

Create pinned, blocking CI quality, test, security, container, SBOM, and
artifact gates without claiming hosted execution.

### AI contribution

Added Go formatting/module/vet, Staticcheck `v0.8.0-rc.1`, Gosec `v2.28.0`
high/high, unit/PostgreSQL integration tests, builds/artifact validation, and
govulncheck gates. Added frontend install/format/lint/typecheck/unit/build/
artifact/audit gates and authenticated Playwright E2E.

Added Gitleaks action `v3.0.0` on Node 24 with comments disabled, Trivy
`v0.65.0` blocking HIGH/CRITICAL including unfixed vulnerabilities, and Syft
`v1.49.0` SPDX JSON SBOM generation with 14-day upload retention. GitHub
Actions are commit-pinned and Go, Alpine, Node, and PostgreSQL images are
digest-pinned. Staticcheck accepts are narrowly documented for read-only DSA
inspection (`SA1019`) and an intentional nil-context regression (`SA1012`).

### Tests, evidence, and boundaries

Workflow/actionlint/YAML validation was reported passed earlier. Staticcheck
passes; Gosec reports 0 issues; govulncheck reports 0 called vulnerabilities
with one required-module vulnerability not called; npm audit reports 0.
Compose configuration, digest-pinned image builds/health, Playwright 1/1, and
`git diff --check` pass. Docker Gitleaks 8.28.0 scanned the final working tree
with `--no-git --redact` and found no leaks.

Local Trivy, SPDX SBOM, and Gitleaks v3 execution are not claimed. Hosted CI
and human review remain pending, so SR-025 is Implemented rather than Verified.
The frontend container remains a loopback Vite development image, not a
production deployment artifact. The user explicitly assigned Phases 19 and 20
in this session; Phase 21 is unassigned. No commit was requested or created.

---

## Phase 21 — Final Security Hardening

### Task

Complete the full-application security review, implement deferred login and
scan abuse controls, close the bootstrap-conflict regression gap, and reconcile
the threat, requirements, traceability, review, and residual-risk evidence.

### AI contribution

Added a bounded concurrency-safe process-local fixed-window limiter with
atomic multi-dimension decisions, expiry, oldest-entry eviction, and
deterministic clock tests. Added validated login/scan window, attempt, cooldown,
and capacity settings. The API returns sanitised `429` envelopes and
`Retry-After`; the frontend retains the timing in `APIError` and displays the
safe server guidance.

An adversarial review found two medium defects in the initial limiter design:
failed attempts could lock out a valid account, and unauthorised users could
consume another user's target quota before repository authorisation. The design
was corrected so direct-IP limits apply before authentication, failed-account
buckets do not block valid credentials, and target/cooldown keys are scoped by
authenticated user. Regression tests cover both findings. No critical or high
finding was identified in the required Phase 21 review areas.

The PostgreSQL bootstrap-conflict test now verifies idempotent configuration and
fail-closed mismatches. The live demo integration now authenticates with a
cookie jar, sends rotating CSRF state, and respects cooldown.

### Tests and evidence

Focused limiter/config/auth/API tests, full Go formatting/vet/tests, and the
PostgreSQL bootstrap-conflict integration passed. Review SR-026-14 records the
scope, two corrected findings, controls with no validated medium-or-higher
issue, and residual risks. SR-023 moved to Implemented and TM-013 to Mitigated
at the controlled single-process boundary. Human review and hosted CI remain
unclaimed.

---

## Phase 22 — Release Preparation and Demonstration

### Task

Package a clean, self-contained internship demonstration and controlled
loopback release without depending on third-party websites.

### AI contribution

Updated setup/configuration documentation and added Mermaid architecture and
security data-flow diagrams, the ten-step demonstration script, release
security checklist, known limitations, and future roadmap. Generated synthetic
weak-profile JSON, formula-neutralised CSV, and escaped HTML examples from the
local demo target; report cookie headers remain redacted.

Changed the existing Playwright target from `example.com` to `demo-target` and
added a weak-to-secure flow covering findings, JSON download, score/finding
comparison, and resolved evidence. Added an inert blocked-destination failure
UI regression while retaining exhaustive SSRF enforcement in backend tests.
The existing CI E2E job discovers both specs without workflow expansion.

### Tests, evidence, and boundary

Frontend format/lint/typecheck, Vitest 29/29, and build passed. Compose
configuration, fresh image builds, service health, authenticated
`TestDemoEnvironmentFlow`, and Playwright 2/2 passed. The setup is fully local
and uses no third-party scan target.

Milestone 8 and Phases 21–22 are complete at the controlled local
implementation boundary. The Vite frontend, predictable fallback credentials,
plain-HTTP cookie override, process-local limiter, and absent hosted/human
evidence remain documented release limitations. No commit was requested or
created.
