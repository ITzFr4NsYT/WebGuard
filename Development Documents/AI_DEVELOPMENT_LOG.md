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
