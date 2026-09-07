# WebGuard Auditor — Threat Model

## 1. Purpose

This document identifies the primary security threats affecting WebGuard Auditor and defines the controls required to reduce those risks.

WebGuard Auditor accepts user-supplied URLs and makes outbound HTTP and HTTPS requests. This creates a significant attack surface, particularly around server-side request forgery, malicious target responses, resource exhaustion, and unsafe data handling.

This threat model must be reviewed when changes affect:

- URL handling
- DNS resolution
- Outbound requests
- Redirect behaviour
- TLS handling
- Authentication or authorisation
- Data storage
- Logging
- Report generation
- Deployment architecture

## 2. Scope

This threat model covers:

- Frontend application
- Backend API
- URL and destination validation
- DNS resolution
- Outbound HTTP scanner
- Redirect handling
- Rules engine
- PostgreSQL database
- Logs
- Reports and exports
- Local and hosted deployment environments

The following are outside the current scope:

- Authenticated website scanning
- Browser automation
- JavaScript execution
- Vulnerability exploitation
- Port scanning
- Large-scale distributed scanning
- Third-party identity-provider infrastructure

## 3. System Overview

```
User
 |
 | Target URL and scan request
 v
Frontend
 |
 | JSON API request
 v
Backend API
 |
 +--> Input validation
 |
 +--> DNS resolution and IP classification
 |
 +--> Controlled outbound HTTP client
 |      |
 |      v
 |    External target website
 |
 +--> Rules engine
 |
 +--> Report and export generation
 |
 v
PostgreSQL

Backend API
 |
 v
Structured application logs
```

## 4. Trust Boundaries

### TB-01 — User to frontend

User-supplied URLs, names, options, and authorisation confirmations enter the application.

All user input is untrusted.

### TB-02 — Frontend to backend API

The backend must not trust frontend validation.

All validation and authorisation decisions must be repeated on the backend.

### TB-03 — Backend to external network

The scanner crosses from the trusted application environment into an untrusted external network.

This is the most security-sensitive boundary in the system.
Phase 13 crosses this boundary with only two credential-free final-URL CORS
requests. URL/DNS/IP validation is repeated before each request, connections
remain pinned, and redirects are not followed.

### TB-04 — External target to backend

HTTP headers, cookies, redirect locations, TLS certificate fields, status codes, and response data are controlled by the scanned target.

All returned data must be treated as hostile.
Phase 13 retains only bounded status and relevant CORS metadata; probe bodies,
arbitrary headers, credentials, and raw errors are discarded.
Phase 14 treats certificate subjects, issuers, serials, DNS names, validity
times, algorithms, and verification failures as untrusted. It stores only
bounded, control-stripped leaf metadata and stable categories; raw DER, raw
errors, and complete chains are discarded.

### TB-05 — Backend to database

Data written to the database may contain user-controlled or target-controlled values.

Queries must be parameterised and stored data must be minimised.
Phase 13 probe requests, observations, and responses do not cross this boundary;
only validated findings may use the existing persistence path.
Phase 14 certificate observations cross this boundary only through migration
5's constrained immutable rows and the existing atomic scan-completion
transaction.
Phase 15 score and value-free cookie snapshots cross this boundary only through
migration 6's normalised constrained rows and the same atomic completion
transaction. Complete cookie values remain absent.
Phase 16 comparison is read-only at this boundary. It loads persisted scans,
findings, transactions, scores, value-free cookies, and certificates through
repository methods; PostgreSQL integration verifies unchanged before/after
state.
Phase 19 attaches organisation and owner identities to targets and scans.
Repository reads and writes require the authenticated organisation/user scope;
comparison and export compose those scoped repositories. New ownership is
derived from the server-side session, and migration 7 assigns legacy ownership
deterministically.

### TB-06 — Stored data to user-facing output

Previously stored malicious values may later be displayed in the frontend or included in exports and reports.

Output encoding and export sanitisation are required.
Phase 15 renders score deductions, findings, redirect/header metadata,
value-free cookie attributes, and TLS fields through React text nodes.
Phase 16 likewise renders timestamped history and historical score, finding,
header, cookie, redirect, and certificate differences as inert React text.
Phase 17 builds exports from bounded persisted models only. JSON and CSV
defensively redact sensitive headers; printable HTML uses `html/template`, an
output CSP, and no executable target content. Cookie observations remain
value-free and internal scan errors are omitted.

## 5. Assets

The main assets requiring protection are:

- Scanner host and its network access
- Internal services reachable from the scanner environment
- Cloud instance metadata and credentials
- Application database
- Scan results
- Target information
- User accounts
- Reports and exports
- Audit and operational logs
- Application secrets
- Availability of the API and scanner
- Integrity of findings and scores

## 6. Threat Actors

Potential threat actors include:

- An unauthenticated external attacker
- A malicious authenticated user
- A user attempting to scan unauthorised systems
- A compromised or intentionally malicious target website
- A user attempting to access another organisation's data
- A developer introducing insecure AI-generated code
- An attacker compromising a dependency or container image
- An accidental internal misconfiguration

## 7. Primary Threats

### TM-001 — Direct SSRF to internal services

**Scenario**

A user submits a URL pointing to a loopback, private, link-local, reserved, or cloud metadata address.

Examples:

- `http://127.0.0.1/`
- `http://10.0.0.5/`
- `http://169.254.169.254/`
- `http://[::1]/`

**Impact**

An attacker may access:

- Internal APIs
- Administrative interfaces
- Databases
- Cloud metadata credentials
- Services unavailable from the public internet

**Required controls**

- Allow only HTTP and HTTPS
- Reject embedded credentials
- Resolve and validate all destination IPs
- Block private and special-purpose addresses
- Block IPv4-mapped IPv6 bypasses
- Block metadata destinations

**Security requirements**

- SR-003
- SR-004
- SR-005

**Verification**

- Unit tests for every blocked IP category
- Integration tests for blocked internal destinations
- Manual review of IP classification logic

**Status**

Implemented; human review completed 2026-07-20. URL policy, IP classification,
timeout-bounded DNS resolution, all-address destination validation, and pinned
connections are integrated into scan orchestration for the initial URL and
every redirect. Other verification and deployment-context limits prevent an
automatic status promotion.

### TM-002 — DNS rebinding or time-of-check/time-of-use bypass

**Scenario**

The application validates one DNS result, but the HTTP client performs a second DNS lookup and connects to a different address.

A hostname may initially resolve to a public address and later resolve to an internal address.

**Impact**

An attacker may bypass SSRF controls and reach internal services.

**Required controls**

- Resolve the hostname before connecting
- Validate every returned address
- Connect using a previously validated IP
- Preserve the hostname for TLS verification
- Prevent uncontrolled second resolution

**Security requirements**

- SR-005

**Verification**

- Test that the connection uses the validated address
- Code review of custom dial or transport behaviour
- Regression test for changing DNS responses

**Status**

Implemented; human review completed 2026-07-20. The scan pipeline creates a
fresh validated snapshot per hop; the outbound client copies and revalidates it,
dials only its candidates, and retains the hostname for TLS and HTTP. Rebinding,
candidate-mutation, and redirect integration tests pass.

### TM-003 — Redirect-based SSRF

**Scenario**

A safe public URL redirects the scanner to an internal, private, loopback, or metadata address.

**Impact**

An attacker may use a public redirector to bypass initial destination validation.

**Required controls**

- Disable automatic redirect following
- Validate every redirect as a new destination
- Re-run DNS and IP validation
- Limit redirects
- Detect redirect loops

**Security requirements**

- SR-006

**Verification**

- Redirect-to-loopback test
- Redirect-to-private-address test
- Redirect-to-metadata test
- Excessive redirect and loop tests

**Status**

Implemented; human review completed 2026-07-20. Automatic following remains
disabled; the manual follower resolves relative locations, canonicalises and
revalidates every hop, blocks unsafe destinations before the HTTP client,
detects loops, and follows at most five redirects. Redirect SSRF tests and
review SR-006-01 are recorded.

### TM-004 — Proxy-based routing bypass

**Scenario**

The scanner inherits proxy environment variables and sends requests through an internal proxy.

The proxy may provide access to internal resources or bypass destination controls.

**Impact**

SSRF restrictions may be bypassed.

**Required controls**

- Disable automatic proxy inheritance
- Use explicitly configured transport behaviour
- Do not permit user-controlled proxies

**Security requirements**

- SR-008

**Verification**

- Test with proxy environment variables set
- Review outbound transport configuration

**Status**

Implemented; human review completed 2026-07-20. Environment proxy inheritance
is disabled in the single-hop client used by every orchestrated request and
covered by regression tests.

### TM-005 — TLS verification bypass

**Scenario**

TLS certificate verification is disabled to make scanning misconfigured websites easier.

**Impact**

The scanner may connect to an impersonated service or report data from a man-in-the-middle connection.

**Required controls**

- Keep certificate verification enabled
- Preserve the original hostname for TLS verification
- Report certificate failures safely
- Do not provide a production insecure-TLS option

**Security requirements**

- SR-009

**Verification**

- Tests for invalid certificates and hostname mismatch
- Configuration review
- Code review for insecure TLS settings

**Status**

Implemented; human review completed 2026-07-20. Certificate and hostname
verification remain enabled in the integrated scan path, TLS uses the preserved
hostname, and no insecure TLS option exists. Phase 14 observes the existing
verified connection or typed verification failure without an independent
handshake or bypass. AI-assisted review SR-026-07 found no critical, high, or
medium defect; Phase 14 human and hosted review remain incomplete.

### TM-006 — Denial of service through slow or oversized responses

**Scenario**

A target accepts the connection but responds extremely slowly, sends excessive headers, creates redirect loops, or returns a very large body.

**Impact**

The scanner may exhaust:

- Worker capacity
- Memory
- File descriptors
- Network connections
- CPU
- Database storage

**Required controls**

- Connection timeout
- TLS timeout
- Response-header timeout
- Overall scan deadline
- Header and body size limits
- Redirect limits
- Controlled concurrency
- Request cancellation

**Security requirements**

- SR-007
- SR-024

**Verification**

- Slow-response integration test
- Oversized-header test
- Oversized-body test
- Redirect-loop test
- Concurrency limit test

**Status**

Partially Mitigated. Human review of the earlier scan path completed
2026-07-20. Per-request limits are
supplemented by a scan-wide deadline, five-redirect cap, canonical loop
detection, cancellation, response cleanup, panic recovery, and bounded
process-local concurrency. Phase 11 CSP parsing additionally caps input at 16
headers per type, 8192 bytes per header, 32768 total bytes, 128 directives per
policy, 256 tokens per directive, 1024 bytes per token, and 128 diagnostics;
every CSP rule is capped at 64 findings. Phase 13 adds at most two optional
CORS requests, bounded to relevant metadata with cancellation and
partial/unavailable handling. A distributed deployment will require shared
queue controls, and Phase 13 has no separate completed human review or hosted
CI evidence.
Phase 14 adds no request. It retains at most six bounded leaf-certificate
observations, matching the existing initial request plus five redirects, and
each of seven TLS rules emits at most one finding per observation.

### TM-007 — Stored cross-site scripting

**Scenario**

A malicious target returns a header, cookie name, certificate field, or redirect location containing HTML or script content.

The value is stored and later rendered in the frontend.

**Impact**

An attacker may execute code in the browser of an analyst reviewing the scan.

**Required controls**

- Treat all target data as untrusted
- Use framework-default output encoding
- Never render raw target HTML
- Avoid unsafe HTML insertion
- Apply field length limits

**Security requirements**

- SR-011
- SR-012
- SR-013

**Verification**

- Frontend tests using script-like header values
- Manual review of rendering components
- Content Security Policy for WebGuard itself

**Status**

Partially Mitigated. Human review, including manual rendering review, completed
2026-07-20. React renders transaction metadata and findings as text. Rule inputs
are cloned, and finding fields/evidence are validated, control-stripped,
bounded, and redacted before persistence. Phase 11 CSP findings describe a
target's defence-in-depth configuration; they neither execute browser behavior
nor prove XSS. Hostile script- and image-like values remain inert in frontend
tests. Phase 13 CORS metadata is control-stripped, bounded, and never persisted
as a probe transaction; hostile metadata tests confirm deterministic bounded
evidence. Phase 15 extends inert rendering tests to score URLs, finding
details, redirect/header values, cookie names, and certificate fields, with no
unsafe HTML insertion. A production CSP for WebGuard itself, Phase 15 human
review, and hosted evidence remain pending, so TM-007 remains Partially
Mitigated.
Phase 16 extends this path to stored historical comparisons. Hostile finding
titles, URLs, evidence, and header values remain text, with no injected script
or image elements. Human review and hosted CI remain pending, so TM-007 remains
Partially Mitigated.

### TM-008 — Log injection

**Scenario**

A malicious target returns header values or URLs containing line breaks or control characters.

These values are written directly into logs.

**Impact**

An attacker may forge log entries, corrupt log formatting, or hide malicious activity.

**Required controls**

- Use structured logging
- Remove or encode control characters
- Limit logged field lengths
- Avoid logging complete untrusted responses

**Security requirements**

- SR-016

**Verification**

- Tests using CRLF and control characters
- Review log output and sanitisation functions

**Status**

Partially Mitigated. Human review through Phase 11 completed 2026-07-20. Logs contain generated IDs,
status, duration, and fixed event names rather than target-controlled response
fields. Phase 11 CSP diagnostics and findings strip controls, bound retained
text, and use the existing secret-like evidence redaction boundary; evaluator
failures do not expose raw errors. Phase 13 discards raw prober dependency
errors and does not log target-controlled probe metadata. Logging controls must
be revisited when reports are added, and Phase 13 human review remains pending.

### TM-009 — Sensitive cookie or token disclosure

**Scenario**

The scanner receives session cookies or authentication-related values and stores or logs them.

**Impact**

Sensitive tokens could be exposed through:

- Database access
- Logs
- API responses
- Reports
- Debugging output

**Required controls**

- Never store complete cookie values
- Redact values before persistence
- Exclude secrets from logs and reports
- Store only attributes required for analysis

**Security requirements**

- SR-014
- SR-019

**Verification**

- Tests across database, API, logs, and reports
- Manual inspection of scan output
- Secret scanning

**Status**

Implemented for scan and finding persistence; human review completed
2026-07-20. Cookie, authentication, API-key, token, secret, and password-like
finding evidence is redacted; response bodies and URL query values are omitted.
Phase 11 CSP evidence also redacts nonce and hash payloads, URL queries and
fragments, credentials, and secret-like text. The findings API returns only the
validated persisted model. Reports remain unimplemented and are a later
threat-model checkpoint.

Phase 12 adds bounded, value-free `Set-Cookie` parsing at every response hop.
The parser discards cookie values and unrecognised attribute values, retaining
only names, minimised source URLs, relevant attributes, expiry metadata, and
bounded diagnostics in cloned in-memory rule context. Raw `Set-Cookie` is
replaced with `[REDACTED]` before transaction persistence, cookie observations
are not persisted, and only validated findings use the persistence/API/UI path.
Sentinel tests cover the parser, redirect/scan pipeline, findings model, API,
conditional repository path, and generic findings UI.

Final Phase 12–13 checks supersede the earlier blocked checkpoint:
`govulncheck` now passed with no vulnerabilities, as did the complete local
Go/frontend/Compose check set, Docker Gitleaks across six commits, IDE lints,
and the diff check aside from LF/CRLF warnings. The PostgreSQL repository test
remains conditional and skipped because `WEBGUARD_TEST_DATABASE_URL` was not
configured; hosted CI and Phase 12–13 human review were not completed. SR-014
and SR-019 remain Implemented, and TM-009 is Partially Mitigated rather than
Mitigated.

Phase 15 persists at most 384 bounded cookie observations containing names and
security attributes only. Migration 6, the API wire model, and the TypeScript
model have no cookie-value field. PostgreSQL, API-client, and UI tests confirm
value exclusion. Human and hosted review remain incomplete.

Phase 16 compares only those value-free attributes and defensively rewrites any
persisted `Set-Cookie` header values to `[REDACTED]`. Old cookie comparison is
explicitly unavailable when either score snapshot is absent. Score-snapshot
presence is the deliberate availability marker because migration 6 introduced
score and cookie snapshots atomically; a zero-cookie snapshot-era scan is
available as an empty result. Docker Gitleaks found no leaks. Reports remain a
later checkpoint.

### TM-010 — SQL injection

**Scenario**

User-controlled or target-controlled values are concatenated into database queries.

**Impact**

An attacker may read, modify, or delete application data.

**Required controls**

- Use parameterised queries
- Use approved query libraries
- Validate identifiers used in sorting or filtering
- Restrict database permissions

**Security requirements**

- SR-018

**Verification**

- Code review of database access
- Static analysis
- API tests with injection-style payloads

**Status**

Implemented for current repositories; human review completed 2026-07-20.
Target, scan, transaction, and finding writes use pgx positional parameters,
constrained identifiers, PostgreSQL integration tests through migration 3, and
static analysis. Phase 10 finding retrieval and production-rule persistence are
covered by repository/API tests.
Phase 15 extends parameterised access to score and value-free cookie snapshot
writes and retrieval. Migrations through 6 and the target then scan repository
integration suites passed sequentially in the current session.
Phase 16 performs no direct SQL construction; it composes existing repository
read methods. The real PostgreSQL comparison integration passed and confirmed
that comparison does not mutate either scan.

### TM-011 — CSV formula injection

**Scenario**

A target-controlled value begins with a spreadsheet formula character and is exported to CSV.

When the report is opened, spreadsheet software interprets the value as a formula.

**Impact**

The exported report may execute dangerous spreadsheet actions or make external requests.

**Required controls**

- Neutralise formula-like cells
- Apply escaping consistently
- Document the export behaviour

**Security requirements**

- SR-021

**Verification**

- Unit tests for `=`, `+`, `-`, and `@` prefixes
- Manual export inspection

**Status**

Implemented. Phase 17 neutralises formula-like cells after leading whitespace
and uses the standard CSV encoder. Focused automated tests cover target-
controlled formula prefixes; manual spreadsheet inspection was confirmed
complete on 2026-07-28.

### TM-012 — Broken object-level authorisation

**Scenario**

A user changes a target, scan, or report identifier in an API request and accesses another user's or organisation's data.

**Impact**

Confidential scan data may be exposed or modified.

**Required controls**

Before shared deployment:

- Authentication
- Organisation separation
- Object-level authorisation
- Access checks for scans and exports
- Administrative audit logging

**Security requirements**

- SR-020

**Verification**

- Cross-user and cross-organisation API tests
- Manual authorisation review
- Negative access-control tests

**Status**

Mitigated at the local implementation boundary. Phase 19 adds Argon2id local
accounts, opaque hashed sessions, rotating hash-only CSRF state, admin/member
RBAC, organisation/user ownership, audit events, and repository-level target,
scan, comparison, and export scoping. New ownership is derived from the
authenticated server session. Target/scan tenant PostgreSQL tests and
`TestPhase19AuthenticatedRouterPostgresOwnership` cover same-user, cross-user,
and cross-organisation access through real HTTP and PostgreSQL, including CSRF.
No human review or hosted CI is claimed, so SR-020 remains Implemented rather
than Verified.

### TM-013 — Unauthorised scanning or abuse

**Scenario**

A user uses WebGuard Auditor to repeatedly scan systems they do not own or attempts to use the service as a public scanning platform.

**Impact**

Possible consequences include:

- Legal or contractual issues
- Complaints from target owners
- Service blacklisting
- Resource exhaustion
- Reputational harm

**Required controls**

- Require authorisation confirmation
- Apply scan rate limits
- Apply per-target cooldowns
- Use an identifiable user agent
- Maintain audit records where appropriate
- Restrict public anonymous access

**Security requirements**

- SR-001
- SR-002
- SR-010
- SR-023

**Verification**

- Frontend and API tests for authorisation confirmation
- Rate-limit tests
- Review deployment access controls

**Status**

Mitigated at the controlled single-process deployment boundary. Phase 21 adds
bounded process-local login controls keyed by direct source IP and failed
account identifier, plus authenticated scan limits keyed by user, direct source
IP, and user-scoped target with a configurable cooldown. Successful credentials
are not blocked by an account-targeted failure bucket, and one user cannot
consume another user's target/cooldown quota. Authorisation confirmation,
authenticated-only APIs, identifiable scanner traffic, audit events, focused
rate-limit regressions, and review SR-026-14 provide local evidence. Multiple
API replicas require a shared limiter before hosted scaling.

### TM-014 — Information leakage through errors

**Scenario**

An application error returns stack traces, internal paths, resolved internal addresses, database messages, or dependency details.

**Impact**

An attacker gains information useful for further attacks.

**Required controls**

- Use standard error envelopes
- Return sanitised user-facing errors
- Keep detailed errors out of API responses
- Sanitize errors before logging

**Security requirements**

- SR-017

**Verification**

- API error-response tests
- Review failure paths
- Production configuration review

**Status**

Implemented for current target and scan paths; human review completed
2026-07-20. Stable envelopes and persisted scan categories omit dependency,
URL, address, database, panic, and raw rule-evaluation details. Rule errors are
reduced to a fixed category plus validated rule ID/version. The Phase 10
findings GET API uses sanitised not-found, malformed-ID, and internal-error
responses.
Phase 16 adds stable errors for invalid query UUIDs, identical scans,
cross-target scans, incomplete scans, and missing scans. Unexpected comparison
failures return the existing generic envelope and log only a fixed error type.

### TM-015 — Vulnerable or compromised dependencies

**Scenario**

The application includes an outdated, vulnerable, malicious, or unnecessary dependency.

**Impact**

An attacker may compromise the application, build process, or deployment artefacts.

**Required controls**

- Minimise dependencies
- Use lock files
- Run dependency scanning
- Run container scanning
- Review new dependencies
- Keep base images pinned and updated

**Security requirements**

- SR-025
- SR-028

**Verification**

- Dependency scan in CI
- Container image scan
- Review dependency changes during code review

**Status**

Partially Mitigated; human review through Phase 11 completed 2026-07-20, while
hosted verification remains pending. Lock files, pinned build inputs, local
module verification, frontend audit, and Gitleaks checks are present. Final
Phase 12–13 `govulncheck` passed with no vulnerabilities, superseding the
earlier Windows sandbox block. Docker Gitleaks found no leaks across six
commits, although the local executable was unavailable. At that historical
boundary container vulnerability scanning had not run. Phase 15
baseline `govulncheck` and current npm audit reported zero vulnerabilities.
Docker images were built for baseline `f5019ed` before Phase 15, but no Phase 15
image build, container scan, or hosted-CI result is claimed.
Phase 16 `govulncheck` and frontend audit reported no vulnerabilities, and
Compose configuration plus backend/frontend/migrate image builds passed.
Docker Gitleaks 8.28.0 `--no-git --redact` found no leaks. Hosted CI and
container vulnerability scanning remain incomplete.
Phase 20 defines commit- and digest-pinned CI dependency, static-analysis,
secret, and container gates. Trivy `v0.65.0` blocks HIGH/CRITICAL findings
including unfixed vulnerabilities, and Syft `v1.49.0` generates SPDX JSON
SBOMs retained for 14 days. Local Trivy/SBOM/Gitleaks v3 and hosted CI execution
remain pending, so this threat remains Partially Mitigated.

### TM-016 — Insecure AI-generated code

**Scenario**

An AI agent produces code that appears correct but contains incomplete validation, unsafe defaults, invented APIs, vulnerable dependencies, or insufficient tests.

**Impact**

Security weaknesses may be introduced more quickly and accepted without adequate review.

**Required controls**

- Treat AI-generated code as untrusted
- Keep changes small and reviewable
- Require automated tests
- Perform separate adversarial review
- Require human review for security-sensitive components
- Add regression tests for discovered defects

**Security requirements**

- SR-026
- SR-027
- SR-028

**Verification**

- Review records for security-sensitive changes
- Tests added alongside generated code
- Demonstration of at least one identified and corrected AI-generated defect

**Status**

Partially Mitigated. Human review of implemented work through Phase 11
completed 2026-07-20. Phase 12 evidence is recorded in SR-026-04. Phase 13 adds
focused HTTP-client, prober, orchestration, rule, hostile-input, request-budget,
cancellation, and non-persistence tests, with a separate AI-assisted review in
SR-026-05 that found no critical, high, or medium defect. That review is not
represented as human review. Final local checks, including `govulncheck`, passed;
hosted CI was not run and conditional database tests skipped. The user
explicitly authorised the same-session phase override. Phases 12 and 13 and
Milestone 5 are complete. Phase 14 adds focused model, transport, redirect,
rule, service, and conditional repository tests plus AI-assisted review
SR-026-07. The later baseline session ran migration 5 and PostgreSQL integration
before committing Phases 12–14 as `f5019ed`; this does not alter the historic
Phase 14 session's then-unavailable evidence.

Phase 15 adds focused scoring, immutable snapshot, API, atomicity, historical
unavailability, accessibility, and hostile-rendering tests plus AI-assisted
review SR-026-08. Full local Go/frontend checks, migrations through 6,
sequential PostgreSQL integrations, baseline `govulncheck`, and npm audit
passed. Human review, hosted CI, final combined checks, and a Phase 15 image
build remain incomplete. Under the user's explicit same-session override,
Phase 15 is complete at the local implementation boundary and Phase 16 is
assigned next after a separate verified Phase 15 commit.

Phase 16 starts from commit `22b04aa` and adds deterministic unit/API/frontend
coverage plus a real PostgreSQL comparison integration that proves no mutation
and cross-target rejection. Tests cover stable rule-family matching,
rule-version changes, false-match resistance, unavailable old score/cookie
snapshots, and hostile inert rendering. Dedicated AI review SR-026-09 found no
medium, high, or critical defect. Hosted CI and human review remain incomplete.
Phase 16 and Milestone 7 are complete at the local implementation boundary;
Phase 17 is not assigned.

Phase 17 adds completed-scan-only JSON, CSV, and printable HTML exports. Focused
tests cover structured evidence, sensitive-header and cookie-value redaction,
formula-prefix neutralisation, HTML encoding, report CSP, and sanitised API
errors. SR-021, SR-022, and TM-011 are Implemented at the local boundary;
manual spreadsheet inspection and human review were confirmed complete on
2026-07-28; hosted CI remains pending.

Phase 18 adds an explicit local demonstration trust boundary. The public-only
destination policy remains the default. A private or unique-local candidate is
accepted only when paired configuration names one exact normalised demo
hostname and provides its runtime-generated public CA. The destination
validator and strict HTTP client independently enforce that hostname. IP
literals, loopback, metadata, unrelated private hosts, malformed/partial
configuration, and off-host redirects remain blocked; DNS candidates remain
pinned and TLS hostname/chain verification remains enabled.

The demo target contains deliberate weaknesses and must remain isolated. It
runs non-root with dropped capabilities, a read-only root filesystem, and
loopback host bindings. CA/server private keys remain in process memory and no
real secrets are included. Profile, certificate, validator/client, Compose, and
live weak-to-secure scan/compare/export tests passed. Review SR-026-11 found no
medium, high, or critical defect. Subsequent human review was confirmed
complete on 2026-07-28; hosted CI remains pending.

Phase 19 adds auth, configuration, tenant repository, real HTTP/PostgreSQL
ownership, CSRF, frontend, Playwright, and Compose regression evidence.
AI-assisted review SR-026-12 found no medium, high, or critical issue, but is
not human review. Phase 20 adds pinned CI gates and review SR-026-13. Local
Staticcheck, Gosec, govulncheck, npm audit, Compose/image, Playwright, and diff
checks passed; hosted CI and local Trivy/SBOM/Gitleaks v3 remain pending.

## 8. Security Assumptions

The current design assumes:

- The scanner is deployed in a network environment where internal resources must be protected.
- The database is not directly accessible from the public internet.
- TLS verification is supported by the runtime and operating system.
- The application is initially used by a small number of authorised users.
- The application does not require authenticated target scanning.
- The scanner does not execute JavaScript or load linked resources.
- Production secrets are supplied outside source control.
- Hosting infrastructure applies basic network and operating-system hardening.

Assumptions must be reviewed before production deployment.

## 9. Residual Risks

Even after controls are implemented, some risks will remain:

- A scanned website may interpret repeated requests as suspicious.
- DNS and network behaviour may differ between test and production environments.
- Some security-header findings require human context.
- CSP findings are defence-in-depth configuration signals and do not prove XSS
  or exploitability.
- CORS behaviour may vary by route, origin, method, or authentication state.
- TLS inspection will not provide a complete cryptographic assessment.
- Users may falsely confirm that they are authorised.
- Rate limiting reduces abuse but does not fully prevent it.
- New IP ranges or cloud metadata endpoints may require updated blocking rules.
- A deterministic scanner may produce false positives or false negatives.
- Cookie findings are passive metadata signals. Name-based sensitivity and
  scope interpretation require context and do not prove a cookie carries an
  authentication credential or is exploitable.
- Posture scores are deterministic summaries of observed configuration under a
  recorded model version. They do not measure total website security, and
  historical scans without snapshots remain explicitly unavailable.
- Comparison reports persisted configuration differences, not proof that a
  target became exploitable or secure. Stable identity mappings may need
  extension when new multi-instance rule families are introduced.
- Cookie comparison availability currently relies on migration 6's invariant
  that score and value-free cookie snapshots are introduced atomically.
- Local identity and ownership controls do not make the loopback Compose profile
  production-ready. Its fallback bootstrap credentials are predictable and its
  plain-HTTP profile explicitly disables the session cookie's `Secure` flag.
- Global email uniqueness can expose account existence to an administrator.
- Rate-limit state is process-local and uses bounded oldest-entry eviction.
  Multiple API replicas multiply effective limits, high-cardinality churn can
  reset an older bucket, and deployments behind a reverse proxy require an
  explicit trusted-proxy design to retain per-client IP limits.

Residual risks must be documented in reports and release reviews.

## 10. Threat Review Process

Review this threat model when:

- A new scanning capability is added
- A new HTTP method is introduced
- Redirect handling changes
- DNS or connection logic changes
- Authentication is added
- Multi-tenant support is added
- A new export format is added
- Deployment networking changes
- A security defect is discovered
- A major dependency is introduced
- The application is prepared for external deployment

For every new significant threat:

1. Assign a TM-### identifier.
2. Describe the scenario and impact.
3. Define required controls.
4. Link relevant SR-### requirements.
5. Add verification evidence.
6. Track its status.

## 11. Threat Status Definitions

Use the following statuses:

- **Planned** — Controls have been identified but not implemented.
- **In progress** — Controls are being implemented.
- **Implemented** — Controls exist and relevant automated tests pass, but full
  verification is incomplete.
- **Partially Mitigated** — Material controls and tests exist, but review,
  hosted, deployment, authentication, route-coverage, or other required
  evidence remains incomplete.
- **Mitigated** — Controls exist and relevant tests pass.
- **Accepted** — The residual risk has been consciously accepted.
- **Blocked** — Mitigation cannot proceed due to a known dependency or decision.
- **Deferred** — The threat applies to a later deployment stage.
- **Ongoing** — The threat requires continuous management.

A threat should be marked Mitigated only when:

- Required controls are implemented
- Relevant automated tests pass
- Required manual review is complete
- Known limitations are documented
