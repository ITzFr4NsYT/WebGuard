# WebGuard Auditor — Security Review Record

## SR-005-01 — Phase 5 DNS and Destination Validation

- **Date:** 2026-07-20
- **Scope:** `backend/internal/scanner/dns/`,
  `backend/internal/scanner/validation/destination.go`,
  `backend/internal/scanner/validation/destination_test.go`, and interaction
  with `backend/internal/scanner/validation/ip.go`
- **Requirements and threats:** SR-004, SR-005, TM-001, TM-002
- **Review type:** Separate AI-assisted adversarial review, subsequently
  human-reviewed on 2026-07-20

### Review focus

- Validation of every DNS answer
- Mixed public and blocked DNS responses
- Localhost and alternate address representations
- Timeout and cancellation behavior
- Typed errors and information disclosure
- Candidate pinning and DNS rebinding assumptions
- Preservation of the hostname for future TLS and HTTP handling
- Absence of HTTP or uncontrolled connection behavior

### Result

No critical, high, or medium findings were identified in the Phase 5 scope.
Destination validation fails closed for blocked, malformed, empty, and mixed
answer sets. The production resolver is timeout-bounded, and no HTTP client,
dialer, transport, or public scan API exists.

### Test hardening completed after review

- Added destination-level passthrough coverage for typed timeout, lookup-failure,
  and empty-result DNS errors.
- Added blocked IPv4-mapped DNS-answer coverage.
- Added direct IPv6 loopback literal coverage.
- Retained rejection coverage for shorthand IPv4 forms such as `127.1`.

### Residual assumptions and required Phase 6 evidence

- The future HTTP transport must dial only an address from `Candidates`; it must
  never resolve `Hostname` independently.
- Phase 6 must add a rebinding regression test that proves changing DNS answers
  cannot alter the address used after validation.
- `Hostname` must be used for TLS server-name verification and HTTP Host
  handling while the network connection uses a validated candidate.
- Resolver error causes may contain sensitive dependency details. Only stable
  typed error messages may reach untrusted logs or API responses.
- Resolver implementations are trusted internal dependencies and must be
  correctly constructed. The constructor's interface nil check does not detect
  every typed-nil implementation.
- Subsequent human review of the implemented Phase 5 scope was completed on
  2026-07-20. The AI-assisted review remains separately identified and is not
  represented as the human review.

### Status

Phase 5 AI-assisted and subsequent human review are complete. At this phase
boundary SR-005 still required Phase 6 validated-connection evidence; that
evidence and the later human review are now recorded.

---

## SR-005-02 — Phase 6 Safe Outbound HTTP Client

- **Date:** 2026-07-20
- **Scope:** `backend/internal/scanner/httpclient/`,
  `backend/internal/config/config.go`, `.env.example`, and
  `docker-compose.yml`
- **Requirements and threats:** SR-005, SR-007, SR-008, SR-009, SR-010,
  SR-024, TM-001, TM-002, TM-004, TM-005, TM-006
- **Review type:** Separate AI-assisted security review, subsequently
  human-reviewed on 2026-07-20

### Review focus

- Pinned validated-IP dialing and uncontrolled second DNS resolution
- DNS rebinding and time-of-check/time-of-use behavior
- Candidate ordering, canonical URL enforcement, and port handling
- Environment proxy inheritance
- TLS certificate and hostname verification
- Redirect behavior
- Connection, TLS, response-header, and overall deadlines
- Response-header and response-body limits
- Cancellation, connection cleanup, and error disclosure

### Result

No critical, high, or medium findings were identified. The client uses a fresh
transport for each transaction, copies and revalidates the destination
snapshot, ignores the transport-supplied hostname during dialing, and tries only
the validated candidates in resolver order. The canonical hostname remains the
HTTP Host and TLS server name.

Proxy inheritance is disabled, redirects are returned without being followed,
TLS verification remains enabled with a TLS 1.2 minimum, and no insecure TLS
configuration option exists. Typed errors expose stable categories without raw
URLs, hostnames, IP addresses, certificate details, or dependency messages.

### Hardening completed after review

- Copied candidate addresses before request validation and connection so a
  caller cannot mutate the shared slice after the policy check.
- Re-ran syntax-only target normalisation in the HTTP client and required the
  supplied URL to be its canonical form, preserving URL length, control
  character, credential, IDNA, and port checks at the outbound boundary.
- Added regression tests for candidate-snapshot copying and non-canonical or
  invalid-port URLs.

### Verification evidence

- `TestClientDialsPinnedCandidatesAndPreservesHTTPIdentity`
- `TestClientTriesValidatedCandidatesInOrder`
- `TestValidatedDestinationSnapshotPreventsDNSRebinding`
- `TestClientCopiesCandidatesBeforeDial`
- `TestClientIgnoresProxyEnvironmentAndDoesNotFollowRedirects`
- `TestClientUsesHostnameForTLSVerification`
- `TestClientRejectsUntrustedAndMismatchedTLSCertificates`
- `TestClientEnforcesHeaderAndBodyLimits`
- `TestClientEnforcesTimeoutsAndCancellation`
- `TestClientClosesResponseConnection`
- `TestRequestErrorsDoNotDiscloseInternalDetails`
- Static review found no default resolver, default transport, proxy inheritance,
  insecure TLS, automatic redirect, or shared HTTP-client use in the scanner
  package.

### Residual risks and boundaries

- Phase 6 is single-hop. Phase 7 must parse and completely revalidate every
  redirect before adding redirect following.
- The client remains isolated from the API and target workflow. End-to-end scan
  orchestration and persistence are later phases.
- Wrapped error causes are for trusted internal inspection only and must not be
  logged or returned without sanitisation.
- Subsequent human review of the implemented Phase 6 scope was completed on
  2026-07-20. This does not convert the earlier AI-assisted review into a human
  review.

### Status

Phase 6 AI-assisted and subsequent human security review are complete, with no
medium-or-higher findings. SR-005, SR-008, SR-009, and SR-010 retain
Implemented status because hosted CI evidence is outstanding. At this phase
boundary SR-007 and SR-024 still required Phase 7 redirect limits and later
scan-level concurrency controls; those controls and their later human review
are now recorded.

---

## SR-006-01 — Phases 7–8 Redirect and Scan Pipeline

- **Date:** 2026-07-20
- **Scope:** `backend/internal/scanner/redirects/`,
  `backend/internal/scanner/httpclient/`, `backend/internal/scan/`,
  `backend/internal/api/scans.go`, migration `00002_create_scans.sql`, scanner
  configuration, and `frontend/src/features/scans/`
- **Requirements and threats:** SR-001, SR-005–SR-007, SR-011–SR-019, SR-024,
  TM-002, TM-003, TM-006–TM-010, TM-014
- **Review type:** Separate AI-assisted security review of the complete
  uncommitted outbound-path diff, subsequently human-reviewed on 2026-07-20

### Review focus

- Per-hop URL, DNS, and all-address IP revalidation before connection
- Pinned validated-address dialing and absence of automatic redirects
- Relative redirects, canonical loop detection, five-redirect cap, cross-host
  transitions, and HTTPS downgrade recording
- Scan-wide deadlines, bounded process concurrency, cancellation, panic
  recovery, and partial-scan persistence
- Parameterised SQL, transactional writes, response-data minimisation, header
  redaction, query omission, safe API errors, logs, and frontend output encoding

### Result

No medium, high, or critical issues were found. Redirect destinations are
revalidated before every request, unsafe destinations are blocked before the
HTTP boundary, and the Phase 6 pinned transport remains the only connection
path. Scan records omit bodies and URL query values, redact common
authentication and cookie headers, and persist related transactions and
terminal status atomically.

The review recommended mapping a missing target on scan creation to a specific
404 response and broadening secret-header redaction. Both hardening items were
implemented with regression coverage.

### Verification evidence

- `TestFollowerBlocksUnsafeDestinationsBeforeHTTPCall`
- `TestFollowerAllowsAtMostFiveRedirects`
- `TestFollowerCompletesExactlyFiveRedirects`
- `TestFollowerDetectsNormalisedLoopBeforeRequest`
- `TestFollowerResolvesLocationsAndRecordsTransitionMetadata`
- `TestRedirectErrorsDoNotDiscloseTargetDetails`
- `TestServiceRunPersistsPartialAndSanitisedFailure`
- `TestServiceRunRecoversFollowerPanic`
- `TestServiceRunPersistsCancellationAfterCreation`
- `TestServiceRunHonoursSemaphoreCapacityAndReleasesSlot`
- `TestScanRepositoryIntegration`
- `TestScanErrorsAreMappedAndSanitised`
- Frontend hostile scan-data rendering test

### Residual risks and boundaries

- Authentication, tenant isolation, per-target rate limiting, findings, and
  reporting remain unimplemented. The application remains local-development
  only and must not be exposed on a shared network.
- The concurrency limit is process-local; a distributed deployment requires a
  shared queue and policy.
- HTTPS downgrades are recorded, not blocked. A later rule phase determines
  whether they become findings.
- Hosted CI remains pending. Human review of the Phase 7–8 implementation was
  subsequently completed on 2026-07-20.

### Status

SR-006, SR-007, SR-011–SR-014, SR-016, SR-017, SR-018, SR-019, and SR-024 have
implementation evidence and completed human review for the Phase 7–8 scope.
They remain Implemented rather than Verified where hosted or other verification
is outstanding. TM-003 has implementation, test, and human-review evidence.

---

## SR-026-01 — Phase 9 Rules Engine Foundation

- **Date:** 2026-07-20
- **Scope:** `backend/internal/findings/`, `backend/internal/rules/`,
  `backend/internal/scan/`, `backend/cmd/api/main.go`, and migration
  `00003_create_findings.sql`
- **Requirements and threats:** SR-002, SR-011, SR-013, SR-014, SR-016–SR-019,
  SR-025–SR-028, TM-006–TM-010, TM-014, TM-016
- **Review type:** AI-assisted Phase 9 security review record, subsequently
  human-reviewed on 2026-07-20. Phase 10's earlier transition was not itself
  review evidence; the later human review is recorded separately.

### Review focus

- Deterministic rule registration, execution order, and finding sequence
- Stable rule identifiers and preserved rule versions
- Required, bounded, control-character-stripped, query-free finding content
- Evidence and reference limits and sensitive-value redaction
- Rule isolation, panic/error handling, and non-mutation of scanner input
- Parameterised finding writes, immutable historical rows, and atomic
  transaction/finding/terminal-scan completion
- Secure production behavior before real rules are introduced

### Result

Phase 9 implements a deterministic versioned rules engine and finding model.
Rules execute from an ordered registry against cloned scan inputs. Every finding
requires evidence, explanation, impact, remediation, and references; values are
bounded and secret-like evidence is redacted before persistence. Migration 3
adds constrained finding rows and rejects updates to historical findings.

The scan repository writes HTTP transactions, findings, and the terminal scan
state in one database transaction. Integration coverage confirms that a finding
failure rolls all three back. Rule failures are mapped to a stable scan failure
without returning the rule's raw error.

The production registry is intentionally empty. No security-header or transport
rule, findings API, findings frontend, report, scoring behavior, or
`SR-022` report control is implemented in Phase 9.

### Verification evidence

- `TestNewSanitisesBoundedFinding`
- `TestNewRejectsMalformedOrAbsentFields`
- `TestNewEnforcesLimits`
- `TestRegistryRejectsInvalidAndDuplicateMetadata`
- `TestExecutorIsDeterministicAndRequiresEvidence`
- `TestExecutorHandlesEmptyRegistryAndRuleFailures`
- Scan-service rule execution, failure, and atomic completion tests
- `TestScanRepositoryIntegration` against PostgreSQL with migration 3,
  including immutable rows, constrained values, and atomic rollback
- `gofmt -l .`, `go test ./...`, `go vet ./...`, API and migrate builds,
  `go mod verify`, and `govulncheck`: passed; no vulnerabilities reported
- Frontend format, lint, type-check, 8 tests, build, and `npm audit`: passed;
  0 vulnerabilities
- `docker compose config --quiet` and all Compose image builds: passed
- IDE lint diagnostics: none

### Residual risks and boundaries

- Human review of the implemented Phase 9 scope was subsequently completed on
  2026-07-20; this AI-assisted record is not represented as that human review.
- Hosted CI has not run.
- Gitleaks was unavailable and was not run for Phase 9. A hosted-CI or manual
  secret scan remains required.
- The immutable trigger blocks updates but deletion still follows scan/target
  lifecycle cascades; this is retention behavior, not append-only archival.
- The Phase 9 production empty registry intentionally created no findings. The
  historical Phase 10 transition occurred under explicit user override before
  the later human review was recorded.

### Status

Phase 9 implementation, automated verification, and subsequent human review are
complete. The linked requirements and threats retain their documented statuses
where hosted CI, product-scope, or other evidence gaps remain. No commit was
created.

---

## SR-026-02 — Phase 10 Production Rules and Findings Display

- **Date:** 2026-07-20
- **Baseline commit:** `d572a6f`
- **Scope:** `backend/internal/rules/production.go`,
  `backend/internal/rules/production_test.go`, `backend/internal/scan/`,
  `backend/internal/api/scans.go`, `backend/internal/api/router.go`,
  `frontend/src/api/client.ts`, and `frontend/src/features/scans/`
- **Requirements and threats:** SR-002, SR-011–SR-019, SR-025–SR-028,
  TM-005–TM-010, TM-014–TM-016
- **Review type:** AI-assisted Phase 10 implementation record, subsequently
  human-reviewed on 2026-07-20

### Review focus

- Deterministic registration of ten bounded, defensive production rules
- HTTPS enforcement and redirect downgrade interpretation
- HSTS presence, syntax, and max-age parsing
- X-Content-Type-Options, Referrer-Policy, and X-Frame-Options interpretation
- Server and X-Powered-By disclosure evidence and redaction
- Use of the final transaction for response-header rules
- Parameterised retrieval and deterministic ordering of persisted findings
- Sanitised findings API errors and inert frontend rendering of hostile markup

### Result

Phase 10 registers ten production rules: HTTPS enforcement/downgrade, HSTS
presence/syntax/max-age, X-Content-Type-Options, Referrer-Policy,
X-Frame-Options, Server, and X-Powered-By. Findings continue through the Phase 9
validation/redaction boundary and atomic persistence path.

A dedicated AI-assisted security review of the complete uncommitted Phase 10
diff found no medium, high, or critical security defects. It confirmed passive
rule behavior, parameterised SQL, bounded/redacted evidence, sanitised API
errors, and inert React text rendering. Human review was subsequently completed
and recorded separately on 2026-07-20.

`GET /api/v1/scans/{scanId}/findings` returns persisted findings, and the
frontend retrieves and displays their severity, confidence, rule identity,
evidence, explanation, impact, remediation, and references. API and React tests
cover hostile script- and image-like values; React renders those values inertly.

### Verification evidence

- `TestProductionRulesAreDeterministicAndValid`
- `TestProductionTransportRules`
- `TestHSTSProductionRules`
- `TestFinalResponseHeaderRules`
- `TestHeaderRulesUseOnlyFinalTransactionAndBoundMalformedInput`
- `TestScanListGetTransactionsAndFindings`
- `TestScanRepositoryIntegration` production-rule finding persistence coverage
- Frontend scan integration test with hostile finding markup rendered inertly
- Frontend findings loading, empty, and error-state tests
- `gofmt -l .`, `go mod verify`, `go vet ./...`, and
  `WEBGUARD_TEST_DATABASE_URL` `go test -p 1 ./... -count=1`: passed
- API and migrate builds: passed
- Frontend format, lint, type-check, 9 tests, build, and `npm audit`: passed;
  audit reported 0 vulnerabilities
- `docker compose config` and Compose image builds: passed
- Gitleaks: passed with no leaks

### Residual risks and boundaries

- Human review of the implemented Phase 10 scope was subsequently completed on
  2026-07-20. Automated and AI-assisted evidence remains distinct from that
  manual review.
- Rule findings are configuration signals, not proof of exploitability or a
  complete assessment. Header semantics can require deployment context and may
  produce false positives or false negatives.
- HSTS is evaluated only for HTTPS final responses. Header rules use the final
  bounded transaction and do not execute browser behavior or inspect page
  content.
- Server and X-Powered-By findings report disclosure only; they do not infer
  vulnerability from a product or version string.
- Reports, exports, scoring, authentication, tenant isolation, rate limiting,
  and SR-022 report generation remain unimplemented.
- Hosted CI has not run.
- `govulncheck` is not a Phase 10 pass. Its latest baseline attempt was blocked
  by Windows sandbox `Access denied`, so vulnerability-analysis evidence
  remains incomplete for this phase.
- The generic phase-transition rule remains: future security-sensitive work
  should receive human review before the next phase. Phase 11's earlier
  transition was not review evidence; the later review is recorded separately.

### Status

Phase 10 implementation, recorded automated validation, and subsequent human
review are complete. Relevant controls remain Implemented or Ongoing, not
automatically Verified, and relevant threats remain Implemented or Ongoing, not
automatically Mitigated, because of the documented validation and product-scope
gaps.

---

## SR-026-03 — Phase 11 Content Security Policy Analysis

- **Date:** 2026-07-20
- **Baseline commit:** `786e543`
- **Scope:** `backend/internal/csp/`, `backend/internal/rules/csp.go`,
  `backend/internal/rules/csp_test.go`, and production rule registration
- **Requirements and threats:** SR-002, SR-011, SR-013, SR-014, SR-016,
  SR-019, SR-025–SR-028, TM-006–TM-009, TM-015–TM-016
- **Review type:** Dedicated AI security review, subsequently human-reviewed on
  2026-07-20

### Review focus

- Deterministic bounded parsing of multiple enforced and report-only CSP fields
- Browser-compatible first-directive-wins handling with duplicate diagnostics
- Presence, missing-directive, risky-source, duplicate, and syntax rules
- Fail-safe behavior for malformed and adversarial remote policy text
- Finding and diagnostic caps and nonce/hash/query/secret evidence redaction
- Defence-in-depth wording without claims that CSP findings prove XSS

### Result

Phase 11 adds 13 registered CSP rules: missing enforcement; report-only without
enforcement; missing `default-src`, `object-src`, `base-uri`, or
`frame-ancestors`; unsafe inline execution; unsafe dynamic evaluation;
wildcards; plain HTTP sources; broad scheme sources; duplicate directives; and
invalid or suspicious syntax.

Each enforced and report-only header field is parsed as a separate policy.
Duplicate directives retain the first occurrence as effective and produce a
diagnostic for the ignored occurrence. Parser work is bounded to 16 headers per
type, 8192 bytes per header, 32768 total bytes, 128 directives per policy, 256
tokens per directive, 1024 bytes per token, and 128 diagnostics. Each CSP rule
emits at most 64 findings.

Nonce and hash source values, URL query strings and fragments, credentials, and
secret-like evidence are removed or redacted before finding construction. Rule
text describes CSP as defence in depth and does not state that a weak or absent
policy proves XSS, script injection, or exploitability.

The dedicated AI security review found no medium, high, or critical issues.
Human review was subsequently completed and recorded separately on 2026-07-20.

### Verification evidence

- `backend/internal/csp` parser tests for multiple header types, deterministic
  diagnostics, first-duplicate-wins semantics, limits, and adversarial input
- CSP production-rule tests for all 13 rule IDs, enforced/report-only behavior,
  source matching, syntax diagnostics, bounds, cancellation, determinism, and
  evidence redaction
- `gofmt -l .`, `go mod verify`, `go vet ./...`, and
  `WEBGUARD_TEST_DATABASE_URL` `go test -p 1 ./... -count=1`: passed
- API and migrate builds: passed
- Frontend format, lint, type-check, 9 tests, build, and `npm audit`: passed;
  audit reported 0 vulnerabilities
- `docker compose config` and Compose image builds: passed
- Gitleaks: passed with no leaks
- IDE lint diagnostics: none

### Residual risks and boundaries

- CSP is a browser defence-in-depth control. These passive configuration
  findings neither execute browser behavior nor prove an exploitable XSS flaw.
- Deployment context can make a source expression intentional; false positives
  and false negatives remain possible and findings require human
  interpretation.
- Human review was completed on 2026-07-20. Hosted CI remains pending.
- `govulncheck` was not rerun successfully for Phase 11 and remains blocked
  from the baseline Windows sandbox attempt; it is not counted as a pass.
- At the Phase 11 boundary, Phase 12 was next in the plan but not assigned. The
  later SR-026-04 record supersedes that historical transition state.

### Status

Phase 11 implementation, recorded local validation, and human review are
complete. Relevant requirements remain Implemented or Ongoing, not
automatically Verified, and relevant threats remain Implemented or Ongoing, not
automatically Mitigated, because hosted CI, vulnerability-analysis,
product-scope, deployment, and other documented evidence gaps remain.

---

## SR-026-04 — Phase 12 Cookie Security Analysis

- **Date:** 2026-07-20
- **Scope:** `backend/internal/cookie/`,
  `backend/internal/scanner/redirects/`, `backend/internal/scan/`,
  `backend/internal/rules/cookie.go`, cookie-related API/repository tests, and
  `frontend/src/features/scans/ScanResults.test.tsx`
- **Requirements and threats:** SR-014, SR-019, TM-009
- **Review type:** Phase 12 implementation and evidence checkpoint, superseded
  for tooling status by the final Phase 12–13 verification below; no separate
  Phase 12 human-review completion is claimed

### Review focus

- Value-free parsing of hostile `Set-Cookie` fields under explicit bounds
- Observation of every redirect and final response hop
- Redaction of raw `Set-Cookie` before transaction persistence
- In-memory-only cookie observations and findings-only persistence
- Ten deterministic cookie rules with bounded, minimised evidence
- API and generic findings UI behavior without cookie-value disclosure

### Result

Phase 12 adds a parser capped at 64 observations, 8192 bytes per header, 256
characters per cookie name, 1024 per retained attribute, and 16
duplicate/conflict notices. It retains only names, minimised source URLs,
relevant attributes, expiry metadata, and bounded diagnostics; cookie values
and unrecognised attribute values are discarded.

Ten rules cover missing Secure, HttpOnly, and SameSite; SameSite=None without
Secure; broad Domain and root Path scope; __Secure- and __Host- prefix
violations; conflicting same-name scopes; and long-lived sensitive-looking
cookies. Each rule emits at most 64 deterministic findings. Name-based lifetime
classification uses medium confidence and does not assert that every matching
cookie is an authentication credential.

The redirect follower parses cookies before replacing `Set-Cookie` with
`[REDACTED]`. Deep-cloned observations are supplied to rule evaluation for all
hops but are absent from the persisted outcome. Only validated, value-free
findings use the existing atomic findings persistence, findings API, and generic
frontend component.

### Verification evidence

- Cookie parser tests cover retained metadata, sentinel-value exclusion,
  malformed/duplicate/conflicting attributes, bounds, dates, and deep cloning.
- Cookie rule tests cover all ten rule IDs, deterministic capped output,
  malformed observations, conflicting scope, and value-free evidence.
- Redirect and scan-service tests cover extraction before redaction, every-hop
  transfer, clone isolation, redacted transaction persistence, and
  findings-only persistence.
- Findings-model and API tests prove sentinel cookie values are redacted before
  output.
- `TestScanRepositoryIntegration` contains cookie-finding persistence checks
  but is conditional on `WEBGUARD_TEST_DATABASE_URL`; when the variable is
  absent it is skipped, so no new PostgreSQL-backed pass is claimed here.
- Generic `ScanResults` findings test covers cookie category and redacted
  evidence without exposing a sentinel cookie value.
- The initial checkpoint reported backend `go test ./...` and frontend Vitest
  10/10. Final Phase 12–13 verification subsequently passed the complete local
  check set recorded in SR-026-05, including `govulncheck`.

### Residual risks and boundaries

- Hosted CI was not run.
- The earlier blocked `govulncheck` status was superseded by the successful
  final run recorded in SR-026-05.
- Passive cookie findings require deployment context and can produce false
  positives or negatives. The scanner does not execute browser cookie behavior.
- Reports remain unimplemented.
- No commit was created.

### Status

Phase 12 implementation is complete. Its earlier tooling block is superseded by
SR-026-05, but SR-014 and SR-019 remain Implemented rather than automatically
Verified, and TM-009 is not promoted to Mitigated, because human review, hosted,
conditional database, deployment, and product-scope evidence remains
incomplete. The user explicitly authorised the same-session transition to Phase
13; the completed Phase 13 scope is recorded separately below.

---

## SR-026-05 — Phase 13 Controlled CORS Analysis

- **Date:** 2026-07-20
- **Scope:** `backend/internal/scanner/httpclient/`,
  `backend/internal/scanner/cors/`, `backend/internal/scan/service.go`,
  `backend/internal/rules/cors.go`, production registration, and related tests
- **Requirements and threats:** SR-002, SR-005–SR-009, SR-011, SR-013,
  SR-019, SR-024–SR-028, TM-001–TM-009, TM-015–TM-016
- **Review type:** Separate AI-assisted Phase 13 security review and final
  implementation-evidence record; no separate human-review completion or
  hosted-CI result is claimed

### Review focus

- Exactly two credential-free final-URL requests: attacker-origin `GET` and a
  fixed `OPTIONS` preflight for method `GET` and header `Content-Type`
- Fresh URL/DNS/IP destination validation before each request, pinned dialing,
  TLS verification, disabled proxy inheritance, and no redirect following
- No credentials, `Origin: null`, state-changing request, persistence, or
  expansion of baseline redirect transactions
- Bounded, sanitised, relevant-only response metadata and cloned rule context
- Seven contextual rules, route and authentication limitations, public
  wildcard behavior, deterministic output, and non-critical severity bounds

### Result

Phase 13 issues only the two documented requests against the successful
baseline scan's final canonical URL. Each request receives a fresh destination
validation snapshot and uses the existing strict pinned client with all
timeouts, response limits, TLS checks, proxy isolation, and automatic redirect
blocking intact. The requests contain no cookies, authorization, or proxy
credentials.

The prober retains at most two responses and only status plus up to eight
values of 512 bytes for each relevant CORS/content-type header. It discards
bodies, `Set-Cookie`, authorization, arbitrary headers, and raw dependency
errors. Probe observations are cloned into rule evaluation and never added to
the persisted scan outcome or `http_transactions`.

Seven rules cover wildcard origin, attacker-origin reflection, credentials,
missing `Vary: Origin`, broad methods, broad headers, and inconsistent
preflight behavior. Findings identify the exact probe and explain that results
are unauthenticated and route-specific. Wildcard alone is informational; no
CORS rule has or emits Critical severity. No critical, high, or medium security
defect was identified in this review.

### Verification evidence

- HTTP-client options tests preserve the GET/HEAD/OPTIONS and controlled-header
  allowlists, credential exclusion, pinned destination, limits, and no redirect
  behavior.
- `TestProbeIssuesExactlyTwoCredentialFreeRequests` proves the request budget,
  exact headers, final URL, and validation-before-each-request sequence.
- Prober tests cover bounded relevant metadata, secret/body exclusion,
  partial/unavailable results, panic recovery, cancellation, and clone safety.
- Scan-service tests prove final-URL orchestration, rule-only cloned transfer,
  no persistence, optional probe failure, baseline-failure skip, and
  cancellation.
- CORS rule tests cover intentional public wildcard, credentialed reflection,
  wildcard-plus-credentials browser rejection, missing `Vary`, inconsistent
  preflight, missing observations, hostile values, determinism, cancellation,
  and no Critical severity.
- `ProductionRules()` contains 40 deterministic rules, including all seven
  CORS rules.
- Final local checks passed: `go test ./...`, `go vet ./...`, clean
  `gofmt -l .`, `go mod verify`, API and migrate builds, frontend
  Prettier/ESLint/typecheck/Vitest 10/10/build, `npm audit` with 0
  vulnerabilities, Compose config/build, `govulncheck` with no
  vulnerabilities, IDE lints, and `git diff --check` aside from LF/CRLF
  warnings.
- The local Gitleaks executable was unavailable; Docker Gitleaks scanned six
  commits and found no leaks.

### Residual risks and boundaries

- The probes are credential-free and unauthenticated. They do not establish
  access to authenticated or sensitive data.
- Results apply only to the final route and fixed origin/method/header
  combination; CORS may differ by route, origin, method, and authentication
  state.
- A wildcard can intentionally expose public non-credentialed content and is
  not, by itself, a critical vulnerability.
- `WEBGUARD_TEST_DATABASE_URL` was not configured, so conditional PostgreSQL
  integration tests skipped. Hosted CI was not run.
- No commit was created.

### Status

Phase 13 and Milestone 5 are complete. The same-session transition was
explicitly authorised by the user after the Phase 12 checkpoint. SR-002 and
other linked requirements remain Implemented rather than Verified where human
review, hosted, deployment, or broader product evidence remains outstanding.
Relevant threats remain Implemented or Partially Mitigated, not Mitigated.
Phase 14 is next but not assigned.

---

## SR-026-06 — Duplicate finding persistence correction

**Date:** 2026-07-20
**Review type:** AI-assisted corrective review
**Scope:** Migration 4 and the same-rule, same-title finding persistence path

### Finding

The Phase 9 uniqueness constraint treated rule, version, affected URL, and
title as a result identity. Phase 12 legitimately emits one finding per cookie
observation, so multiple cookies with the same weakness collided. Atomic
completion rolled back correctly, but the pre-existing scan row remained
`running`.

### Resolution and evidence

- Migration `00004_allow_multiple_rule_findings.sql` removes only the
  over-restrictive result constraint.
- `(scan_id, sequence)` remains unique, preserving deterministic per-scan
  identity and duplicate-sequence rejection.
- A PostgreSQL-backed regression test persists two distinct same-titled
  `cookie.broad_domain` findings.
- Migrations 1–4, the full backend suite, Compose startup, and an authorised
  end-to-end scan passed.
- Two stale running rows were deleted only after explicit user authorisation.

### Residual note

Unexpected persistence failures can still leave a scan row running because scan
creation precedes atomic completion. A future lifecycle-hardening phase should
consider a separate recovery transition for abandoned scans. This correction
does not begin Phase 14 or alter the outbound scanning policy.

---

## SR-026-07 — Phase 14 TLS Certificate Analysis

- **Date:** 2026-07-28
- **Scope:** `backend/internal/certificate/`,
  `backend/internal/scanner/httpclient/`,
  `backend/internal/scanner/redirects/`, `backend/internal/scan/`,
  `backend/internal/rules/tls.go`, migration 5, and related tests
- **Requirements and threats:** SR-007, SR-009, SR-011, SR-013, SR-017–SR-019,
  SR-024–SR-028, TM-005–TM-009, TM-014–TM-016
- **Review type:** AI-assisted Phase 14 security review; no human-review,
  hosted-CI, Docker-image, Gitleaks, or PostgreSQL execution claim

### Review focus

- Preservation of standard TLS chain and hostname verification
- No independent handshake, probe, retry, proxy path, or second DNS resolution
- Safe extraction from successful connection state and typed verification
  failures without exposing raw errors or DER
- Per-scan, per-field, DNS-name, evidence, and database bounds
- Failed-handshake propagation, cancellation, cloning, deterministic time
  comparisons, and atomic persistence
- Rule overlap, severity, weak-algorithm scope, and avoidance of a complete TLS
  assessment claim

### Result

No critical, high, or medium security defect was identified in the implemented
Phase 14 scope. The existing pinned transport retains `MinVersion` TLS 1.2,
the preserved hostname, system/custom trusted roots, proxy isolation,
timeouts, and normal Go verification. No `InsecureSkipVerify`,
`VerifyPeerCertificate`, `VerifyConnection`, alternate TLS client, or
production bypass was added.

Observations come only from `http.Response.TLS` after a verified handshake or
from certificate objects attached to typed TLS/X.509 failures. A connection
failure without a certificate produces no observation. Only leaf metadata and
a stable category are retained; raw errors, DER, chains, OCSP responses, SCTs,
and URL queries are excluded. At most six observations follow the existing
five-redirect limit.

Migration 5 constrains URLs, sequences, validity order, JSON shape, field
lengths, algorithms, key sizes, verification states, and error categories, and
rejects historical updates. Scan completion inserts observations in the same
transaction as HTTP transactions, findings, and terminal state.

The seven TLS rules are deterministic and evidence-based. Self-signed
certificates do not also emit the generic untrusted-chain finding. The weak
cryptography rule is limited to MD2/MD5/SHA-1 certificate signatures and RSA
keys below 2048 bits. The implementation does not claim cipher-suite,
revocation, CT, path-building, or exhaustive cryptographic assessment.

### Verification evidence

- Runtime-generated certificate model tests cover sanitisation, limits,
  algorithms, DNS names, self-signing, stable categories, and clone isolation.
- HTTP-client tests prove verified success, untrusted and hostname-mismatched
  failure evidence, and absence of a certificate observation for a plain
  connection failure.
- Redirect tests retain ordered observations for successful and failed
  attempts without aliasing the client result.
- Rule tests cover every rule, exact 30-day boundaries, overlapping
  trust/self-signing behavior, weak metadata, caps, determinism, and
  cancellation.
- Service and repository tests cover failed-scan propagation, cloned context,
  parameterised persistence/retrieval, constraints, immutability, and atomic
  rollback. Repository tests remain conditional and were not executed locally.
- Full local Go tests, formatting, module verification, vet, and command builds
  passed; `govulncheck` reported no vulnerabilities.
- Frontend format/lint/type-check/10 tests/build passed. The initial audit found
  transitive `brace-expansion` 5.0.7; the lockfile update to 5.0.8 reduced the
  final audit to zero vulnerabilities.
- Compose configuration passed. Docker Desktop was not running, so migration 5,
  image builds, Docker Gitleaks, and PostgreSQL integration were not run.

### Residual risks and boundaries

- Operating-system trust stores and network behavior can differ across
  environments.
- A failed TLS handshake may not expose a parseable leaf certificate; the scan
  retains only its existing sanitised failure when no safe metadata exists.
- Expiry uses the scanner clock; incorrect system time can affect validity
  findings.
- DNS-name and distinguished-name presentation is bounded metadata, not a
  substitute for complete RFC 5280 path analysis.
- Revocation, OCSP validation, certificate transparency, cipher suites,
  protocol negotiation reporting, and intermediate-chain analysis are outside
  Phase 14.
- Human review, hosted CI, Docker/Gitleaks, and PostgreSQL-backed migration 5
  evidence remain incomplete.

### Status

Phase 14 is complete at the locally verified implementation boundary. Linked
requirements remain Implemented or Ongoing rather than automatically Verified,
and threats are not promoted to Mitigated. Phase 15 is next but not assigned.

---

## SR-026-08 — Phase 15 Scoring and Results Interface

- **Date:** 2026-07-28
- **Baseline commit:** `f5019ed`
- **Scope:** `backend/internal/scoring/`, migration 6,
  `backend/internal/scan/`, Phase 15 scan API resources, and
  `frontend/src/features/scans/`
- **Requirements and threats:** SR-011–SR-014, SR-017–SR-019, SR-025–SR-028,
  TM-006–TM-010, TM-014–TM-016
- **Review type:** AI-assisted Phase 15 implementation and evidence review; no
  human-review, hosted-CI, or Phase 15 image-build claim

### Review focus

- Versioned, deterministic 100-point scoring with the six planned categories
- Transparent severity deductions, clamping, and explicit root-issue
  deduplication
- Normalised immutable snapshots and atomic scan completion
- Value-free bounded cookie observations and historical score unavailability
- Sanitised score, cookie, and certificate API resources
- Inert rendering, filtering, detail selection, accessibility states, and
  explicit scope limitations

### Result

No critical, high, or medium security defect was identified in the reviewed
Phase 15 scope. Model version 1 starts at 100, deducts 25/15/8/3/0 for
Critical/High/Medium/Low/Informational root issues, clamps every score to
0–100, and always returns the six planned categories. Explicit mappings combine
overlapping HSTS, transport, framing, CORS, and cookie root issues so one root
issue is deducted once while preserving the contributing rule IDs and affected
URLs.

Migration 6 separates score snapshots, category scores, deductions, rule IDs,
affected URLs, and value-free cookie observations into constrained tables.
Update and direct-delete triggers preserve historical snapshots while retaining
the existing target/scan cascade lifecycle. Transactions, findings, TLS
observations, cookie observations, scoring data, and terminal scan state share
one completion transaction. Pre-Phase 15 scans are not silently rescored and
return an explicit unavailable result.

The score, cookie, and certificate endpoints use UUID validation and the
existing sanitised error envelope. Cookie responses have no value field.
React renders score evidence, finding content, redirect/header values, cookie
names/attributes, and certificate fields as text; no unsafe HTML insertion was
introduced. The interface states that scores describe observed configuration
posture, not total website security.

### Verification evidence

- Scoring tests cover model version, severity deductions, root deduplication,
  category mappings/order, determinism, and 0–100 clamping.
- Service, repository, and API tests cover score creation, value-free cookies,
  historical unavailability, immutability, sanitised hostile data, and atomic
  rollback.
- Full Go tests, vet, and formatting passed.
- PostgreSQL migrations through 6 and sequential target/scan repository
  integration suites passed.
- Frontend format, lint, typecheck, 15/15 tests, and build passed. Coverage
  includes filters, finding details, keyboard use, empty/error/unavailable
  states, hostile markup, and cookie-value exclusion.
- Baseline `govulncheck` and current `npm audit` reported zero vulnerabilities.

### Residual risks and evidence boundaries

- Scoring is a transparent prioritisation aid, not a complete security
  measurement; finding quality and deployment context affect the result.
- A score snapshot is immutable under its recorded model version. Historical
  scans without a snapshot remain unavailable rather than being recomputed.
- The historic Phase 14 session lacked migration 5/PostgreSQL execution. This
  later session supplied that evidence and committed the Phase 12–14 baseline
  as `f5019ed`.
- Docker images were built for `f5019ed` before Phase 15. No Phase 15 image
  build is claimed.
- Hosted CI, human security review, and final combined Phase 15 checks remain
  incomplete. The application remains loopback-only.

### Status and transition

Phase 15 is complete at the local implementation boundary. Linked controls
remain Implemented rather than Verified, and TM-007 remains Partially
Mitigated. The user explicitly overrides the normal new-session rule and
assigns Phase 16 next in this same session after a separate verified Phase 15
commit. This record is not that commit and is not human-review evidence.

---

## SR-026-09 — Phase 16 Scan History and Comparison

- **Date:** 2026-07-28
- **Baseline commit:** `22b04aa`
- **Scope:** `backend/internal/compare/`, comparison API routing/handling, typed
  frontend comparison support, and `frontend/src/features/scans/`
- **Requirements and threats:** SR-011–SR-019, SR-025–SR-028, TM-007–TM-010,
  TM-014–TM-016
- **Review type:** Dedicated AI security review and local implementation
  evidence record; no human-review or hosted-CI claim

### Review focus

- Read-only use of persisted historical records and absence of scan mutation
- Valid UUIDs, distinct scans, same-target enforcement, and completed status
- Deterministic new/resolved/changed/unchanged finding matching
- Stable rule-family identity, rule-version visibility, duplicate-instance
  fallback, and false-match resistance
- Persisted-only score, header, value-free cookie, redirect, and certificate
  differences
- Explicit old-snapshot unavailability and zero-cookie availability semantics
- `Set-Cookie` defence in depth, bounded API output, sanitised errors, and inert
  rendering of hostile historical values

### Result

No medium, high, or critical security defect was identified in the reviewed
Phase 16 scope. `backend/internal/compare` depends only on repository read
methods. The real PostgreSQL integration snapshots both scans before and after
comparison and confirms that no persisted state changes.

`GET /api/v1/scans/compare?base={scanId}&current={scanId}` rejects malformed or
nil identifiers, identical scans, scans from different targets, incomplete
scans, and missing scans with stable sanitised errors. Findings are matched by
rule ID and affected URL plus bounded rule-family-specific identity evidence.
Rule version is deliberately excluded from identity and included in change
detection, so historical rule upgrades are shown as changed. Conservative
sequence fallback and deterministic canonical sorting reduce unrelated
multi-instance matches; focused tests cover false-match cases.

Only persisted score snapshots, bounded response headers, value-free cookie
observations, ordered redirect transactions, and certificate observations are
compared. Historical scans without migration 6 score snapshots return score
and cookie comparison as explicitly unavailable rather than being rescored.
Cookie availability is deliberately inferred from score-snapshot presence
because migration 6 creates score and cookie snapshots atomically; a
snapshot-era scan with zero cookie rows is therefore available and empty.
Header comparison rewrites any persisted `Set-Cookie` values to `[REDACTED]`.

The frontend offers timestamped score-aware history for the selected target and
requires two distinct scans. It displays score movement, all four finding
classifications, both historical rule versions, and header/cookie/redirect/TLS
changes. React renders all historical strings as text, with explicit
unavailable, empty, loading, and error states.

### Verification evidence

- Clean `gofmt`, `go mod verify`, `go vet ./...`, uncached full Go tests, and
  API/migrate builds passed.
- Migrations through 6 and PostgreSQL target/scan integration passed.
- `TestComparisonRepositoryIntegration` passed against real PostgreSQL,
  covering every persisted dimension, rule-version change, history
  non-mutation, and cross-target rejection.
- Comparison unit/API tests cover validation, deterministic classification and
  ordering, false-match resistance, unavailable old snapshots, header
  redaction, and stable camel-case output.
- Frontend format, lint, typecheck, Vitest 20/20, build, and audit passed; audit
  reported zero vulnerabilities.
- Frontend tests cover same-target distinct-scan selection, timestamp/score
  history, all classifications, both rule versions, unavailable snapshots, and
  inert hostile strings.
- `govulncheck` reported no vulnerabilities.
- Docker Compose configuration and backend, frontend, and migrate image builds
  passed.
- Docker Gitleaks 8.28.0 `--no-git --redact` found no leaks.
- IDE diagnostics were clean.
- Dedicated AI security review found no medium, high, or critical defect.

### Residual risks and boundaries

- Hosted CI and human security review remain incomplete.
- Finding identity is intentionally rule-family-specific. New multi-instance
  rule families may require an explicit stable identity mapping.
- Empty cookie snapshots use score-snapshot presence as their availability
  marker under migration 6's atomic persistence invariant.
- Historical comparisons are configuration differences, not proof that a
  target became exploitable or secure.
- Authentication, tenant isolation, rate limiting, exports, and reporting
  remain unimplemented; deployment remains loopback-only.

### Status and transition

Phase 16 and Milestone 7 are complete at the local implementation boundary.
Linked controls remain Implemented rather than Verified, and TM-007 remains
Partially Mitigated. Phase 17 — Export and Reporting is next in the plan but is
not assigned. Work stops at this boundary. This record does not claim a Phase
16 commit or human review.

---

## Security Review SR-026-10 — Phase 17 Export and Reporting

**Date:** 2026-07-28
**Reviewer:** AI-assisted implementation review; subsequent human review
completed 2026-07-28
**Scope:** `backend/internal/reports`, export API routes and response headers,
and frontend export actions

### Result

No critical, high, or medium defect was identified in the reviewed Phase 17
scope. Exports are limited to completed persisted scans. The shared report
model omits internal scan error fields and complete cookie values, defensively
redacts sensitive response headers, and preserves bounded structured finding
evidence.

CSV output uses the standard encoder and prefixes cells whose first
non-whitespace character is `=`, `+`, `-`, or `@`. Printable HTML is generated
with `html/template`; target-controlled strings are encoded, scripts are not
included, and the response applies `nosniff` plus a restrictive CSP. API errors
use the existing stable generic envelope.

### Verification evidence and boundaries

- Focused report and API tests passed for JSON evidence/redaction, CSV formula
  neutralisation, HTML injection encoding, response headers, incomplete scans,
  and sanitised internal errors.
- Focused frontend tests passed for encoded download URLs, print mode, and
  completed-scan gating; typecheck and IDE diagnostics passed.
- Manual spreadsheet inspection and subsequent human security review were
  confirmed complete on 2026-07-28. The live Phase 18 flow later supplied a
  real PostgreSQL export integration. Hosted CI remains pending.
- Authentication and export object-level access checks remain deferred to
  Phase 19; deployment remains loopback-only.

---

## Security Review SR-026-11 — Phase 18 Demonstration Target

**Date:** 2026-07-28
**Reviewer:** AI-assisted implementation review; subsequent human review
completed 2026-07-28
**Scope:** demo-target runtime TLS/profile service, Compose isolation, demo
configuration, destination validation, custom CA trust, and live demo flow

### Result

No critical, high, or medium defect was identified in the reviewed Phase 18
scope. The normal scanner policy remains public-target-only by default. Private
demo candidates require two independently enforced conditions: an exact,
normalised configured hostname in the destination validator and the same exact
hostname in the strict HTTP client. Only private and unique-local DNS
candidates receive the exception; loopback, metadata, IP literals, unrelated
hosts, malformed configuration, and off-host redirects remain blocked.

The demo TLS connection retains hostname and chain verification against a
runtime-generated local CA. The private CA/server keys remain in demo process
memory; only the public CA certificate enters a Compose volume. The target runs
as non-root with dropped capabilities, a read-only root filesystem, loopback
host bindings, and no real secrets.

### Verification evidence and boundaries

- Focused tests passed for exact-host/private acceptance, other-private and
  metadata denial, paired fail-closed configuration, custom-root validation,
  TLS hostname verification, generated certificate verification, profile
  contracts, redirect behavior, CORS behavior, and comparison switching.
- The gated live Compose test completed weak and secure scans of one target,
  observed score/finding improvement, compared resolved findings, and
  generated an export.
- Full local Go/frontend/demo, PostgreSQL, vulnerability, Compose image/health,
  secret, diff, and IDE checks passed.
- Enabling demo settings outside the isolated local environment remains an
  explicit deployment risk. Subsequent human review was confirmed complete on
  2026-07-28; hosted CI remains pending and the application remains
  loopback-only.

---

## Security Review SR-026-12 — Phase 19 Identity and Access Control

**Date:** 2026-07-28
**Reviewer:** Read-only AI-assisted adversarial review; no human review claimed
**Scope:** Local authentication, sessions/CSRF, bootstrap and administration,
migration 7 ownership adoption, audit events, target/scan/compare/export
authorisation, and authenticated frontend flows

### Result

No critical, high, or medium issue was identified in the reviewed Phase 19
scope. Passwords use Argon2id. Session and CSRF credentials are opaque and only
their hashes are stored; CSRF state rotates. The HttpOnly session cookie
defaults to `Secure` and `SameSite=Strict`. Admin/member RBAC and repository-
level organisation/user predicates protect targets, scans, comparisons, and
exports, and ownership for new records is derived from the authenticated server
session rather than client input.

Migration 7 introduces organisations, users, sessions, audit events, and
ownership constraints while adopting legacy records under deterministic legacy
identities. The bootstrap administrator and user/session operations create
audit evidence. The frontend provides login and same-organisation admin user
management.

### Verification evidence

- Auth unit and configuration tests passed.
- Target and scan tenant PostgreSQL integration tests passed.
- `TestPhase19AuthenticatedRouterPostgresOwnership` passed against real HTTP
  and PostgreSQL for same-user, cross-user, and cross-organisation target,
  scan, comparison, and export access, including CSRF enforcement.
- Full Go tests, vet, and builds passed; frontend checks and Vitest 27/27
  passed; live Playwright passed 1/1; Compose builds and health checks passed.

### Low caveats and status

- Loopback Compose defaults use predictable bootstrap credentials and
  explicitly disable the `Secure` cookie flag for plain HTTP. They are not
  suitable for shared or hosted use.
- Globally unique email addresses can provide an admin-level account-existence
  signal during user creation.
- Login and scan rate limiting are deferred to Phase 21.
- A focused bootstrap-conflict regression test remains absent.
- SR-020 and TM-012 have local implementation and test evidence but are not
  Verified because human review and hosted CI remain absent.

---

## Security Review SR-026-13 — Phase 20 CI Security Gates

**Date:** 2026-07-28
**Reviewer:** AI-assisted implementation/evidence review; no human review or
hosted-CI execution claimed
**Scope:** `.github/workflows/ci.yml`, pinned build inputs, quality/security
gates, artifact checks, container scanning, and SBOM publication

### Result

Phase 20 defines blocking formatting, lint, typecheck, unit/integration,
Playwright, build, and artifact checks. Staticcheck is pinned to
`v0.8.0-rc.1`; Gosec `v2.28.0` blocks high-severity/high-confidence issues;
govulncheck and `npm audit --audit-level=high` gate dependency risk. Gitleaks
action `v3.0.0` runs on Node 24 with comments disabled.

Container jobs use digest-pinned Go, Alpine, Node, and PostgreSQL images. Trivy
`v0.65.0` blocks HIGH/CRITICAL findings, including unfixed findings. Syft
`v1.49.0` generates validated SPDX JSON SBOMs uploaded for 14 days. GitHub
Actions are commit-pinned. Narrow Staticcheck accepts are limited to read-only
DSA inspection (`SA1019`) and an intentional nil-context regression fixture
(`SA1012`).

### Verification evidence and boundaries

- Workflow/actionlint/YAML validation was reported passed earlier.
- Staticcheck passes; Gosec reports 0 issues.
- Govulncheck reports 0 called vulnerabilities; one vulnerability in a
  required module is reported as not called.
- npm audit reports 0 vulnerabilities.
- Docker Gitleaks 8.28.0 scanned the final working tree with `--no-git
  --redact` and found no leaks.
- Compose configuration, digest-pinned image builds/health, live Playwright
  1/1, and `git diff --check` pass.
- Local Trivy, SPDX SBOM generation, and Gitleaks v3 execution are not claimed.
  Hosted CI and human review remain pending.
- The frontend container is a loopback Vite development image, not a production
  deployment artifact.
- SR-025 is Implemented at the local boundary, not Verified.

---

## Security Review SR-026-14 — Phase 21 Final Security Hardening

**Date:** 2026-07-28

**Reviewer:** AI-assisted adversarial review; no human review or hosted-CI
execution claimed

**Scope:** SSRF, DNS rebinding, redirects, TLS, proxy inheritance, request
limits, rate limiting, stored XSS, log/CSV injection, cookie redaction, SQL
injection, error leakage, authentication, object authorisation, dependencies,
containers, and controlled-release configuration

### Result

No critical or high finding was identified. The review found two medium defects
in the initial Phase 21 limiter implementation:

1. A global account-attempt bucket was consumed before authentication, allowing
   failed attempts to lock out a valid credential.
2. Global target/cooldown scan buckets were consumed before target
   authorisation, allowing a user with a discovered UUID to consume another
   user's quota.

Both were corrected in the same phase. Direct-peer IP limits are applied before
authentication; account buckets record invalid credentials while successful
credentials remain available. Scan target and cooldown keys are scoped by the
authenticated user, while independent user and source-IP windows remain.
Regression tests prove successful-login availability and cross-user quota
isolation. The deferred bootstrap-conflict PostgreSQL regression and
authenticated/CSRF-aware demo integration were also added.

The review found no validated medium-or-higher defect in the existing
destination validation, DNS pinning, redirect validation, TLS/hostname checks,
no-proxy client, bounded scanner requests, React text rendering, report
encoding, CSV neutralisation, cookie-value exclusion, parameterised SQL,
sanitised API errors, hashed sessions/CSRF, or repository-level ownership
predicates.

### Residual risks and evidence boundary

- Limiter state is bounded and process-local. Multiple API replicas multiply
  effective limits, and oldest-entry eviction can reset an older bucket under
  high-cardinality churn.
- Direct peer addresses are used deliberately; forwarded headers are ignored.
  A reverse-proxy deployment needs an explicit trusted-proxy design.
- The one-second controlled-demo cooldown is primarily a duplicate-submission
  guard; the ten-per-hour dimensions provide the stronger sustained limit.
- Loopback Compose still uses predictable demo credentials, plain HTTP cookies,
  PostgreSQL without TLS, and a Vite development server. It is not a hosted
  production artifact.
- The API has header and idle timeouts but no separate whole-request-body
  timeout. Current JSON decoding is bounded and the release remains loopback
  only; hosted exposure requires reassessment.
- Local focused tests passed. Human review, hosted CI, local Trivy/SBOM, and
  Gitleaks v3 evidence remain unclaimed, so affected controls remain
  Implemented rather than Verified.
