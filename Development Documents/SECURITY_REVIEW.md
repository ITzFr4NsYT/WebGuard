# WebGuard Auditor — Security Review Record

## SR-005-01 — Phase 5 DNS and Destination Validation

- **Date:** 2026-07-20
- **Scope:** `backend/internal/scanner/dns/`,
  `backend/internal/scanner/validation/destination.go`,
  `backend/internal/scanner/validation/destination_test.go`, and interaction
  with `backend/internal/scanner/validation/ip.go`
- **Requirements and threats:** SR-004, SR-005, TM-001, TM-002
- **Review type:** Separate AI-assisted adversarial review; human review remains
  required before release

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
- Human review remains pending. This AI-assisted review is evidence of an
  adversarial check, not the manual review required for Verified status.

### Status

Phase 5 review complete. SR-004 remains Implemented pending human review.
SR-005 remains In progress pending human review and Phase 6 validated-connection
evidence.

---

## SR-005-02 — Phase 6 Safe Outbound HTTP Client

- **Date:** 2026-07-20
- **Scope:** `backend/internal/scanner/httpclient/`,
  `backend/internal/config/config.go`, `.env.example`, and
  `docker-compose.yml`
- **Requirements and threats:** SR-005, SR-007, SR-008, SR-009, SR-010,
  SR-024, TM-001, TM-002, TM-004, TM-005, TM-006
- **Review type:** Separate AI-assisted security review; human review remains
  required before release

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
- Human review remains pending. This AI-assisted review does not satisfy the
  manual-review requirement for Verified status.

### Status

Phase 6 security review complete with no medium-or-higher findings. SR-005,
SR-008, SR-009, and SR-010 are Implemented pending human review and hosted CI
evidence. SR-007 and SR-024 remain In progress pending Phase 7 redirect limits
and later scan-level concurrency controls. TM-002 is controlled in the isolated
client but remains In progress until integration and human review are complete.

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
  uncommitted outbound-path diff; manual review remains required for Verified
  status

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
- Hosted CI and manual review of the new Phase 7–8 code remain pending.

### Status

SR-006, SR-007, SR-011–SR-014, SR-016, SR-017, SR-018, SR-019, and SR-024 have
implementation evidence for the Phase 7–8 scope. They remain Implemented rather
than Verified where manual or hosted verification is outstanding. TM-003 is
Implemented in code and tests pending manual review.

---

## SR-026-01 — Phase 9 Rules Engine Foundation

- **Date:** 2026-07-20
- **Scope:** `backend/internal/findings/`, `backend/internal/rules/`,
  `backend/internal/scan/`, `backend/cmd/api/main.go`, and migration
  `00003_create_findings.sql`
- **Requirements and threats:** SR-002, SR-011, SR-013, SR-014, SR-016–SR-019,
  SR-025–SR-028, TM-006–TM-010, TM-014, TM-016
- **Review type:** AI-assisted Phase 9 security review record; separate human
  review remains required before Verified status. Phase 10 subsequently
  proceeded under explicit user override, not as evidence that review occurred.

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

- Human review is pending; this record does not satisfy the manual-review
  requirement for Verified or Mitigated status.
- Hosted CI has not run.
- Gitleaks was unavailable and was not run for Phase 9. A hosted-CI or manual
  secret scan remains required.
- The immutable trigger blocks updates but deletion still follows scan/target
  lifecycle cascades; this is retention behavior, not append-only archival.
- The Phase 9 production empty registry intentionally created no findings. The
  normal transition required a new explicitly assigned session after Phase 9
  review; Phase 10 subsequently proceeded under explicit user override, which
  did not satisfy that review requirement.

### Status

Phase 9 implementation and automated verification are complete. The linked
requirements remain Implemented or Ongoing, not Verified, and the linked
threats remain pending human review. No commit was created.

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
- **Review type:** AI-assisted Phase 10 implementation record; separate human
  review remains required before Verified or Mitigated status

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
errors, and inert React text rendering. This result does not replace the
required human review.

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

- Human review is pending. Automated and AI-assisted evidence does not satisfy
  the manual-review requirement for Verified or Mitigated status.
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
- The normal phase-transition note remains: security-sensitive work should
  receive human review before the next phase. Phase 11 subsequently proceeded
  under explicit user override, which was not review evidence.

### Status

Phase 10 implementation and recorded automated validation are complete.
Relevant controls remain Implemented or Ongoing, not Verified, and relevant
threats remain Implemented or Ongoing, not Mitigated, pending manual review and
the documented validation gaps.

---

## SR-026-03 — Phase 11 Content Security Policy Analysis

- **Date:** 2026-07-20
- **Baseline commit:** `786e543`
- **Scope:** `backend/internal/csp/`, `backend/internal/rules/csp.go`,
  `backend/internal/rules/csp_test.go`, and production rule registration
- **Requirements and threats:** SR-002, SR-011, SR-013, SR-014, SR-016,
  SR-019, SR-025–SR-028, TM-006–TM-009, TM-015–TM-016
- **Review type:** Dedicated AI security review; separate human review remains
  required before Verified or Mitigated status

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
This result does not replace required human review.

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
- Human review and hosted CI remain pending.
- `govulncheck` was not rerun successfully for Phase 11 and remains blocked
  from the baseline Windows sandbox attempt; it is not counted as a pass.
- Phase 12 is next in the plan but is not assigned. The stop-at-phase-boundary
  rule remains in force.

### Status

Phase 11 implementation and recorded local validation are complete. Relevant
requirements remain Implemented or Ongoing, not Verified, and relevant threats
remain Implemented or Ongoing, not Mitigated.
