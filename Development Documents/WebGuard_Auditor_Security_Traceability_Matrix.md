# WebGuard Auditor — Security Traceability Matrix

## Purpose

This document maps WebGuard Auditor's security requirements and identified threats to their implementation and verification evidence.

It provides evidence that security controls were:

1. Defined during planning
2. Linked to identified threats
3. Implemented in the codebase
4. Verified through testing or review

This file must be updated as security controls are implemented.

Do not mark a control as verified unless the implementation exists and the recorded verification has actually been completed.

## Status Definitions

Use the following statuses:

- **Planned** — Requirement and threat are documented, but implementation has not started.
- **In progress** — Implementation or testing is underway.
- **Implemented** — The control exists, but full verification is incomplete.
- **Verified** — Implementation exists, relevant tests pass, and required review is complete.
- **Blocked** — Work cannot continue because of a known dependency or decision.
- **Deferred** — The control applies to a later stage of the project.
- **Not applicable** — The requirement does not apply to the current deployment or feature set.

## Traceability Matrix

| Control | Related threat | Security objective | Implementation location | Verification evidence | Status |
|---|---|---|---|---|---|
| SR-001 | TM-013 | Require confirmation that the user is authorised to scan the target | `frontend/src/features/targets/TargetForm.tsx`, `backend/internal/target/model.go`, `backend/internal/scan/service.go`, `backend/migrations/00001_create_targets.sql` | Target authorisation tests; `TestServiceRunEnforcesAuthorisationAndPropagatesStoreFailures`; database constraint in `TestPhase2Database`; manual review pending | Implemented |
| SR-002 | TM-013 | Keep the scanner within defensive, low-impact functionality | `backend/internal/scanner/httpclient/client.go`, `backend/internal/scan/service.go`, `backend/internal/csp/parser.go`, `backend/internal/rules/production.go`, `backend/internal/rules/csp.go`, `backend/cmd/api/main.go` | `TestClientRejectsInvalidRequestsBeforeDial`; ten passive header/transport rules plus 13 passive CSP rules; bounded CSP parser/rule tests; human review pending | Implemented |
| SR-003 | TM-001 | Accept only valid HTTP and HTTPS targets | `backend/internal/target/url.go`, `backend/internal/target/model.go` | `TestNormaliseURL`; `TestNewCreateParams`; `TestTargetCreateRejectsInvalidRequests`; static review confirmed no DNS or outbound client in target validation | Implemented |
| SR-004 | TM-001 | Block private, local, reserved, metadata, and special-purpose destinations | `backend/internal/scanner/validation/ip.go`, `backend/internal/scanner/validation/destination.go` | Phase 4 IP-classification tests; `TestDestinationValidatorRejectsPrivateOnlyResponse`; `TestRejectMixedDNSResults`; localhost, literal, mapped-address, and malformed-host destination tests; SR-005-01 found no critical, high, or medium issues; human review pending | Implemented |
| SR-005 | TM-001, TM-002 | Validate all DNS results and prevent uncontrolled second resolution | `backend/internal/scanner/dns/resolver.go`, `backend/internal/scanner/validation/destination.go`, `backend/internal/scanner/httpclient/client.go` | Resolver and destination tests; `TestClientDialsPinnedCandidatesAndPreservesHTTPIdentity`; `TestValidatedDestinationSnapshotPreventsDNSRebinding`; `TestClientCopiesCandidatesBeforeDial`; reviews SR-005-01 and SR-005-02; human review pending | Implemented |
| SR-006 | TM-003 | Revalidate every redirect destination | `backend/internal/scanner/redirects/redirects.go`, `backend/internal/scanner/validation/destination.go` | Redirect tests for blocked loopback/private/link-local/metadata/mixed answers, relative redirects, loops, five-hop limit, cross-host and downgrade metadata; review SR-006-01; manual review pending | Implemented |
| SR-007 | TM-006 | Prevent slow or oversized targets from exhausting resources | `backend/internal/scanner/httpclient/client.go`, `backend/internal/scanner/redirects/redirects.go`, `backend/internal/scan/service.go`, `backend/internal/config/config.go` | HTTP limit tests; redirect limit tests; scan deadline, cancellation, and semaphore tests; configuration validation tests | Implemented |
| SR-008 | TM-004 | Prevent proxy settings from bypassing destination controls | `backend/internal/scanner/httpclient/client.go` | `TestClientIgnoresProxyEnvironmentAndDoesNotFollowRedirects`; review SR-005-02; human review pending | Implemented |
| SR-009 | TM-005 | Maintain TLS certificate and hostname verification | `backend/internal/scanner/httpclient/client.go` | `TestClientUsesHostnameForTLSVerification`; `TestClientRejectsUntrustedAndMismatchedTLSCertificates`; review SR-005-02; human review pending | Implemented |
| SR-010 | TM-013 | Ensure scanner traffic is identifiable and non-deceptive | `backend/internal/scanner/httpclient/client.go` | `TestClientDialsPinnedCandidatesAndPreservesHTTPIdentity`; scanner capability review; human review pending | Implemented |
| SR-011 | TM-007, TM-008 | Treat all remote response data as untrusted | `backend/internal/scan/service.go`, `backend/internal/findings/model.go`, `backend/internal/csp/parser.go`, `backend/internal/rules/csp.go`, `frontend/src/features/scans/ScanResults.tsx` | Hostile header/URL service tests; deterministic bounded CSP adversarial-input and redaction tests; cloned rule evaluation context; hostile finding markup rendered inertly; human review pending | Implemented |
| SR-012 | TM-007 | Prevent stored and reflected cross-site scripting | `frontend/src/features/scans/ScanResults.tsx`, `frontend/src/App.test.tsx` | Transaction and finding script/image-like values are rendered as text with no injected elements; manual rendering review pending | Implemented |
| SR-013 | TM-006, TM-007, TM-008 | Limit the size of stored and displayed untrusted values | `backend/internal/scan/service.go`, `backend/internal/findings/model.go`, `backend/internal/csp/parser.go`, `backend/internal/rules/csp.go`, `backend/migrations/00003_create_findings.sql` | CSP limits: 16 headers/type, 8192 bytes/header, 32768 total, 128 directives/policy, 256 tokens/directive, 1024 bytes/token, 128 diagnostics, and 64 findings/rule; finding bounds and migration 3 constraints; human review pending | Implemented |
| SR-014 | TM-009 | Prevent storage or disclosure of complete cookie values | `backend/internal/scanner/redirects/redirects.go`, `backend/internal/scan/service.go`, `backend/internal/findings/model.go`, `backend/internal/rules/production.go`, `backend/internal/rules/csp.go` | Header and finding redaction tests; CSP nonce/hash/query/credential/secret evidence redaction; PostgreSQL persistence evidence; human review pending | Implemented |
| SR-015 | TM-015 | Keep secrets and credentials out of source control | `.gitignore`, `.env.example`, `.github/workflows/ci.yml` | Phase 11 Gitleaks scan found no leaks; hosted CI execution pending | Implemented |
| SR-016 | TM-008, TM-009 | Use structured logs without sensitive or injectable content | `backend/internal/api/scans.go`, `backend/internal/rules/rules.go`, `backend/internal/scan/service.go` | `TestScanErrorsAreMappedAndSanitised`; structured scan completion event contains IDs/status/duration only; rule failures expose only rule ID/version and a fixed category; human review pending | Implemented |
| SR-017 | TM-014 | Prevent internal details from leaking through errors | `backend/internal/api/response.go`, `backend/internal/api/scans.go`, `backend/internal/scan/service.go`, `backend/internal/rules/rules.go`, `frontend/src/api/client.ts` | Target, scan, and findings sanitised-error tests; rule failure/panic tests; frontend findings failure state; human review pending | Implemented |
| SR-018 | TM-010 | Prevent SQL injection through parameterised database access | `backend/internal/target/repository.go`, `backend/internal/scan/repository.go` | `TestPhase2Database`; `TestScanRepositoryIntegration` including production-rule persistence and finding retrieval; `go vet ./...`; pgx positional-query review; human review pending | Implemented |
| SR-019 | TM-009 | Store only data required for analysis and reporting | `backend/migrations/00002_create_scans.sql`, `backend/migrations/00003_create_findings.sql`, `backend/internal/findings/model.go`, `backend/internal/rules/production.go`, `backend/internal/rules/csp.go`, `backend/internal/scan/service.go` | No response-body column; query omission; bounded/redacted CSP evidence including nonces and hashes; immutable historical rows; persistence and retrieval tests; human review pending | Implemented |
| SR-020 | TM-012 | Prevent cross-user and cross-organisation data access | To be recorded after authentication design | Negative authorisation and tenant-isolation tests | Deferred |
| SR-021 | TM-011 | Prevent spreadsheet formula execution in CSV exports | To be recorded | CSV tests for `=`, `+`, `-`, and `@` values | Planned |
| SR-022 | TM-007, TM-009, TM-014 | Generate reports without unsafe content or sensitive values | To be recorded | Report encoding, redaction, and script-injection tests | Planned |
| SR-023 | TM-006, TM-013 | Limit scanning abuse and repeated resource consumption | To be recorded | User, source, and per-target rate-limit tests | Planned |
| SR-024 | TM-006 | Isolate failed or malicious scans and support cancellation | `backend/internal/scanner/httpclient/client.go`, `backend/internal/scan/service.go` | HTTP cancellation/cleanup tests; partial failure, deadline, panic recovery, cancellation, and semaphore-capacity service tests | Implemented |
| SR-025 | TM-015, TM-016 | Run repeatable security and quality checks in CI | `.github/workflows/ci.yml`, `backend/go.mod`, `frontend/package.json` | Phase 11 formatting/module/vet/serial PostgreSQL tests including `internal/csp`, backend builds, frontend format/lint/type-check/9 tests/build/audit, Compose config/build, Gitleaks, and IDE lints passed; `govulncheck` remains blocked from the baseline Windows sandbox attempt; hosted CI pending | Implemented |
| SR-026 | TM-016 | Require explicit review of security-sensitive code | `Development Documents/SECURITY_REVIEW.md` reviews SR-026-01 through SR-026-03 | Dedicated Phase 11 AI security review found no medium/high/critical issues; separate human review remains pending; no Verified or Mitigated status claimed | Implemented |
| SR-027 | TM-016 | Add regression tests for confirmed security defects | `backend/internal/csp/parser_test.go`, `backend/internal/rules/csp_test.go`, `backend/internal/findings/model_test.go`, `backend/internal/rules/rules_test.go`, `backend/internal/rules/production_test.go`, `frontend/src/App.test.tsx` | CSP multi-header, duplicate, syntax, bounds, determinism, cancellation, and redaction regression coverage plus existing production/API/UI coverage; human review pending | Ongoing |
| SR-028 | TM-005, TM-015, TM-016 | Ensure security controls are enabled by default | `backend/internal/findings/model.go`, `backend/internal/csp/parser.go`, `backend/internal/rules/production.go`, `backend/internal/rules/csp.go`, `backend/cmd/api/main.go`, `backend/migrations/00003_create_findings.sql` | Mandatory validation/redaction; ten Phase 10 rules and 13 CSP rules registered by default; parser/database bounds active; review SR-026-03; human review pending | Implemented |

## Implementation Evidence Guidelines

When a control is implemented, replace "To be recorded" with specific file paths.

Example:

- `backend/internal/scanner/validation/ip.go`
- `backend/internal/scanner/validation/ip_test.go`

Where several files are involved, list only the most important locations.

Implementation evidence may include:

- Source files
- Configuration files
- Database migrations
- Middleware
- Frontend components
- CI workflow files
- Deployment configuration

Do not list planned file paths before those files exist.

## Verification Evidence Guidelines

Verification evidence should identify concrete proof that the control works.

Useful evidence includes:

- Unit test names
- Integration test names
- End-to-end test names
- CI workflow runs
- Static-analysis results
- Dependency-scan results
- Secret-scan results
- Container-scan results
- Manual review records
- Demonstration results
- Relevant commit hashes

Example:

- `TestClassifyBlockedIPv4Ranges`
- `TestRejectMixedDNSResults`
- `TestRedirectToMetadataAddressIsBlocked`
- Manual review recorded in SECURITY_REVIEW.md, review SR-005-01

Avoid vague entries such as:

- Tested successfully
- Reviewed by AI
- Looks secure

## Control Update Record

Use this section to record material changes to the matrix.

| Date | Control | Change | Evidence |
|---|---|---|---|
| 2026-07-20 | SR-015 | Added placeholder-only environment template, secret exclusions, and CI secret scanning; moved to Implemented pending hosted CI evidence | `.env.example`, `.gitignore`, `.github/workflows/ci.yml`; local Gitleaks 8.28.0 scan found no leaks |
| 2026-07-20 | SR-025 | Added baseline CI and locally exercised its foundation checks; moved to Implemented pending hosted CI evidence | `.github/workflows/ci.yml`; commands recorded in `HANDOFF.md` |
| 2026-07-20 | SR-018 | Added parameterised target creation and retrieval; moved to Implemented pending human review and hosted CI evidence | `backend/internal/target/repository.go`; `TestPhase2Database`; `go vet ./...` |
| 2026-07-20 | SR-019 | Added the bounded, minimal Phase 2 target schema and persistence tests; moved to Implemented pending human review and hosted CI evidence | `backend/migrations/00001_create_targets.sql`; `TestCreateParamsValidation`; `TestPhase2Database` |
| 2026-07-20 | SR-001 | Added explicit authorisation confirmation in the frontend and API/domain path while retaining the database constraint; moved to Implemented pending manual review and hosted CI | `TargetForm.tsx`; `model.go`; frontend and API authorisation tests; `TestPhase2Database` |
| 2026-07-20 | SR-003 | Added syntax-only HTTP/HTTPS URL parsing and normalisation; moved to Implemented pending human review and hosted CI | `backend/internal/target/url.go`; `TestNormaliseURL`; malicious-input API tests |
| 2026-07-20 | SR-017 | Added request-correlated, sanitised API errors and safe frontend fallback handling; moved to Implemented pending human review and hosted CI | `response.go`; `targets.go`; `TestTargetErrorsAreSanitised`; frontend raw-failure test |
| 2026-07-20 | SR-018 | Extended parameterised persistence to target list and delete operations | `backend/internal/target/repository.go`; extended `TestPhase2Database`; `go vet ./...` |
| 2026-07-20 | SR-004 | Added deterministic IPv4/IPv6 classification with fail-closed special-purpose handling, mapped-address protection, metadata precedence, and boundary tests; moved to Implemented pending human review and later destination integration | `backend/internal/scanner/validation/ip.go`; Phase 4 classification tests; adversarial review and correction |
| 2026-07-20 | SR-004 | Integrated the classifier into destination validation for literals and every DNS answer; mixed, blocked, localhost-style, and malformed destinations fail closed | `backend/internal/scanner/validation/destination.go`; destination-validation tests |
| 2026-07-20 | SR-005 | Added timeout-bounded DNS resolution and all-address candidate validation; moved to In progress because the Phase 6 pinned connection and human review do not yet exist | `backend/internal/scanner/dns/resolver.go`; `backend/internal/scanner/validation/destination.go`; resolver and destination tests |
| 2026-07-20 | SR-005 | Recorded separate Phase 5 adversarial review with no critical, high, or medium findings and added its suggested destination-level regression tests | `Development Documents/SECURITY_REVIEW.md` review SR-005-01; typed DNS error, mapped-answer, and IPv6 loopback tests |
| 2026-07-20 | SR-005 | Added a validated-candidate dial path with immutable request snapshots and rebinding tests; moved to Implemented pending human review and integration | `backend/internal/scanner/httpclient/client.go`; pinning and rebinding tests; review SR-005-02 |
| 2026-07-20 | SR-007, SR-024 | Added centrally configured request deadlines, header/body limits, cancellation, bounded reads, and per-request cleanup; moved to In progress pending redirect limits, controlled concurrency, and human review | HTTP client limit, timeout, cancellation, and closure tests |
| 2026-07-20 | SR-008, SR-009, SR-010 | Disabled proxy inheritance, retained TLS and hostname verification, and added an identifiable user agent; moved to Implemented pending human review | Proxy, TLS, Host, and user-agent tests; review SR-005-02 |
| 2026-07-20 | SR-006, SR-007 | Added manual per-hop URL/DNS/IP revalidation, relative redirect resolution, canonical loop detection, and a hard maximum of five redirects; moved to Implemented pending manual review | `backend/internal/scanner/redirects/`; redirect SSRF, loop, limit, downgrade, and cross-host tests; review SR-006-01 |
| 2026-07-20 | SR-011–SR-019 | Added minimal transaction persistence, sensitive-header redaction, URL query omission, bounded hostile metadata, safe APIs/logging, and plain-text frontend rendering | `backend/internal/scan/`; migration `00002`; scan API/service/repository tests; frontend hostile-data test |
| 2026-07-20 | SR-024, SR-028 | Added scan-wide deadlines, process-local concurrency bounds, cancellation/partial-failure persistence, panic recovery, and secure validated defaults; moved to Implemented pending manual review | Scan service deadline, cancellation, semaphore, panic, config, and integration tests |
| 2026-07-20 | SR-002, SR-011, SR-013, SR-014, SR-016–SR-019 | Added the deterministic versioned rules foundation, bounded and redacted finding model, safe evaluation failures, and parameterised immutable finding persistence; retained Implemented status pending human review | `backend/internal/findings/`; `backend/internal/rules/`; `backend/internal/scan/`; migration `00003`; focused unit tests and `TestScanRepositoryIntegration` |
| 2026-07-20 | SR-025–SR-028 | Recorded Phase 9 review and regression evidence, secure empty production registry, full local verification, and the remaining human-review, hosted-CI, and unavailable-Gitleaks gaps | Review SR-026-01; Go/frontend/Compose checks recorded in `HANDOFF.md`; no commit created |
| 2026-07-20 | SR-002, SR-011–SR-019, SR-027–SR-028 | Added ten passive production header/transport rules, production finding persistence, findings GET API, and inert frontend display; retained Implemented/Ongoing statuses pending human review | `backend/internal/rules/production.go`; production/API/persistence/frontend tests; review SR-026-02 |
| 2026-07-20 | SR-015, SR-025–SR-026 | Recorded Phase 10 validation against baseline `d572a6f`: Go/frontend/Compose checks and Gitleaks passed; `govulncheck` was blocked by Windows sandbox `Access denied`; hosted CI and human review remain pending | Commands recorded in `HANDOFF.md`; review SR-026-02 |
| 2026-07-20 | SR-002, SR-011, SR-013–SR-014, SR-019, SR-027–SR-028 | Added the bounded deterministic multi-header CSP parser and 13 passive CSP rules with first-duplicate-wins diagnostics and nonce/hash/query/secret evidence redaction; retained Implemented/Ongoing statuses pending human review | `backend/internal/csp/`; `backend/internal/rules/csp.go`; CSP parser/rule tests; review SR-026-03 |
| 2026-07-20 | SR-015, SR-025–SR-026 | Recorded Phase 11 validation against baseline `786e543`: Go/frontend/Compose checks, Gitleaks, and IDE lints passed; dedicated AI security review found no medium/high/critical issues; `govulncheck`, hosted CI, and human review remain incomplete | Commands recorded in `HANDOFF.md`; review SR-026-03 |

Examples of material changes include:

- A control moving from Planned to Implemented
- Verification being completed
- A test being added
- A new threat being linked
- An implementation location changing
- A previously verified control becoming incomplete after refactoring

Minor wording edits do not need to be recorded.

## Verification Rules

A control may be marked Implemented when:

- The relevant code or configuration exists
- The control is enabled in the intended environment
- Basic implementation tests pass

A control may be marked Verified only when:

- The implementation exists
- Relevant positive and negative tests pass
- The implementation location is recorded
- Verification evidence is recorded
- Required manual review is complete
- Known limitations are documented

For security-sensitive controls such as SSRF prevention, redirect handling, TLS verification, authentication, authorisation, output encoding, and secret handling, automated tests alone are not sufficient. A manual review must also be recorded.

## Maintaining Traceability

Update this document when:

- A security requirement is implemented
- A security test is added or changed
- A threat is added or modified
- A control is refactored
- A security defect is discovered
- A requirement is deferred
- A manual review is completed
- A release security review is performed

When adding a new security requirement:

1. Assign the next SR-### identifier.
2. Add or link the relevant TM-### threat.
3. Add a row to this matrix.
4. Define expected implementation evidence.
5. Define expected verification evidence.
6. Set the initial status.

When a security defect is found:

1. Identify the affected SR-### and TM-### entries.
2. Change the status if the existing control is no longer effective.
3. Record the correction.
4. Add a regression test where practical.
5. Update the evidence and status after verification.
