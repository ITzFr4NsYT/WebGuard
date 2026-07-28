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
| SR-001 | TM-013 | Require confirmation that the user is authorised to scan the target | `frontend/src/features/targets/TargetForm.tsx`, `backend/internal/target/model.go`, `backend/internal/scan/service.go`, `backend/migrations/00001_create_targets.sql` | Target authorisation tests; `TestServiceRunEnforcesAuthorisationAndPropagatesStoreFailures`; database constraint in `TestPhase2Database`; manual review completed 2026-07-20 | Implemented |
| SR-002 | TM-013 | Keep the scanner within defensive, low-impact functionality | `backend/internal/scanner/httpclient/client.go`, `backend/internal/scanner/cors/cors.go`, `backend/internal/scan/service.go`, `backend/internal/rules/production.go`, `backend/internal/rules/cors.go`, `backend/cmd/api/main.go` | Exactly two credential-free final-URL CORS probes with fixed headers; no redirects or persistence; 47 total rules; `TestProbeIssuesExactlyTwoCredentialFreeRequests`; reviews SR-026-05 and SR-026-08; hosted and human review pending | Implemented |
| SR-003 | TM-001 | Accept only valid HTTP and HTTPS targets | `backend/internal/target/url.go`, `backend/internal/target/model.go` | `TestNormaliseURL`; `TestNewCreateParams`; `TestTargetCreateRejectsInvalidRequests`; static review confirmed no DNS or outbound client in target validation | Implemented |
| SR-004 | TM-001 | Block private, local, reserved, metadata, and special-purpose destinations | `backend/internal/scanner/validation/ip.go`, `backend/internal/scanner/validation/destination.go` | Phase 4 IP-classification tests; `TestDestinationValidatorRejectsPrivateOnlyResponse`; `TestRejectMixedDNSResults`; localhost, literal, mapped-address, and malformed-host destination tests; SR-005-01 found no critical, high, or medium issues; human review completed 2026-07-20 | Implemented |
| SR-005 | TM-001, TM-002 | Validate all DNS results and prevent uncontrolled second resolution | `backend/internal/scanner/dns/resolver.go`, `backend/internal/scanner/validation/destination.go`, `backend/internal/scanner/httpclient/client.go`, `backend/internal/scanner/cors/cors.go` | Existing pinning/rebinding evidence plus Phase 13 validation-before-each-probe sequence and final-URL tests; reviews SR-005-01, SR-005-02, and SR-026-05 | Implemented |
| SR-006 | TM-003 | Revalidate every redirect destination | `backend/internal/scanner/redirects/redirects.go`, `backend/internal/scanner/validation/destination.go`, `backend/internal/scanner/cors/cors.go` | Existing redirect review plus Phase 13 strict-client tests confirming CORS probe redirects are not followed | Implemented |
| SR-007 | TM-006 | Prevent slow or oversized targets from exhausting resources | `backend/internal/scanner/httpclient/client.go`, `backend/internal/scanner/redirects/redirects.go`, `backend/internal/scanner/cors/cors.go`, `backend/internal/scan/service.go`, `backend/internal/config/config.go` | Existing HTTP/scan limits plus exactly two CORS requests, bounded metadata, cancellation, partial/unavailable, and panic-recovery tests | Implemented |
| SR-008 | TM-004 | Prevent proxy settings from bypassing destination controls | `backend/internal/scanner/httpclient/client.go`, `backend/internal/scanner/cors/cors.go` | Existing proxy-isolation review plus Phase 13 controlled request-options tests; CORS probes reuse the strict no-proxy client | Implemented |
| SR-009 | TM-005 | Maintain TLS certificate and hostname verification | `backend/internal/scanner/httpclient/client.go`, `backend/internal/certificate/observation.go` | Existing TLS/hostname tests plus Phase 14 verified-success, untrusted, hostname-mismatch, no-connection-observation, and no-bypass review evidence; SR-026-07 | Implemented |
| SR-010 | TM-013 | Ensure scanner traffic is identifiable and non-deceptive | `backend/internal/scanner/httpclient/client.go` | `TestClientDialsPinnedCandidatesAndPreservesHTTPIdentity`; scanner capability review; human review completed 2026-07-20 | Implemented |
| SR-011 | TM-007, TM-008 | Treat all remote response data as untrusted | `backend/internal/compare/compare.go`, `backend/internal/findings/model.go`, `frontend/src/features/scans/ScanComparison.tsx` | Phase 16 hostile historical finding/header rendering remains inert; persisted-only comparison and review SR-026-09; human review pending | Implemented |
| SR-012 | TM-007 | Prevent stored and reflected cross-site scripting | `frontend/src/features/scans/ScanResults.tsx`, `frontend/src/features/scans/ScanComparison.tsx` | Script-like historical finding, URL, evidence, and header strings render as text with no injected script/image elements; frontend 20/20; human review pending | Implemented |
| SR-013 | TM-006, TM-007, TM-008 | Limit the size of stored and displayed untrusted values | `backend/internal/compare/compare.go`, `backend/internal/findings/model.go`, `backend/internal/scan/model.go`, `backend/migrations/00006_create_score_and_cookie_snapshots.sql` | Comparison reads existing bounded persisted records and returns deterministic typed snapshots; focused unit/API/PostgreSQL/UI tests passed | Implemented |
| SR-014 | TM-009 | Prevent storage or disclosure of complete cookie values | `backend/internal/cookie/parser.go`, `backend/internal/scan/model.go`, `backend/internal/compare/compare.go`, `frontend/src/features/scans/ScanComparison.tsx` | Comparison contains cookie attributes only and defensively redacts `Set-Cookie`; PostgreSQL/API/UI tests and Docker Gitleaks passed; hosted CI and human review pending | Implemented |
| SR-015 | TM-015 | Keep secrets and credentials out of source control | `.gitignore`, `.env.example`, `.github/workflows/ci.yml` | Docker Gitleaks scanned six commits with no leaks; local executable unavailable; hosted CI pending | Implemented |
| SR-016 | TM-008, TM-009 | Use structured logs without sensitive or injectable content | `backend/internal/api/scans.go`, `backend/internal/rules/rules.go`, `backend/internal/scan/service.go` | `TestScanErrorsAreMappedAndSanitised`; structured scan completion event contains IDs/status/duration only; rule failures expose only rule ID/version and a fixed category; human review completed 2026-07-20 | Implemented |
| SR-017 | TM-014 | Prevent internal details from leaking through errors | `backend/internal/api/response.go`, `backend/internal/api/scans.go`, `frontend/src/api/client.ts` | Comparison UUID/same-scan/target/status/not-found errors use stable sanitised envelopes; API and frontend error-state tests passed | Implemented |
| SR-018 | TM-010 | Prevent SQL injection through parameterised database access | `backend/internal/target/repository.go`, `backend/internal/scan/repository.go`, `backend/internal/compare/compare.go` | Comparison uses repository methods only; migrations through 6, target/scan integration, and real PostgreSQL comparison integration passed; `go vet ./...` passed | Implemented |
| SR-019 | TM-009 | Store only data required for analysis and reporting | `backend/internal/compare/compare.go`, `backend/internal/scan/repository.go`, `backend/migrations/00006_create_score_and_cookie_snapshots.sql` | Read-only comparison uses persisted minimal snapshots only; integration proves no mutation; raw cookie values remain absent | Implemented |
| SR-020 | TM-012 | Prevent cross-user and cross-organisation data access | To be recorded after authentication design | Negative authorisation and tenant-isolation tests | Deferred |
| SR-021 | TM-011 | Prevent spreadsheet formula execution in CSV exports | To be recorded | CSV tests for `=`, `+`, `-`, and `@` values | Planned |
| SR-022 | TM-007, TM-009, TM-014 | Generate reports without unsafe content or sensitive values | To be recorded | Report encoding, redaction, and script-injection tests | Planned |
| SR-023 | TM-006, TM-013 | Limit scanning abuse and repeated resource consumption | To be recorded | User, source, and per-target rate-limit tests | Planned |
| SR-024 | TM-006 | Isolate failed or malicious scans and support cancellation | `backend/internal/scanner/httpclient/client.go`, `backend/internal/scanner/cors/cors.go`, `backend/internal/scan/service.go` | Existing scan isolation plus Phase 13 prober/service cancellation, panic recovery, optional failure, and baseline-failure skip tests | Implemented |
| SR-025 | TM-015, TM-016 | Run repeatable security and quality checks in CI | `.github/workflows/ci.yml`, `backend/go.mod`, `frontend/package.json` | Phase 16 Go/frontend/PostgreSQL checks, `govulncheck`, audit, Compose/image builds, Docker Gitleaks, and IDE diagnostics passed; hosted CI pending | Implemented |
| SR-026 | TM-016 | Require explicit review of security-sensitive code | `Development Documents/SECURITY_REVIEW.md` reviews SR-005-01 through SR-026-09 | SR-026-09 found no medium/high/critical defect in Phase 16; AI-assisted evidence is not human review; hosted and human evidence pending | Implemented |
| SR-027 | TM-016 | Add regression tests for confirmed security defects | `backend/internal/compare/compare_test.go`, `backend/internal/compare/repository_integration_test.go`, `backend/internal/api/scans_test.go`, `frontend/src/features/scans/ScanComparison.test.tsx` | Determinism, rule-version change, false-match resistance, no-mutation, cross-target, unavailable-snapshot, hostile-output, and API-contract regressions passed | Ongoing |
| SR-028 | TM-005, TM-015, TM-016 | Ensure security controls are enabled by default | `backend/internal/compare/compare.go`, `backend/internal/api/router.go`, `frontend/src/features/scans/ScanPanel.tsx` | Same-target/completed/distinct validation, persisted-only comparison, defensive header redaction, and inert rendering require no opt-in; review/hosted/deployment gaps remain | Implemented |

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
| 2026-07-20 | SR-018 | Added parameterised target creation and retrieval; initially moved to Implemented pending review, with subsequent human review completed the same day; hosted CI remains pending | `backend/internal/target/repository.go`; `TestPhase2Database`; `go vet ./...` |
| 2026-07-20 | SR-019 | Added the bounded, minimal Phase 2 target schema and persistence tests; initially moved to Implemented pending review, with subsequent human review completed the same day; hosted CI remains pending | `backend/migrations/00001_create_targets.sql`; `TestCreateParamsValidation`; `TestPhase2Database` |
| 2026-07-20 | SR-001 | Added explicit authorisation confirmation in the frontend and API/domain path while retaining the database constraint; subsequent manual review completed, hosted CI pending | `TargetForm.tsx`; `model.go`; frontend and API authorisation tests; `TestPhase2Database` |
| 2026-07-20 | SR-003 | Added syntax-only HTTP/HTTPS URL parsing and normalisation; subsequent human review completed, hosted CI pending | `backend/internal/target/url.go`; `TestNormaliseURL`; malicious-input API tests |
| 2026-07-20 | SR-017 | Added request-correlated, sanitised API errors and safe frontend fallback handling; subsequent human review completed, hosted CI pending | `response.go`; `targets.go`; `TestTargetErrorsAreSanitised`; frontend raw-failure test |
| 2026-07-20 | SR-018 | Extended parameterised persistence to target list and delete operations | `backend/internal/target/repository.go`; extended `TestPhase2Database`; `go vet ./...` |
| 2026-07-20 | SR-004 | Added deterministic IPv4/IPv6 classification with fail-closed special-purpose handling, mapped-address protection, metadata precedence, and boundary tests; subsequent human review and later destination integration completed | `backend/internal/scanner/validation/ip.go`; Phase 4 classification tests; adversarial review and correction |
| 2026-07-20 | SR-004 | Integrated the classifier into destination validation for literals and every DNS answer; mixed, blocked, localhost-style, and malformed destinations fail closed | `backend/internal/scanner/validation/destination.go`; destination-validation tests |
| 2026-07-20 | SR-005 | Added timeout-bounded DNS resolution and all-address candidate validation; initially moved to In progress pending the Phase 6 pinned connection; that connection evidence and subsequent human review are now recorded | `backend/internal/scanner/dns/resolver.go`; `backend/internal/scanner/validation/destination.go`; resolver and destination tests |
| 2026-07-20 | SR-005 | Recorded separate Phase 5 adversarial review with no critical, high, or medium findings and added its suggested destination-level regression tests | `Development Documents/SECURITY_REVIEW.md` review SR-005-01; typed DNS error, mapped-answer, and IPv6 loopback tests |
| 2026-07-20 | SR-005 | Added a validated-candidate dial path with immutable request snapshots and rebinding tests; subsequent human review and integration evidence completed | `backend/internal/scanner/httpclient/client.go`; pinning and rebinding tests; review SR-005-02 |
| 2026-07-20 | SR-007, SR-024 | Added centrally configured request deadlines, header/body limits, cancellation, bounded reads, and per-request cleanup; later redirect limits, controlled concurrency, and human review completed | HTTP client limit, timeout, cancellation, and closure tests |
| 2026-07-20 | SR-008, SR-009, SR-010 | Disabled proxy inheritance, retained TLS and hostname verification, and added an identifiable user agent; subsequent human review completed | Proxy, TLS, Host, and user-agent tests; review SR-005-02 |
| 2026-07-20 | SR-006, SR-007 | Added manual per-hop URL/DNS/IP revalidation, relative redirect resolution, canonical loop detection, and a hard maximum of five redirects; subsequent manual review completed | `backend/internal/scanner/redirects/`; redirect SSRF, loop, limit, downgrade, and cross-host tests; review SR-006-01 |
| 2026-07-20 | SR-011–SR-019 | Added minimal transaction persistence, sensitive-header redaction, URL query omission, bounded hostile metadata, safe APIs/logging, and plain-text frontend rendering | `backend/internal/scan/`; migration `00002`; scan API/service/repository tests; frontend hostile-data test |
| 2026-07-20 | SR-024, SR-028 | Added scan-wide deadlines, process-local concurrency bounds, cancellation/partial-failure persistence, panic recovery, and secure validated defaults; subsequent manual review completed | Scan service deadline, cancellation, semaphore, panic, config, and integration tests |
| 2026-07-20 | SR-002, SR-011, SR-013, SR-014, SR-016–SR-019 | Added the deterministic versioned rules foundation, bounded and redacted finding model, safe evaluation failures, and parameterised immutable finding persistence; subsequent human review completed while other status limits remain | `backend/internal/findings/`; `backend/internal/rules/`; `backend/internal/scan/`; migration `00003`; focused unit tests and `TestScanRepositoryIntegration` |
| 2026-07-20 | SR-025–SR-028 | Recorded Phase 9 AI review and regression evidence, secure empty production registry, full local verification, subsequent human review, and the remaining hosted-CI and then-unavailable-Gitleaks gaps | Review SR-026-01; Go/frontend/Compose checks recorded in `HANDOFF.md`; no commit created |
| 2026-07-20 | SR-002, SR-011–SR-019, SR-027–SR-028 | Added ten passive production header/transport rules, production finding persistence, findings GET API, and inert frontend display; subsequent human review completed while other status limits remain | `backend/internal/rules/production.go`; production/API/persistence/frontend tests; review SR-026-02 |
| 2026-07-20 | SR-015, SR-025–SR-026 | Recorded Phase 10 validation against baseline `d572a6f`: Go/frontend/Compose checks and Gitleaks passed; `govulncheck` was blocked by Windows sandbox `Access denied`; subsequent human review completed and hosted CI remains pending | Commands recorded in `HANDOFF.md`; review SR-026-02 |
| 2026-07-20 | SR-002, SR-011, SR-013–SR-014, SR-019, SR-027–SR-028 | Added the bounded deterministic multi-header CSP parser and 13 passive CSP rules with first-duplicate-wins diagnostics and nonce/hash/query/secret evidence redaction; subsequent human review completed while other status limits remain | `backend/internal/csp/`; `backend/internal/rules/csp.go`; CSP parser/rule tests; review SR-026-03 |
| 2026-07-20 | SR-015, SR-025–SR-026 | Recorded Phase 11 validation against baseline `786e543`: Go/frontend/Compose checks, Gitleaks, and IDE lints passed; dedicated AI security review found no medium/high/critical issues; subsequent human review completed; `govulncheck` and hosted CI remain incomplete | Commands recorded in `HANDOFF.md`; review SR-026-03 |
| 2026-07-20 | SR-014, SR-019, SR-025–SR-028 | Added bounded value-free cookie parsing at every hop, ten cookie rules, pre-persistence `Set-Cookie` redaction, in-memory-only observations, findings-only persistence, and generic findings UI coverage. Phase 12 local checks passed; no status was promoted beyond evidence | `backend/internal/cookie/`; `backend/internal/rules/cookie.go`; redirect/scan/findings/API/UI tests; backend `go test ./...`; frontend Vitest 10/10; review record SR-026-04 |
| 2026-07-20 | SR-014, SR-019, TM-009 | Historical Phase 12 checkpoint recorded the authorised transition to Phase 13 and its then-blocked `govulncheck` status; the final Phase 12–13 records below supersede that tooling and assignment state | `HANDOFF.md`; `SECURITY_REVIEW.md` SR-026-04 and SR-026-05 |
| 2026-07-20 | SR-002, SR-005–SR-009, SR-011, SR-013, SR-019, SR-024–SR-028 | Added exactly two credential-free final-URL CORS probes with fresh per-request validation, no redirects or persistence, bounded metadata, and seven contextual rules; production registry now has 40 rules | `backend/internal/scanner/cors/`; `backend/internal/rules/cors.go`; HTTP client/service/rule tests; review SR-026-05 |
| 2026-07-20 | SR-015, SR-025–SR-026 | Final Phase 12–13 verification superseded the earlier vulnerability-scan block: all local Go/frontend/Compose checks and `govulncheck` passed; Docker Gitleaks found no leaks across six commits; hosted CI and conditional database tests remain outstanding | `HANDOFF.md`; review SR-026-05; no commit created |
| 2026-07-20 | SR-019, SR-025–SR-026 | Corrected the finding identity constraint after live cookie analysis exposed a same-rule, same-title collision. Migration 4 retains per-scan sequence uniqueness while allowing distinct observations; the PostgreSQL regression and an authorised end-to-end scan passed | `backend/migrations/00004_allow_multiple_rule_findings.sql`; `TestScanRepositoryIntegration`; review SR-026-06 |
| 2026-07-28 | SR-009, SR-011, SR-013, SR-017–SR-019, SR-024, SR-027–SR-028 | Added bounded leaf-certificate observations from the existing verified TLS attempt, stable failure categories, every-hop propagation, seven TLS rules, and constrained immutable migration 5 persistence; production registry now has 47 rules | `backend/internal/certificate/`; HTTP/redirect/service/rule tests; migration 5; review SR-026-07 |
| 2026-07-28 | SR-015, SR-025–SR-026 | Local Go/frontend checks and `govulncheck` passed; current npm audit initially found transitive `brace-expansion` 5.0.7 and passed with zero vulnerabilities after lockfile update to 5.0.8. Docker/PostgreSQL/Gitleaks/hosted/human evidence remains incomplete | `frontend/package-lock.json`; `HANDOFF.md`; review SR-026-07 |
| 2026-07-28 | SR-011–SR-014, SR-017–SR-019, SR-027–SR-028 | Added scoring model version 1, six category scores, explicit root deduplication, immutable normalised score snapshots, bounded value-free cookie observations, atomic persistence, three summary APIs, and the inert focused results interface | `backend/internal/scoring/`; migration 6; scan repository/API tests; frontend results tests; review SR-026-08 |
| 2026-07-28 | SR-018, SR-019, SR-025–SR-026 | Migrations through 6 and sequential PostgreSQL repository integrations passed. This later evidence includes migration 5, which was unavailable in the historic Phase 14 session. Baseline `f5019ed` images predate Phase 15; hosted CI, human review, final combined checks, and a Phase 15 image build remain incomplete | `HANDOFF.md`; review SR-026-08; baseline `f5019ed` |
| 2026-07-28 | SR-011–SR-014, SR-017–SR-019, SR-027–SR-028 | Added read-only deterministic same-target comparison of persisted findings, scores, headers, value-free cookies, redirects, and certificates plus timestamped inert history/comparison UI; Milestone 7 complete | `backend/internal/compare/`; comparison API/frontend tests; review SR-026-09; baseline `22b04aa` |
| 2026-07-28 | SR-015, SR-025–SR-026 | Phase 16 local Go/frontend/PostgreSQL checks, real no-mutation comparison integration, `govulncheck`, Compose/image builds, Docker Gitleaks, IDE diagnostics, and AI security review passed; hosted CI and human review remain incomplete | `HANDOFF.md`; review SR-026-09; no Phase 16 commit claimed |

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
