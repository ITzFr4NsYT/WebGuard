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
| SR-001 | TM-013 | Require confirmation that the user is authorised to scan the target | `frontend/src/features/targets/TargetForm.tsx`, `backend/internal/target/model.go`, `backend/migrations/00001_create_targets.sql` | `TestTargetCreateRejectsInvalidRequests`; frontend authorisation test; `TestCreateParamsValidation`; database constraint in `TestPhase2Database`; manual review pending | Implemented |
| SR-002 | TM-013 | Keep the scanner within defensive, low-impact functionality | To be recorded | Scanner capability review and approved-method tests | Planned |
| SR-003 | TM-001 | Accept only valid HTTP and HTTPS targets | `backend/internal/target/url.go`, `backend/internal/target/model.go` | `TestNormaliseURL`; `TestNewCreateParams`; `TestTargetCreateRejectsInvalidRequests`; static review confirmed no DNS or outbound client in target validation | Implemented |
| SR-004 | TM-001 | Block private, local, reserved, metadata, and special-purpose destinations | `backend/internal/scanner/validation/ip.go`, `backend/internal/scanner/validation/destination.go` | Phase 4 IP-classification tests; `TestDestinationValidatorRejectsPrivateOnlyResponse`; `TestRejectMixedDNSResults`; localhost, literal, mapped-address, and malformed-host destination tests; SR-005-01 found no critical, high, or medium issues; human review pending | Implemented |
| SR-005 | TM-001, TM-002 | Validate all DNS results and prevent uncontrolled second resolution | `backend/internal/scanner/dns/resolver.go`, `backend/internal/scanner/validation/destination.go`, `backend/internal/scanner/httpclient/client.go` | Resolver and destination tests; `TestClientDialsPinnedCandidatesAndPreservesHTTPIdentity`; `TestValidatedDestinationSnapshotPreventsDNSRebinding`; `TestClientCopiesCandidatesBeforeDial`; reviews SR-005-01 and SR-005-02; human review pending | Implemented |
| SR-006 | TM-003 | Revalidate every redirect destination | To be recorded | Redirect-to-private, metadata, loop, and limit tests | Planned |
| SR-007 | TM-006 | Prevent slow or oversized targets from exhausting resources | `backend/internal/scanner/httpclient/client.go`, `backend/internal/config/config.go` | `TestNewRejectsUnsafeOptions`; `TestClientEnforcesHeaderAndBodyLimits`; timeout and response-closure tests; configuration validation tests; redirect limit remains Phase 7 | In progress |
| SR-008 | TM-004 | Prevent proxy settings from bypassing destination controls | `backend/internal/scanner/httpclient/client.go` | `TestClientIgnoresProxyEnvironmentAndDoesNotFollowRedirects`; review SR-005-02; human review pending | Implemented |
| SR-009 | TM-005 | Maintain TLS certificate and hostname verification | `backend/internal/scanner/httpclient/client.go` | `TestClientUsesHostnameForTLSVerification`; `TestClientRejectsUntrustedAndMismatchedTLSCertificates`; review SR-005-02; human review pending | Implemented |
| SR-010 | TM-013 | Ensure scanner traffic is identifiable and non-deceptive | `backend/internal/scanner/httpclient/client.go` | `TestClientDialsPinnedCandidatesAndPreservesHTTPIdentity`; scanner capability review; human review pending | Implemented |
| SR-011 | TM-007, TM-008 | Treat all remote response data as untrusted | To be recorded | Malicious header, cookie, URL, and certificate-field tests | Planned |
| SR-012 | TM-007 | Prevent stored and reflected cross-site scripting | To be recorded | Frontend rendering and output-encoding tests | Planned |
| SR-013 | TM-006, TM-007, TM-008 | Limit the size of stored and displayed untrusted values | To be recorded | Oversized field and truncation tests | Planned |
| SR-014 | TM-009 | Prevent storage or disclosure of complete cookie values | To be recorded | Database, API, logging, and report redaction tests | Planned |
| SR-015 | TM-015 | Keep secrets and credentials out of source control | `.gitignore`, `.env.example`, `.github/workflows/ci.yml` | Gitleaks 8.28.0 local workspace scan with `--no-git --redact`: no leaks found; CI execution pending | Implemented |
| SR-016 | TM-008, TM-009 | Use structured logs without sensitive or injectable content | To be recorded | CRLF injection and redaction tests | Planned |
| SR-017 | TM-014 | Prevent internal details from leaking through errors | `backend/internal/api/response.go`, `backend/internal/api/targets.go`, `frontend/src/api/client.ts` | `TestTargetErrorsAreSanitised`; request-envelope assertions in `TestTargetCreateRejectsInvalidRequests`; frontend raw-failure test | Implemented |
| SR-018 | TM-010 | Prevent SQL injection through parameterised database access | `backend/internal/target/repository.go` | `TestPhase2Database`, including create/list/get/delete; `go vet ./...`; repository query review confirmed pgx positional parameters | Implemented |
| SR-019 | TM-009 | Store only data required for analysis and reporting | `backend/migrations/00001_create_targets.sql`, `backend/internal/target/model.go` | `TestCreateParamsValidation`; `TestPhase2Database`; Phase 2 schema data-minimisation review | Implemented |
| SR-020 | TM-012 | Prevent cross-user and cross-organisation data access | To be recorded after authentication design | Negative authorisation and tenant-isolation tests | Deferred |
| SR-021 | TM-011 | Prevent spreadsheet formula execution in CSV exports | To be recorded | CSV tests for `=`, `+`, `-`, and `@` values | Planned |
| SR-022 | TM-007, TM-009, TM-014 | Generate reports without unsafe content or sensitive values | To be recorded | Report encoding, redaction, and script-injection tests | Planned |
| SR-023 | TM-006, TM-013 | Limit scanning abuse and repeated resource consumption | To be recorded | User, source, and per-target rate-limit tests | Planned |
| SR-024 | TM-006 | Isolate failed or malicious scans and support cancellation | `backend/internal/scanner/httpclient/client.go` | `TestClientEnforcesTimeoutsAndCancellation`; `TestClientClosesResponseConnection`; per-request transport review; controlled concurrency remains later scan-lifecycle work | In progress |
| SR-025 | TM-015, TM-016 | Run repeatable security and quality checks in CI | `.github/workflows/ci.yml`, `backend/go.mod`, `frontend/package.json` | Local Go and frontend formatting, vet/lint, type-check, test, build, dependency audit, Compose validation/build, and secret scan passed; hosted CI execution pending | Implemented |
| SR-026 | TM-016 | Require explicit review of security-sensitive code | Review records and pull-request evidence | Human review of scanner, TLS, output, and access-control code | Planned |
| SR-027 | TM-016 | Add regression tests for confirmed security defects | Relevant test files | Test demonstrating failure before correction and success after correction | Ongoing |
| SR-028 | TM-005, TM-015, TM-016 | Ensure security controls are enabled by default | Configuration and implementation files | Configuration tests and production review | Planned |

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
