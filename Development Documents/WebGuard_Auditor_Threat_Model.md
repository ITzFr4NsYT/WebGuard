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

### TB-04 — External target to backend

HTTP headers, cookies, redirect locations, TLS certificate fields, status codes, and response data are controlled by the scanned target.

All returned data must be treated as hostile.

### TB-05 — Backend to database

Data written to the database may contain user-controlled or target-controlled values.

Queries must be parameterised and stored data must be minimised.

### TB-06 — Stored data to user-facing output

Previously stored malicious values may later be displayed in the frontend or included in exports and reports.

Output encoding and export sanitisation are required.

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

Implemented; human review pending. URL policy, IP classification, timeout-bounded DNS
resolution, all-address destination validation, and pinned connections are
integrated into scan orchestration for the initial URL and every redirect.
Manual review of the Phase 7–8 diff remains pending before Verified status.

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

Implemented; human review pending. The scan pipeline creates a fresh validated
snapshot per hop; the outbound client copies and revalidates it, dials only its
candidates, and retains the hostname for TLS and HTTP. Rebinding,
candidate-mutation, and redirect integration tests pass. Manual review remains
pending.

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

Implemented; human review pending. Automatic following remains disabled; the manual
follower resolves relative locations, canonicalises and revalidates every hop,
blocks unsafe destinations before the HTTP client, detects loops, and follows
at most five redirects. Redirect SSRF tests and review SR-006-01 are recorded;
manual review remains pending.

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

Implemented; human review pending. Environment proxy inheritance is disabled in the
single-hop client used by every orchestrated request and covered by regression
tests. Manual review remains pending.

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

Implemented; human review pending. Certificate and hostname verification remain
enabled in the integrated scan path, TLS uses the preserved hostname, and no
insecure TLS option exists. Manual review remains pending.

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

Implemented; human review pending. Per-request limits are supplemented by a
scan-wide deadline, five-redirect cap, canonical loop detection, cancellation,
response cleanup, panic recovery, and bounded process-local concurrency. Phase
11 CSP parsing additionally caps input at 16 headers per type, 8192 bytes per
header, 32768 total bytes, 128 directives per policy, 256 tokens per directive,
1024 bytes per token, and 128 diagnostics; every CSP rule is capped at 64
findings. A distributed deployment will require shared queue controls.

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

Implemented; human review pending. React renders transaction metadata and
findings as text. Rule inputs are cloned, and finding fields/evidence are
validated, control-stripped, bounded, and redacted before persistence. Phase 11
CSP findings describe a target's defence-in-depth configuration; they neither
execute browser behavior nor prove XSS. Hostile script- and image-like values
remain inert in frontend tests. Manual rendering review and a production CSP
for WebGuard itself remain pending.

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

Implemented; human review pending. Logs contain generated IDs, status, duration,
and fixed event names rather than target-controlled response fields. Phase 11
CSP diagnostics and findings strip controls, bound retained text, and use the
existing secret-like evidence redaction boundary; evaluator failures do not
expose raw errors. Logging controls must be revisited when reports are added;
manual review remains pending.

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

Implemented for scan and finding persistence; human review pending. Cookie,
authentication, API-key, token, secret, and password-like finding evidence is
redacted; response bodies and URL query values are omitted. Phase 11 CSP
evidence also redacts nonce and hash payloads, URL queries and fragments,
credentials, and secret-like text. The findings API returns only the validated
persisted model. Reports remain unimplemented and are a later threat-model
checkpoint.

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

Implemented for current repositories; human review pending. Target, scan,
transaction, and finding writes use pgx positional parameters, constrained
identifiers, PostgreSQL integration tests through migration 3, and static
analysis. Phase 10 finding retrieval and production-rule persistence are
covered by repository/API tests.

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

Planned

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

Deferred until shared deployment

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

Planned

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

Implemented for current target and scan paths; human review pending. Stable
envelopes and persisted scan categories omit dependency, URL, address,
database, panic, and raw rule-evaluation details. Rule errors are reduced to a
fixed category plus validated rule ID/version. The Phase 10 findings GET API
uses sanitised not-found, malformed-ID, and internal-error responses; manual
review remains pending.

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

Implemented; human review and hosted verification remain pending. Lock files,
pinned build inputs, local module verification, frontend audit, and Gitleaks
checks are present. `govulncheck` was not rerun successfully for Phase 11 and
remains blocked from the baseline Windows sandbox attempt; it is not a pass.
Container vulnerability scanning also remains unconfigured, so this threat is
not Mitigated.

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

Ongoing; Phase 11 human review pending. The bounded deterministic CSP parser and
13 CSP rules have focused multi-header, duplicate, malformed-input, bounds,
redaction, cancellation, and adversarial-input tests plus dedicated AI security
review record SR-026-03, which found no medium, high, or critical issues. This
does not replace required human review. Phase 11 is complete; Phase 12 is next
in the plan but is not assigned, and the stop-at-phase-boundary rule remains in
force.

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
- **Implemented** — Controls exist and relevant automated tests pass, but
  required human review is incomplete.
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
