# WebGuard Auditor — Security Requirements

## Purpose

This document defines the security requirements for WebGuard Auditor.

These requirements apply to the application, its scanner, API, frontend, database, reporting features, and development process.

Each requirement should be linked to:

- Relevant implementation files
- Automated tests
- Threat-model entries
- Review evidence

## 1. Authorised Use

### SR-001 — Target authorisation

The application must require users to confirm that they own or are explicitly authorised to assess a target before starting a scan.

**Verification**

- The frontend must prevent submission without confirmation.
- The backend must independently reject requests without confirmation.
- Automated tests must cover both cases.

### SR-002 — Defensive scope

The scanner must only perform passive or low-impact configuration checks.

It must not:

- Attempt exploitation
- Test credentials
- Bypass authentication
- Submit forms
- Execute JavaScript
- Perform directory enumeration
- Perform port scanning
- Upload payloads
- Evade rate limits or security controls

**Verification**

- Scanner methods must be limited to approved HTTP requests.
- Code review must confirm that no exploitation functionality exists.

## 2. URL and Destination Validation

### SR-003 — Allowed protocols

The scanner must accept only explicit `http://` and `https://` URLs.

It must reject:

- Unsupported schemes
- Missing schemes
- URLs containing embedded usernames or passwords
- Malformed hosts
- Control characters
- Excessively long URLs

**Verification**

- Unit tests must cover valid and invalid URL formats.
- The backend must perform authoritative validation.

### SR-004 — Private destination blocking

The scanner must not connect to:

- Loopback addresses
- Private IPv4 ranges
- Link-local addresses
- Multicast addresses
- Reserved addresses
- Unspecified addresses
- IPv6 unique-local addresses
- IPv4-mapped IPv6 representations of blocked addresses
- Cloud metadata services
- Localhost-style hostnames

**Verification**

- Table-driven tests must cover every blocked address category.
- Public addresses must be covered by positive tests.

### SR-005 — Safe DNS resolution

The scanner must resolve the target hostname before connecting and validate every returned IP address.

If any resolved address is blocked, the target must be rejected.

The final connection must use a previously validated IP address rather than triggering an uncontrolled second DNS lookup.

The original hostname must still be used for:

- TLS hostname verification
- HTTP host handling

**Verification**

- Tests must cover public-only, private-only, and mixed DNS responses.
- A code review must confirm that the connection cannot perform an uncontrolled second resolution.

### SR-006 — Redirect validation

Every redirect destination must be treated as a new untrusted target.

The scanner must:

- Parse the new URL
- Resolve relative redirects safely
- Reapply URL validation
- Reapply DNS and IP validation
- Block redirects to unsafe destinations
- Detect redirect loops
- Limit redirects to five

**Verification**

- Integration tests must cover redirects to loopback, private, link-local, and metadata addresses.
- Tests must cover excessive redirects and redirect loops.

## 3. Outbound Request Safety

### SR-007 — Request limits

Outbound requests must use strict limits.

Required controls:

- Connection timeout
- TLS handshake timeout
- Response-header timeout
- Overall scan timeout
- Maximum response-header size
- Maximum response-body size
- Maximum redirect count

**Verification**

- Tests must simulate slow and oversized responses.
- Configuration values must be documented and centrally managed.

### SR-008 — Proxy restrictions

The scanner must not automatically inherit proxy settings from the host environment.

This prevents requests from being silently routed through unintended internal proxies.

**Verification**

- Tests must confirm that proxy environment variables are ignored.
- The HTTP transport configuration must be reviewed.

### SR-009 — TLS verification

TLS certificate verification must remain enabled.

The application must not provide a production option that disables TLS verification.

Certificate validation failures must be reported safely as findings or scan errors.

**Verification**

- Tests must cover hostname mismatch and untrusted certificates.
- Code review must confirm that insecure TLS options are not enabled.

### SR-010 — Identifiable scanner traffic

The scanner must use a clear, non-deceptive user agent.

Example:

```
WebGuard-Auditor/0.1 authorised-security-assessment
```

The scanner must not attempt to hide its identity or imitate unrelated browsers or services.

## 4. Untrusted Response Handling

### SR-011 — Treat target responses as untrusted

All data returned by scanned targets must be treated as untrusted, including:

- URLs
- Header names
- Header values
- Cookie names
- Redirect locations
- Certificate metadata
- Server banners
- Error messages

The application must not execute or directly render target-provided content.

### SR-012 — Output encoding

Target-controlled data displayed in the frontend must be safely encoded.

The application must not use unsafe HTML rendering for target responses.

**Verification**

- Frontend tests must include HTML and script-like header values.
- Code review must confirm that unsafe HTML insertion is not used.

### SR-013 — Data length limits

The application must apply reasonable length limits before storing or displaying:

- URLs
- Headers
- Cookie names
- Certificate fields
- Evidence
- Error messages

Oversized data must be truncated or rejected safely.

**Verification**

- Tests must cover oversized target-controlled values.
- Truncation must be visible and must not corrupt stored data.

## 5. Cookie and Sensitive Data Protection

### SR-014 — Cookie value redaction

The application must never store or display complete cookie values.

Cookie values must either be omitted or irreversibly redacted before storage.

Cookie names and attributes may be stored where required for analysis.

**Verification**

- Tests must confirm that full values do not appear in:
  - Database records
  - Logs
  - API responses
  - Reports

### SR-015 — Secret protection

Secrets, credentials, API keys, and database passwords must not be committed to source control.

Secrets must be supplied through environment variables or an approved secrets-management system.

**Verification**

- Secret scanning must run in CI.
- `.env.example` must contain placeholders only.

## 6. Logging and Error Handling

### SR-016 — Structured logging

The application must use structured logs.

Logs should include:

- Request identifiers
- Scan identifiers
- Event type
- Sanitised error category
- Duration

Logs must not contain:

- Full cookie values
- Credentials
- Secrets
- Raw authentication tokens
- Unsanitised target-controlled line breaks

### SR-017 — Error sanitisation

User-facing errors must not expose:

- Stack traces
- Internal file paths
- Database details
- Internal network addresses
- Raw dependency errors
- Sensitive DNS resolution details

Detailed technical errors may be logged only after sanitisation.

**Verification**

- API tests must confirm that internal errors return a standard safe error format.

## 7. Data Storage and Access

### SR-018 — Parameterised database access

All database queries must use parameterised statements or an approved query abstraction.

User-controlled values must never be concatenated into SQL strings.

**Verification**

- Code review must inspect repository and query code.
- Static analysis should run where practical.

### SR-019 — Data minimisation

The application must store only data required for analysis, reporting, comparison, or auditing.

It should avoid storing:

- Full response bodies
- Full cookie values
- Authentication tokens
- Unnecessary query parameters
- Sensitive target data unrelated to findings

### SR-020 — Access control before shared deployment

Before the application is deployed for multiple users or organisations, it must implement:

- Authentication
- Object-level authorisation
- Organisation separation
- Scan access controls
- Export access controls
- Administrative audit logging

No user must be able to access another organisation's data by changing an identifier.

## 8. Export Security

### SR-021 — CSV injection prevention

CSV exports must neutralise cells that could be interpreted as spreadsheet formulas.

Special handling is required for values beginning with characters such as:

- `=`
- `+`
- `-`
- `@`

**Verification**

- Unit tests must include malicious formula-style values.

### SR-022 — Safe report generation

Reports must safely encode target-controlled data.

Reports must not:

- Embed executable scripts
- Render raw target HTML
- Include full cookie values
- Include internal application errors
- Include secrets

## 9. Application Availability and Abuse Prevention

### SR-023 — Rate limiting

The application must apply rate limits to authentication attempts and scan
submission. Authentication limits must consider both the direct source IP and
normalised account identifier without allowing failed attempts to lock out a
valid credential.

Scan limits should consider:

- User
- Source IP
- Target
- Time window

Repeated scanning of the same target must be restricted through a configurable cooldown.

Rate-limit state must be bounded. Forwarded client-address headers must not be
trusted unless a trusted-proxy boundary is explicitly configured.

**Verification**

- Tests must cover login failure limits, successful-login availability, direct
  peer address handling, user/source/target scan dimensions, cooldowns, expiry,
  and bounded state.

### SR-024 — Resource isolation

A failed, slow, or malicious target must not crash the API or block unrelated scans indefinitely.

The scanner must support:

- Request cancellation
- Scan deadlines
- Safe error recovery
- Controlled concurrency

**Verification**

- Integration tests must cover timeouts and failed targets.

## 10. Secure Development Requirements

### SR-025 — Automated security checks

The CI pipeline should include:

- Formatting
- Linting
- Type-checking
- Unit tests
- Integration tests
- Secret scanning
- Dependency vulnerability scanning
- Static analysis
- Container scanning where applicable

Security checks must fail the build when configured severity thresholds are exceeded.

### SR-026 — Security-sensitive code review

The following components require explicit review before release:

- URL parsing
- IP classification
- DNS resolution
- Validated outbound connections
- Redirect handling
- TLS configuration
- Authentication and authorisation
- Output encoding
- Cookie redaction
- Export sanitisation

AI-generated code must not be treated as reviewed solely because another AI agent inspected it.

### SR-027 — Regression testing

Every confirmed security defect must result in a regression test where technically practical.

The test should fail before the fix and pass after the fix.

### SR-028 — Secure defaults

Security controls must be enabled by default.

The application must not rely on users enabling protections such as:

- TLS verification
- SSRF blocking
- Request limits
- Output encoding
- Secret redaction

Development-only unsafe settings must not be available in production configuration.

## 11. Security Requirement Status

Use the following statuses when tracking implementation:

- Planned
- In progress
- Implemented
- Verified
- Blocked
- Deferred

A requirement should be marked Verified only when:

- The implementation exists
- Relevant automated tests pass
- Required manual review has been completed
- Known limitations are documented
