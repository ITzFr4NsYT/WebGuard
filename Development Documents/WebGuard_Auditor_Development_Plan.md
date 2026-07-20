# WebGuard Auditor — Development Plan

## Purpose

This document divides development of WebGuard Auditor into manageable phases.

Each phase should:

1. Have a narrow objective.
2. Produce a working and testable increment.
3. Include relevant security checks.
4. Update `HANDOFF.md` before the session ends.
5. Be reviewed before the next phase begins.

The AI agent must not automatically begin the next phase after completing the current one.

Security-sensitive work should be divided into smaller sessions where necessary.

## Phase 1 — Repository Foundation

### Objective

Create the initial development environment and application structure without implementing scanner functionality.

### Deliverables

- Go backend
- React, TypeScript, and Vite frontend
- PostgreSQL service
- Docker Compose environment
- Backend configuration loading
- Backend liveness endpoint
- Backend readiness endpoint
- Basic frontend application shell
- Formatting and linting configuration
- Backend and frontend test setup
- Root documentation and local setup instructions

### Do not implement

- Target submission
- DNS resolution
- Outbound HTTP requests
- Scanning
- Security rules
- Authentication
- Reports

### SSDLC activities

- Confirm repository contains no committed secrets.
- Add `.env.example` with placeholders only.
- Add secret and dependency scanning where practical.
- Review dependencies before adding them.
- Update the traceability matrix only where genuine evidence exists.

### Completion criteria

- Frontend and backend start successfully.
- PostgreSQL is available through Docker Compose.
- Readiness reflects database availability.
- Formatting, linting, tests, and builds pass.
- No scanner or outbound networking code exists.
- `HANDOFF.md` reflects the verified repository state.

## Phase 2 — Database Foundation and Target Model

### Objective

Introduce versioned database migrations and the model used to register authorised scan targets.

### Deliverables

- Database migration framework
- Target database table
- Target backend model
- Target repository layer
- Public target identifiers
- Created and updated timestamps
- Authorisation-confirmation field

### Suggested target fields

- ID
- Display name
- Original URL
- Normalised URL
- Hostname
- Environment
- Owner
- Authorisation confirmed
- Created timestamp
- Updated timestamp

### SSDLC activities

- Use parameterised database access.
- Apply database constraints to required fields.
- Avoid storing credentials embedded in URLs.
- Review the schema for data minimisation.
- Add repository-layer tests.

### Completion criteria

- Migrations apply and roll back successfully.
- Target records can be created and retrieved through the repository layer.
- Authorisation confirmation cannot be omitted.
- No scanner functionality exists.
- Database tests pass.

## Phase 3 — Target Validation and API

### Objective

Create safe target registration through the backend API and frontend.

This phase performs syntax validation only. It must not make DNS or HTTP requests.

### Deliverables

- URL parsing and normalisation
- Typed validation errors
- Target creation endpoint
- Target listing endpoint
- Target retrieval endpoint
- Target deletion endpoint
- Standard API error envelope
- Target submission form
- Authorisation acknowledgement
- Frontend validation and error handling

### URL validation requirements

- Require explicit `http://` or `https://`.
- Reject unsupported schemes.
- Reject embedded credentials.
- Reject malformed hostnames.
- Reject control characters.
- Apply a maximum URL length.
- Remove URL fragments.
- Normalise host casing.
- Handle internationalised domain names safely.

### SSDLC activities

- Link implementation to SR-001, SR-003, SR-017, and SR-018.
- Test malicious and malformed inputs.
- Confirm backend validation remains authoritative.
- Review API errors for information leakage.

### Completion criteria

- A user can register an authorised target.
- Invalid or unauthorised submissions are rejected.
- No DNS lookup or outbound connection occurs.
- API and frontend tests pass.
- Relevant traceability entries are updated.

## Phase 4 — IP Classification

### Objective

Build a deterministic module that decides whether an IP address is safe for public outbound scanning.

This phase must not perform DNS resolution or HTTP requests.

### Deliverables

- IPv4 and IPv6 parsing
- Address normalisation
- Blocked-address classification
- Reason codes for blocked addresses
- Comprehensive table-driven tests

### Blocked address categories

- Loopback
- Private
- Link-local
- Multicast
- Unspecified
- Reserved
- Documentation ranges
- Benchmark ranges
- Carrier-grade NAT
- IPv6 unique-local
- IPv4-mapped IPv6 forms of blocked IPv4 addresses
- Known cloud metadata addresses

### SSDLC activities

- Link implementation to SR-004 and TM-001.
- Verify classifications against standard library behaviour and authoritative range definitions.
- Perform a separate adversarial review.
- Add tests before integrating the module into network code.

### Completion criteria

- Every blocked category has negative tests.
- Representative public addresses have positive tests.
- The module performs no network operations.
- Review findings are resolved or documented.

## Phase 5 — DNS Resolution and Destination Validation

### Objective

Resolve target hostnames and return only validated connection candidates.

This phase must not yet expose public scan functionality.

### Deliverables

- DNS resolver interface
- Production resolver with timeout
- Test resolver
- Destination-validation service
- Validation of every returned IP
- Rejection of mixed public and blocked responses
- Typed DNS and destination errors
- Preservation of original hostname for TLS and HTTP handling

### Critical security requirement

The later HTTP connection must not independently resolve the hostname after validation.

### SSDLC activities

- Link implementation to SR-005, TM-001, and TM-002.
- Test public-only, private-only, mixed, empty, and failed DNS responses.
- Review potential DNS rebinding and time-of-check/time-of-use weaknesses.
- Document assumptions about DNS caching and connection behaviour.

### Completion criteria

- Unsafe DNS responses are rejected.
- Validated connection candidates are returned.
- Tests prove mixed DNS responses are rejected.
- No HTTP request is made.
- Security review is recorded.

## Phase 6 — Safe Outbound HTTP Client

### Objective

Create an HTTP client that connects only to validated destinations.

Redirects must remain disabled during this phase.

### Deliverables

- Custom outbound transport
- Connection using validated IP addresses
- Preserved hostname for TLS verification
- Disabled environment proxy inheritance
- Identifiable scanner user agent
- Connection timeout
- TLS handshake timeout
- Response-header timeout
- Overall request deadline
- Response-header limit
- Response-body limit
- Request cancellation
- Safe error categories

### Allowed methods

- GET
- HEAD
- Controlled OPTIONS requests may be added later for CORS assessment.

### SSDLC activities

- Link implementation to SR-007, SR-008, SR-009, SR-010, and SR-024.
- Test proxy environment variables.
- Test TLS verification.
- Test slow and oversized responses.
- Review for uncontrolled second DNS resolution.
- Review error messages and logs.

### Completion criteria

- The client connects using a validated address.
- TLS verification remains enabled.
- Proxy environment variables are ignored.
- Timeouts and size limits are enforced.
- Redirects are not followed.
- Tests and security review pass.

## Phase 7 — Safe Redirect Handling

### Objective

Support redirects while applying complete destination validation to every redirect hop.

### Deliverables

- Manual redirect handling
- Relative redirect resolution
- Per-hop URL validation
- Per-hop DNS and IP validation
- Maximum of five redirects
- Redirect-loop detection
- Redirect-chain recording
- HTTPS downgrade detection
- Cross-host redirect recording

### SSDLC activities

- Link implementation to SR-006 and TM-003.
- Test redirects to loopback, private, link-local, and metadata addresses.
- Test relative redirects.
- Test redirect loops.
- Test excessive redirect chains.
- Test HTTPS-to-HTTP downgrades.
- Perform a security review of the complete outbound path.

### Completion criteria

- Every redirect is revalidated.
- Unsafe redirects are blocked before connection.
- Redirect loops and limits fail safely.
- Every attempted hop is recorded appropriately.
- Critical and high security-review findings are resolved.

## Phase 8 — Scan Lifecycle and Persistence

### Objective

Create a complete scan workflow using the safe outbound scanner.

### Deliverables

- Scan database table
- HTTP transaction table
- Scan status model
- Scan creation endpoint
- Scan execution service
- Scan retrieval endpoint
- Transaction retrieval endpoint
- Sanitised scan errors
- Basic scan-results frontend page

### Suggested scan statuses

- Queued
- Running
- Completed
- Failed
- Cancelled

### SSDLC activities

- Minimise stored response data.
- Do not store response bodies unless explicitly required.
- Redact sensitive values before persistence.
- Use transactions for related database writes.
- Test failed and partial scans.
- Review log output.

### Completion criteria

- An authorised target can be scanned.
- Redirect transactions are persisted.
- Scan failures do not crash the application.
- Scan results can be retrieved.
- No security-header rules are required yet.

## Phase 9 — Rules Engine Foundation

### Objective

Build a deterministic and versioned rules engine before implementing individual checks.

### Deliverables

- Rule interface
- Rule metadata structure
- Rule identifiers
- Rule versions
- Finding structure
- Severity and confidence types
- Rule registry
- Rule execution service
- Finding persistence
- Unit-test helpers

### Every finding must include

- Rule ID
- Rule version
- Title
- Category
- Severity
- Confidence
- Affected URL
- Evidence
- Explanation
- Impact
- Remediation
- References

### SSDLC activities

- Ensure historical findings preserve rule versions.
- Prevent silent mutation of past results.
- Require evidence for every finding.
- Avoid unsupported exploitability claims.
- Test malformed and absent input.

### Completion criteria

- A sample deterministic rule can execute and create a finding.
- Rule versions are stored.
- Findings retain their evidence.
- Rules can be tested without real network access.

## Phase 10 — Basic Header and Transport Checks

### Objective

Implement the first useful security checks using the rules engine.

### Checks

- HTTPS enforcement
- HTTPS downgrade redirects
- HSTS presence
- HSTS syntax
- HSTS max-age
- X-Content-Type-Options
- Referrer-Policy
- Framing protection
- Server disclosure
- X-Powered-By disclosure

### SSDLC activities

- Link rules to relevant security requirements and threats.
- Test strong, weak, missing, malformed, and conflicting values.
- Keep severities proportional.
- Avoid treating missing headers as proof of exploitability.
- Review remediation guidance for technical accuracy.

### Completion criteria

- Rules produce structured findings.
- Evidence shows the exact observed values.
- Missing and malformed headers are handled safely.
- Finding tests pass.
- Results appear in the frontend.

## Phase 11 — Content Security Policy Analysis

### Objective

Implement CSP parsing and a focused set of reliable CSP checks.

### Deliverables

- CSP header parser
- Support for enforced and report-only policies
- Directive parsing
- Duplicate-directive handling
- CSP findings
- CSP-specific tests

### Initial checks

- Missing enforced CSP
- Report-only policy without enforcement
- Missing default-src
- Missing object-src
- Missing base-uri
- Missing frame-ancestors
- Use of unsafe-inline
- Use of unsafe-eval
- Wildcard sources
- Plain HTTP sources
- Overly broad scheme sources
- Duplicate directives
- Invalid or suspicious syntax

### SSDLC activities

- Treat CSP as defence in depth.
- Do not claim weak CSP proves XSS.
- Test multiple CSP headers and malformed policies.
- Review parser behaviour for ambiguity and denial-of-service risks.

### Completion criteria

- CSP policies are parsed deterministically.
- Findings include directive-level evidence.
- Malformed policies do not crash the scanner.
- Tests cover realistic and adversarial policies.

## Phase 12 — Cookie Security Analysis

### Objective

Parse Set-Cookie headers and evaluate cookie protection attributes without exposing cookie values.

### Deliverables

- Cookie parser
- Cookie observation model
- Irreversible value redaction
- Cookie security rules
- Cookie findings UI
- Cookie-related tests

### Checks

- Missing Secure
- Missing HttpOnly
- Missing SameSite
- SameSite=None without Secure
- Broad Domain
- Broad Path
- `__Secure-` prefix violations
- `__Host-` prefix violations
- Duplicate cookie names with conflicting scope

### SSDLC activities

- Link implementation to SR-014, SR-019, and TM-009.
- Verify values never appear in logs, database records, API responses, or reports.
- Use confidence ratings when cookie sensitivity is uncertain.
- Test malformed and conflicting attributes.

### Completion criteria

- Complete cookie values are never persisted or returned.
- Cookie findings include attributes and source URL.
- Redaction tests pass across all output paths.
- Manual inspection confirms no token leakage.

## Phase 13 — Controlled CORS Analysis

### Objective

Add limited, controlled CORS behaviour testing.

### Deliverables

- Controlled Origin request support
- Optional preflight request support
- CORS response comparison
- CORS findings
- Context-sensitive severity logic
- CORS tests

### Controlled origins

- No Origin
- `Origin: https://attacker.invalid`
- Optionally `Origin: null`

### Checks

- Wildcard allowed origin
- Arbitrary-origin reflection
- Credentials enabled
- Missing `Vary: Origin`
- Broad allowed methods
- Broad allowed headers
- Inconsistent preflight behaviour

### SSDLC activities

- Restrict methods and request count.
- Do not classify wildcard CORS as critical by itself.
- Consider whether credentials and sensitive content are involved.
- Test target-controlled CORS values as untrusted input.

### Completion criteria

- CORS checks remain low-impact.
- Findings explain contextual limitations.
- The scanner sends only documented controlled requests.
- Tests cover public and credentialed configurations.

## Phase 14 — TLS Certificate Analysis

### Objective

Collect and assess basic TLS certificate metadata.

### Deliverables

- Certificate observation model
- Hostname verification result
- Validity-period checks
- Expiry checks
- Issuer and subject metadata
- DNS name collection
- Signature and public-key metadata where available
- TLS findings

### Checks

- Expired certificate
- Not-yet-valid certificate
- Hostname mismatch
- Untrusted certificate chain
- Self-signed certificate
- Approaching expiry
- Reliably detectable weak algorithms

### SSDLC activities

- Keep TLS verification enabled.
- Safely handle malformed certificate data.
- Apply length limits to certificate fields.
- Avoid presenting this as a full cipher-suite assessment.

### Completion criteria

- Certificate failures are reported safely.
- TLS verification remains enabled.
- Metadata is stored with reasonable limits.
- Relevant tests pass.

## Phase 15 — Scoring and Results Interface

### Objective

Create a clear analyst-facing results experience.

### Deliverables

- Overall configuration-posture score
- Category scores
- Transparent score deductions
- Findings table
- Severity and category filters
- Finding detail view
- Redirect-chain view
- Cookie summary
- TLS summary
- Clear tool limitations

### Categories

- Transport security
- Browser protections
- Cookie security
- Cross-origin security
- Information exposure
- TLS configuration

### SSDLC activities

- Version the scoring model.
- Avoid double-penalising the same root issue.
- Ensure target-controlled values are safely rendered.
- Add stored-XSS tests.
- Review accessibility and error states.

### Completion criteria

- Users can understand why points were deducted.
- Every finding links to evidence and remediation.
- Malicious target values are displayed as text, never executed.
- Frontend tests pass.

## Phase 16 — Scan History and Comparison

### Objective

Allow users to understand security changes over time.

### Deliverables

- Scan-history view
- Scan-comparison service
- New findings
- Resolved findings
- Changed findings
- Unchanged findings
- Header-value changes
- Cookie-attribute changes
- Redirect changes
- Certificate changes
- Score movement

### SSDLC activities

- Use stable rule identifiers and versions.
- Avoid incorrectly matching unrelated findings.
- Preserve historical evidence.
- Test comparisons across rule-version changes.

### Completion criteria

- Two scans of the same target can be compared.
- New and resolved findings are classified deterministically.
- Historical results are not altered by newer rule definitions.
- Comparison tests pass.

## Phase 17 — Export and Reporting

### Objective

Provide safe, useful result exports.

### Deliverables

- JSON export
- CSV findings export
- Printable HTML report
- Executive summary section
- Technical findings section
- Methodology and limitation statements

### SSDLC activities

- Link implementation to SR-021, SR-022, and TM-011.
- Neutralise CSV formula injection.
- Encode target-controlled report values.
- Exclude cookie values and internal errors.
- Test malicious export content.

### Completion criteria

- JSON export preserves structured evidence.
- CSV export safely handles formula-like values.
- HTML reports contain no executable target content.
- Redaction and export tests pass.

## Phase 18 — Demonstration Target

### Objective

Create a controlled local website for repeatable development, testing, and demonstration.

### Suggested profiles

- `/profile/secure`
- `/profile/missing-headers`
- `/profile/weak-hsts`
- `/profile/weak-csp`
- `/profile/insecure-cookie`
- `/profile/permissive-cors`
- `/profile/information-disclosure`
- `/profile/redirect-chain`
- `/profile/mixed-issues`

### Deliverables

- Dockerised demonstration target
- Documented intentional weaknesses
- Stable test fixtures
- Secure comparison profile
- Integration with automated tests

### SSDLC activities

- Keep the target isolated from production.
- Include no real secrets.
- Ensure weaknesses are deliberate and documented.
- Prevent accidental exposure if deployed.

### Completion criteria

- Each profile produces expected findings.
- The secure profile removes expected findings.
- Tests do not depend on external websites.
- The demonstration can show before-and-after improvement.

## Phase 19 — Authentication and Access Control

### Objective

Add authentication and object-level authorisation before any shared deployment.

This phase may be deferred for a local-only prototype.

### Deliverables

- User authentication
- Protected routes
- Target ownership
- Scan ownership
- Export access checks
- Organisation separation if required
- Administrative audit events
- Negative access-control tests

### SSDLC activities

- Link implementation to SR-020 and TM-012.
- Threat-model authentication and session handling.
- Test direct identifier manipulation.
- Review cross-user and cross-organisation isolation.
- Protect administrative actions.

### Completion criteria

- Unauthenticated access is blocked.
- Users cannot access another user's targets, scans, or reports.
- Negative authorisation tests pass.
- Manual access-control review is complete.

## Phase 20 — CI/CD Security Gates

### Objective

Complete the automated secure-development pipeline.

### Deliverables

- Backend formatting and linting
- Frontend formatting, linting, and type-checking
- Unit tests
- Integration tests
- End-to-end tests
- Static analysis
- Secret scanning
- Dependency scanning
- Container scanning
- SBOM generation where practical
- Build artefact validation

### SSDLC activities

- Define meaningful failure thresholds.
- Document accepted or ignored findings.
- Avoid disabling controls merely to obtain a green build.
- Pin important dependencies and base images.

### Completion criteria

- Required checks run automatically.
- Meaningful security failures block the build.
- Scanner security regression tests run in CI.
- Current results are documented.

## Phase 21 — Final Security Hardening

### Objective

Perform a full security review of the completed application.

### Review areas

- SSRF
- DNS rebinding
- Redirect SSRF
- TLS verification
- Proxy inheritance
- Request limits
- Rate limiting
- Stored XSS
- Log injection
- CSV injection
- Cookie redaction
- SQL injection
- Error leakage
- Authentication
- Object-level authorisation
- Dependency and container risk
- Deployment configuration

### Deliverables

- Updated threat model
- Updated security requirements
- Updated traceability matrix
- Security review findings
- Regression tests for confirmed defects
- Documented residual risks

### Completion criteria

- Critical and high findings are resolved.
- Remaining risks are documented and accepted.
- Security-sensitive controls have implementation and test evidence.
- Traceability statuses accurately reflect the repository.

## Phase 22 — Release Preparation and Demonstration

### Objective

Prepare the project for its internship demonstration and controlled release.

### Deliverables

- Clean setup instructions
- Architecture diagram
- Security data-flow diagram
- Demonstration script
- Example reports
- Release configuration
- Release security checklist
- Known limitations
- Future-development roadmap

### Suggested demonstration flow

1. Explain the problem being solved.
2. Show the system architecture and trust boundaries.
3. Scan the intentionally weak demonstration profile.
4. Review evidence-based findings.
5. Show SSRF protections rejecting an unsafe target.
6. Scan the secure profile.
7. Compare the two scans.
8. Export a report.
9. Show the threat model and security traceability matrix.
10. Explain how AI-assisted code was verified and secured.

### Completion criteria

- A clean environment can run the project using documented steps.
- The demonstration does not depend on third-party websites.
- All required checks pass.
- Known limitations and residual risks are clearly stated.
- The SSDLC evidence is complete and consistent.

## Recommended Session Size

A phase does not need to equal one Cursor session.

Use one session for a phase only when the work is small and low-risk.

Split phases further when they involve:

- Outbound networking
- DNS
- SSRF controls
- Redirect handling
- TLS
- Authentication
- Authorisation
- Complex parsers
- Database migrations
- Export sanitisation

A good AI-agent session should generally contain:

- One narrow objective
- A small number of related files
- Explicit acceptance criteria
- Relevant tests
- A final review
- A completed `HANDOFF.md`

## Phase Transition Rule

Before starting the next phase:

1. Inspect the completed implementation.
2. Run all relevant checks.
3. Resolve failures introduced by the phase.
4. Review affected security requirements.
5. Review affected threats.
6. Update the security traceability matrix.
7. Update `HANDOFF.md`.
8. Commit the completed work.
9. Begin the next phase only in a new, explicitly assigned session.

A phase must not be treated as complete merely because code was generated. It is complete only when its behaviour has been tested and its security implications have been reviewed.
