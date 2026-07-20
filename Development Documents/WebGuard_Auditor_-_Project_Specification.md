# WebGuard Auditor — Project Specification

## 1. Agent Instructions

You are acting as a senior full-stack software engineer and application security engineer.

Your task is to design and implement WebGuard Auditor, a defensive web security configuration auditing platform.

Work incrementally. Do not attempt to generate the entire application in one change.

For every task:

1. Inspect the existing repository before making changes.
2. Explain the intended implementation briefly.
3. Make the smallest coherent change that satisfies the requirement.
4. Add or update automated tests.
5. Run relevant formatting, linting, type-checking and tests.
6. Report what changed, what was verified and any remaining risks.
7. Never claim that a security control is complete without tests demonstrating its expected behaviour.

Treat all URLs, HTTP responses, headers, cookies, certificates, DNS results and imported data as untrusted input.

Security-sensitive code, particularly outbound networking and SSRF prevention, must be written conservatively and clearly. Avoid clever abstractions that make security behaviour difficult to audit.

Do not implement exploitation, authentication bypass, credential testing, stealth scanning, port scanning, broad internet scanning or vulnerability payload delivery.

## 2. Project Overview

**Project name:** WebGuard Auditor

**Project type:** Defensive web security configuration auditing platform.

### Purpose

WebGuard Auditor assesses authorised public websites for observable security configuration weaknesses. The application sends controlled HTTP and HTTPS requests to a supplied target, records relevant response information and evaluates the target using a deterministic rules engine.

The tool focuses on:

- HTTP security headers
- Content Security Policy
- Cookie security attributes
- HTTPS enforcement
- Redirect behaviour
- Cross-Origin Resource Sharing
- TLS certificate metadata
- Browser isolation headers
- Information-disclosure headers
- Configuration changes between scans

The platform must present evidence-based findings, explain why each configuration may be weak and provide practical remediation guidance.

The application is not a replacement for:

- Penetration testing
- Dynamic application security testing
- Vulnerability scanning
- Source-code review
- Authenticated application testing
- Manual security assessment

It evaluates externally observable web security configuration only.

## 3. Intended Users

The initial users are:

- Cybersecurity analysts
- Penetration testers
- Vulnerability-management teams
- Web developers
- DevOps engineers
- System administrators
- Security consultants

The system should support authorised assessments of:

- Organisation-owned websites
- Client websites where explicit permission has been provided
- Development and staging environments
- Local demonstration applications

## 4. Primary Use Cases

### 4.1 Run a scan

A user submits an authorised HTTP or HTTPS URL.

The application:

1. Validates the target.
2. Resolves its hostname.
3. Blocks unsafe destinations.
4. Performs a controlled request.
5. Records the redirect chain.
6. Collects relevant response metadata.
7. Evaluates the results against deterministic rules.
8. Stores the scan.
9. Displays structured findings.

### 4.2 Review findings

A user can inspect:

- Finding title
- Category
- Severity
- Confidence
- Affected URL
- Exact evidence
- Technical explanation
- Security impact
- Recommended remediation
- Reference material
- Rule identifier
- Rule version

### 4.3 Compare scans

A user can compare two scans of the same target and identify:

- New findings
- Resolved findings
- Unchanged findings
- Severity changes
- Header value changes
- Cookie configuration changes
- Redirect-chain changes
- TLS certificate changes
- Overall posture changes

### 4.4 Export results

A user can export scan results as:

- JSON
- CSV
- Printable HTML report

PDF export is optional and should not be part of the first implementation milestone.

## 5. Authorised Scope

This is a defensive security tool.

The application may assess only:

- Targets owned by the operator
- Targets the operator is explicitly authorised to assess
- Local or synthetic targets created for development and demonstration

The user interface must display an authorisation acknowledgement before a scan can be submitted.

Example acknowledgement:

> I confirm that I own this target or have explicit authorisation to assess it.

The application must not:

- Exploit discovered weaknesses
- Attempt authentication bypass
- Test credentials
- Brute-force endpoints
- Perform directory enumeration
- Crawl an entire application
- Execute JavaScript from the target
- Submit forms
- Upload payloads
- Attempt command injection
- Perform SQL injection testing
- Perform broad or stealthy internet scanning
- Evade target rate limits or security controls
- Access private or internal network services
- Access cloud metadata services
- Follow redirects to unsafe destinations

## 6. MVP Scope

The minimum viable product must include:

1. Target submission
2. Authorisation confirmation
3. SSRF-safe URL validation
4. Controlled HTTP and HTTPS requests
5. Redirect-chain recording
6. HTTP response-header collection
7. Security-header evaluation
8. Content Security Policy evaluation
9. Cookie attribute evaluation
10. Basic CORS evaluation
11. TLS certificate metadata collection
12. Information-disclosure checks
13. Structured findings
14. Category-based posture scoring
15. Scan history
16. Scan comparison
17. JSON and CSV export
18. Automated tests
19. Docker-based local development
20. A deliberately misconfigured test website

## 7. Out of Scope for the MVP

Do not implement the following unless the core MVP is complete and explicitly approved:

- Authenticated scanning
- Browser automation
- JavaScript execution
- Full website crawling
- Port scanning
- Subdomain discovery
- DNS enumeration
- Technology fingerprinting beyond passive headers
- CVE detection
- Exploit verification
- WAF bypass testing
- Credential testing
- Form submission
- Screenshot capture
- Malware analysis
- External threat-intelligence enrichment
- AI-generated findings
- Large-scale scheduled scanning
- Multi-region scanning infrastructure
- Public anonymous access

## 8. Recommended Technology Stack

### Frontend

- React
- TypeScript
- Vite
- A maintainable component library
- A typed API client

### Backend

**Preferred:**

- Go
- Standard net/http primitives where practical
- A lightweight HTTP routing library if required

**Acceptable alternative:**

- Python with FastAPI

Do not mix multiple backend languages without a clear requirement.

### Database

- PostgreSQL

### Local development

- Docker
- Docker Compose

### Testing

**Frontend:**

- Vitest
- React Testing Library
- Playwright for selected end-to-end tests

**Backend:**

- Native language testing framework
- Table-driven unit tests
- Integration tests
- Test containers or a dedicated test database where appropriate

## 9. High-Level Architecture

```
React frontend
 |
 | HTTPS / JSON API
 v
Backend API
 |
 +---- Target validation
 |
 +---- Scan orchestration
 |
 +---- Safe HTTP client
 |
 +---- Rule engine
 |
 +---- Report generation
 |
 +---- Audit logging
 |
 v
PostgreSQL
```

For the MVP, scans may run synchronously only if strict timeouts keep request duration manageable.

A background worker may be introduced if scan execution becomes too slow or operationally complex.

Do not introduce a message queue before it is required.

## 10. Suggested Repository Structure

```
/
├── AGENTS.md
├── README.md
├── SECURITY.md
├── THREAT_MODEL.md
├── AI_DEVELOPMENT_LOG.md
├── docker-compose.yml
├── frontend/
│ ├── src/
│ │ ├── api/
│ │ ├── components/
│ │ ├── features/
│ │ │ ├── targets/
│ │ │ ├── scans/
│ │ │ ├── findings/
│ │ │ └── reports/
│ │ ├── pages/
│ │ ├── types/
│ │ └── utils/
│ └── tests/
├── backend/
│ ├── cmd/
│ │ └── api/
│ ├── internal/
│ │ ├── api/
│ │ ├── audit/
│ │ ├── config/
│ │ ├── database/
│ │ ├── findings/
│ │ ├── reports/
│ │ ├── rules/
│ │ ├── scanner/
│ │ │ ├── dns/
│ │ │ ├── httpclient/
│ │ │ ├── redirects/
│ │ │ ├── tls/
│ │ │ └── validation/
│ │ └── scoring/
│ ├── migrations/
│ └── tests/
└── demo-target/
 ├── Dockerfile
 └── configuration profiles
```

The exact structure may be adjusted where justified, but security-sensitive networking logic must remain isolated and testable.

## 11. Domain Model

### 11.1 Target

Fields:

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

### 11.2 Scan

Fields:

- ID
- Target ID
- Status
- Started timestamp
- Completed timestamp
- Initial URL
- Final URL
- Final HTTP status
- Resolved IP used for connection
- Overall score
- Error code
- Sanitised error message
- Scanner version
- Rule-set version

Suggested statuses:

- Queued
- Running
- Completed
- Failed
- Cancelled

### 11.3 HTTP transaction

One record per redirect hop.

Fields:

- ID
- Scan ID
- Sequence number
- Request URL
- Request method
- Resolved IP
- Response status
- Response headers
- Response timestamp
- Redirect location
- Duration
- TLS used

Sensitive values must be redacted before storage.

### 11.4 Finding

Fields:

- ID
- Scan ID
- Rule ID
- Rule version
- Title
- Category
- Severity
- Confidence
- Status
- Affected URL
- Evidence
- Explanation
- Impact
- Remediation
- Reference identifiers
- Created timestamp

### 11.5 Observed cookie

Fields:

- ID
- Scan ID
- Name
- Redacted value
- Domain
- Path
- Secure
- HttpOnly
- SameSite
- Max-Age
- Expires
- Prefix
- Source URL

Never store complete cookie values.

### 11.6 TLS certificate observation

Fields:

- ID
- Scan ID
- Subject
- Issuer
- Serial-number representation
- Valid from
- Valid until
- DNS names
- Signature algorithm
- Public-key algorithm
- Public-key size where available
- Verification status
- Verification error category

### 11.7 Rule

Fields:

- Rule ID
- Version
- Title
- Category
- Default severity
- Description
- Evaluation configuration
- Remediation
- References
- Enabled state

### 11.8 Audit event

Fields:

- ID
- Actor
- Action
- Target object type
- Target object ID
- Timestamp
- Sanitised metadata

## 12. Security Check Categories

### 12.1 Transport security

Check:

- Whether the submitted HTTP target redirects to HTTPS
- Whether redirect chains downgrade from HTTPS to HTTP
- Whether the final destination uses HTTPS
- Whether redirects cross to an unexpected hostname
- Whether HSTS is present
- Whether HSTS has a sufficiently meaningful max-age
- Whether includeSubDomains is present
- Whether preload is present
- Whether the HSTS syntax is valid
- Whether an HSTS header is incorrectly served only over HTTP

Do not recommend includeSubDomains or preload without warning that all affected subdomains must support HTTPS.

### 12.2 Content Security Policy

Evaluate both:

- Content-Security-Policy
- Content-Security-Policy-Report-Only

Checks should include:

- Missing enforced CSP
- Report-only policy without an enforced policy
- Missing default-src
- Missing script-src where relevant
- Missing object-src
- Missing base-uri
- Missing frame-ancestors
- Use of unsafe-inline
- Use of unsafe-eval
- Wildcard sources
- Overly broad scheme sources
- Plain HTTP sources
- Duplicate directives
- Empty directives
- Invalid directive names
- Potentially ineffective nonce or hash syntax
- Conflicting policy headers

Do not state that a weak CSP proves exploitability.

CSP findings must explain that CSP is a defence-in-depth control and does not replace secure output encoding or input handling.

### 12.3 Framing protection

Check:

- CSP frame-ancestors
- X-Frame-Options
- Conflicting framing controls
- Invalid X-Frame-Options values
- Deprecated or inconsistently supported directives

Prefer CSP frame-ancestors in remediation while acknowledging legacy compatibility considerations.

### 12.4 MIME-sniffing protection

Check:

- Presence and value of X-Content-Type-Options
- Expected value of nosniff

### 12.5 Referrer policy

Check:

- Missing policy
- Unsafe policy values
- Invalid policy values
- Multiple values and fallback behaviour

Do not automatically classify every missing referrer policy as high severity.

### 12.6 Permissions Policy

Check:

- Header presence
- Basic syntax
- Broad permissions
- Invalid feature names where detectable
- Potentially unnecessary access to sensitive browser capabilities

The tool must avoid claiming that a missing Permissions Policy is independently exploitable.

### 12.7 Cross-origin isolation

Check:

- Cross-Origin-Opener-Policy
- Cross-Origin-Resource-Policy
- Cross-Origin-Embedder-Policy

Explain dependencies and compatibility consequences.

Do not recommend enabling isolation headers blindly because they may break legitimate cross-origin resources.

### 12.8 Cookie security

For every Set-Cookie header, assess:

- Missing Secure
- Missing HttpOnly
- Missing SameSite
- SameSite=None without Secure
- Overly broad Domain
- Overly broad Path
- Long-lived sensitive-looking cookies
- __Secure- prefix requirements
- __Host- prefix requirements
- Duplicate cookie names with conflicting scope

Cookie names may be recorded, but cookie values must be redacted.

The scanner must not infer that every cookie is an authentication cookie solely from its name. Use confidence levels where context is uncertain.

### 12.9 CORS

The MVP may perform controlled requests using:

- No Origin header
- Origin: https://attacker.invalid
- Optionally Origin: null

Check:

- Wildcard allowed origin
- Reflected arbitrary origins
- Credentials enabled
- Missing Vary: Origin
- Broad allowed methods
- Broad allowed headers
- Inconsistent preflight handling

CORS severity must consider:

- Whether credentials are allowed
- Whether the origin is reflected
- Whether sensitive content appears to be returned
- Whether the resource is intentionally public

Do not classify Access-Control-Allow-Origin: * as critical by itself.

### 12.10 Information disclosure

Check for potentially revealing headers:

- Server
- X-Powered-By
- Framework version headers
- Internal hostname headers
- Debug headers
- Proxy-routing headers
- Infrastructure identifiers

Classify most passive version disclosure as low or informational unless stronger evidence exists.

Do not claim that disclosure alone means the service is vulnerable.

### 12.11 TLS certificate metadata

Collect and evaluate:

- Certificate validity period
- Expiry date
- Not-yet-valid certificates
- Hostname mismatch
- Untrusted chain
- Self-signed certificate
- Weak signature algorithms where reliably detectable
- Certificate DNS names
- Issuer and subject
- Remaining validity period

The MVP does not need to perform an exhaustive TLS cipher-suite assessment.

## 13. Finding Severity Model

Supported severities:

- Critical
- High
- Medium
- Low
- Informational

Critical severity should be rare.

A missing security header alone should generally not be classified as critical.

Suggested principles:

**Critical**
An observable configuration creates a highly likely, severe and direct security exposure.

**High**
A significant misconfiguration materially weakens a sensitive protection and has a credible attack path.

**Medium**
A meaningful hardening control is missing or weakened, but exploitation depends on additional conditions.

**Low**
A minor weakness, defence-in-depth gap or limited information disclosure exists.

**Informational**
The observation is useful to reviewers but does not independently indicate material risk.

Every finding must include a confidence value:

- High
- Medium
- Low

Severity and confidence must be independent.

## 14. Scoring Model

The platform may calculate a transparent configuration-posture score.

Example initial model:

- Start at 100
- Critical: subtract 25
- High: subtract 15
- Medium: subtract 8
- Low: subtract 3
- Informational: subtract 0

Requirements:

- Clamp scores between 0 and 100.
- Avoid double-penalising multiple findings that represent the same root issue.
- Display deductions clearly.
- Version the scoring model.
- Make it clear that the score measures observed configuration posture, not total website security.

Display category scores for:

- Transport security
- Browser protections
- Cookie security
- Cross-origin security
- Information exposure
- TLS configuration

## 15. SSRF Prevention Requirements

SSRF prevention is a mandatory core requirement.

The scanner must reject:

- Non-HTTP and non-HTTPS schemes
- URLs containing usernames or passwords
- Missing hostnames
- Loopback addresses
- Private IPv4 addresses
- Link-local addresses
- Multicast addresses
- Unspecified addresses
- Reserved and special-purpose addresses
- Private or local IPv6 addresses
- IPv4-mapped IPv6 representations of blocked addresses
- Cloud metadata addresses
- Localhost-style hostnames
- Unsafe alternative IP representations
- Targets that resolve to any blocked address
- Redirects resolving to blocked addresses

Examples that must be blocked include:

- http://localhost/
- http://127.0.0.1/
- http://127.1/
- http://0.0.0.0/
- http://10.0.0.1/
- http://172.16.0.1/
- http://192.168.1.1/
- http://169.254.169.254/
- http://[::1]/
- http://[::ffff:127.0.0.1]/

### DNS safety

The implementation must:

1. Parse and normalise the hostname.
2. Resolve the hostname.
3. Validate every returned IP address.
4. Reject the target if any connection candidate is unsafe.
5. Ensure the connection uses a validated IP.
6. Preserve the intended hostname for TLS verification and HTTP host handling.
7. Avoid resolving the hostname a second uncontrolled time during connection.
8. Re-run validation for every redirect destination.

Do not use a design where validation resolves one address but the HTTP client independently resolves the hostname again.

### Redirect safety

For each redirect:

1. Resolve relative locations safely.
2. Parse the new URL.
3. Apply the complete URL validation process.
4. Resolve and validate the destination.
5. Reject unsafe redirects.
6. Enforce a maximum redirect count.
7. Record the hop.

Maximum redirects for the MVP: 5.

### Request restrictions

The outbound client must:

- Use only GET, HEAD and controlled OPTIONS requests
- Disable environment proxy inheritance
- Apply connection timeouts
- Apply TLS handshake timeouts
- Apply response-header timeouts
- Apply an overall scan deadline
- Limit response-header size
- Limit response-body size
- Avoid downloading unnecessary bodies
- Never execute returned content
- Never load linked subresources
- Never automatically send credentials
- Use an identifiable user agent
- Apply target and user rate limits

Suggested user agent: `WebGuard-Auditor/0.1 authorised-security-assessment`

## 16. Input Validation

Target URL requirements:

- Explicit http:// or https://
- Valid hostname
- Optional standard or approved port
- No embedded credentials
- No fragments required for scanning
- Maximum URL length
- Internationalised domain names normalised safely
- No control characters
- No CRLF characters
- No ambiguous parser interpretation

The frontend may provide convenience validation, but the backend is authoritative.

## 17. Output Safety

All target-controlled data must be safely handled. This includes:

- URLs
- Header names
- Header values
- Cookie names
- Certificate subjects
- Redirect locations
- Error messages
- Server banners

Requirements:

- Escape output in the frontend.
- Do not render target-provided HTML.
- Do not use unsafe HTML insertion.
- Prevent stored cross-site scripting.
- Prevent spreadsheet formula injection in CSV exports.
- Remove or escape CRLF characters from logs.
- Redact secrets and cookie values.
- Limit displayed and stored field lengths.
- Use structured logging.
- Avoid returning raw internal errors to users.

CSV cells beginning with characters such as `=`, `+`, `-` or `@` must be safely escaped where necessary.

## 18. Authentication and Authorisation

For the first local prototype, authentication may be deferred.

Before any shared or hosted deployment, implement:

- User authentication
- Organisation separation
- Role-based access control
- Object-level authorisation
- Target ownership controls
- Scan access controls
- Export access controls
- Administrative audit logging

No user should be able to access another organisation's targets or scans by changing an identifier.

Use non-sequential public identifiers where appropriate, but do not treat unpredictable identifiers as a substitute for authorisation.

## 19. API Requirements

Suggested endpoints:

- `POST /api/v1/targets`
- `GET /api/v1/targets`
- `GET /api/v1/targets/{targetId}`
- `DELETE /api/v1/targets/{targetId}`
- `POST /api/v1/targets/{targetId}/scans`
- `GET /api/v1/targets/{targetId}/scans`
- `GET /api/v1/scans/{scanId}`
- `GET /api/v1/scans/{scanId}/findings`
- `GET /api/v1/scans/{scanId}/transactions`
- `GET /api/v1/scans/{scanId}/export.json`
- `GET /api/v1/scans/{scanId}/export.csv`
- `GET /api/v1/scans/compare?base={scanId}&current={scanId}`
- `GET /health/live`
- `GET /health/ready`

API requirements:

- JSON request and response bodies
- Consistent error envelope
- Request validation
- Request IDs
- Sanitised errors
- Pagination where lists may grow
- Stable response types
- Versioned API path
- OpenAPI documentation
- Rate limiting
- Appropriate HTTP status codes

Example error envelope:

```json
{
  "error": {
    "code": "TARGET_BLOCKED",
    "message": "The destination is not permitted.",
    "requestId": "generated-request-id"
  }
}
```

Do not disclose the blocked internal address or sensitive resolution details to untrusted users.

## 20. Rules Engine Requirements

Rules must be deterministic.

A rule should contain:

- Stable identifier
- Version
- Title
- Category
- Default severity
- Description
- Evaluation logic or configuration
- Remediation guidance
- References
- Enabled state

Example conceptual rule:

```json
{
  "id": "HSTS_MAX_AGE_WEAK",
  "version": 1,
  "title": "HSTS max-age is too short",
  "category": "transport-security",
  "defaultSeverity": "medium",
  "enabled": true
}
```

Every generated finding must preserve:

- Rule ID
- Rule version
- Observed evidence
- Resulting severity
- Confidence
- Evaluation timestamp

Rules must not be silently changed after scans are stored. Historical scans must remain interpretable using the recorded rule version.

## 21. User Interface Requirements

### 21.1 Dashboard

Display:

- Total targets
- Recent scans
- Average posture score
- Open findings by severity
- Recently improved targets
- Recently regressed targets

### 21.2 New scan page

Fields:

- Target URL
- Display name
- Environment
- Optional owner
- Authorisation acknowledgement

Display a clear warning that only authorised targets may be assessed.

### 21.3 Scan results page

Display:

- Target
- Scan timestamp
- Overall score
- Category scores
- Final URL
- Final status code
- Redirect count
- TLS certificate summary
- Findings grouped by severity or category
- Export actions

### 21.4 Finding detail

Display:

- Title
- Severity
- Confidence
- Category
- Evidence
- Explanation
- Potential impact
- Remediation
- Affected URL
- Rule ID and version
- References

### 21.5 Redirect-chain view

Display each hop with:

- Sequence
- URL
- Resolved IP or a safely redacted form
- Status
- Location
- HTTPS state
- Duration
- Any warning

### 21.6 Scan comparison view

Display:

- New findings
- Resolved findings
- Changed findings
- Unchanged findings
- Score change
- Header differences
- Cookie differences
- Certificate differences
- Redirect differences

## 22. Reporting Requirements

### JSON export

Must include:

- Target metadata
- Scan metadata
- Redirect transactions
- Findings
- Cookies with redacted values
- TLS metadata
- Category scores
- Overall score
- Scanner and rule-set versions

### CSV export

Provide a flat findings export containing:

- Scan ID
- Target
- Scan date
- Rule ID
- Title
- Category
- Severity
- Confidence
- Affected URL
- Evidence
- Explanation
- Remediation

Protect against spreadsheet formula injection.

### Printable HTML report

Include:

- Report title
- Target
- Scan timestamp
- Executive summary
- Scope disclaimer
- Score and category breakdown
- Findings by severity
- Evidence
- Recommendations
- Methodology
- Tool limitations

## 23. Demonstration Target

Create a separate Dockerised website containing controlled security profiles.

Suggested routes:

- `/profile/secure`
- `/profile/missing-headers`
- `/profile/weak-hsts`
- `/profile/weak-csp`
- `/profile/insecure-cookie`
- `/profile/permissive-cors`
- `/profile/information-disclosure`
- `/profile/redirect-chain`
- `/profile/mixed-issues`

The demo target must:

- Contain no real secrets
- Be isolated from production systems
- Make each weakness intentional and documented
- Allow deterministic automated tests
- Support a "before" and "after" demonstration

Example demonstration:

1. Scan `/profile/mixed-issues`.
2. Show the findings.
3. Scan `/profile/secure`.
4. Compare the results.
5. Demonstrate resolved issues and score improvement.

## 24. Testing Requirements

### 24.1 Unit tests

Required areas:

- URL parsing
- URL normalisation
- IP classification
- IPv4-mapped IPv6 handling
- Hostname validation
- Header parsing
- CSP parsing
- Cookie parsing
- CORS evaluation
- HSTS parsing
- Scoring
- Rule execution
- Finding comparison
- CSV escaping

### 24.2 SSRF tests

Tests must cover:

- Loopback IPv4
- Loopback IPv6
- Private IPv4 ranges
- Link-local IPv4
- Link-local IPv6
- IPv4-mapped IPv6
- Multicast
- Unspecified addresses
- Cloud metadata addresses
- Decimal or unusual IP representations where accepted by parsers
- Hostnames resolving to private addresses
- Mixed safe and unsafe DNS responses
- Redirect to a private address
- Redirect to loopback
- Redirect to a metadata address
- Redirect-loop handling
- Excessive redirects
- URLs containing credentials
- Unsupported protocols
- Proxy environment-variable bypass attempts

### 24.3 Parser tests

Use malformed and adversarial values:

- Oversized headers
- Duplicate headers
- Invalid CSP syntax
- Multiple CSP headers
- Multiple Set-Cookie headers
- Control characters
- Unicode edge cases
- Empty values
- Invalid dates
- Conflicting cookie attributes

### 24.4 Integration tests

Test:

- Successful public-target-style scan using the local demo environment
- Failed blocked target
- Redirect-chain recording
- Findings persistence
- Scan retrieval
- Scan comparison
- JSON export
- CSV export
- Sanitised errors

### 24.5 Frontend tests

Test:

- Scan-form validation
- Authorisation acknowledgement requirement
- Loading states
- Error states
- Findings rendering
- Filtering
- Scan comparison
- Output escaping
- Export actions

## 25. Non-Functional Requirements

### Performance

For a standard target:

- Complete a basic scan within the configured overall timeout.
- Do not download large response bodies.
- Avoid unnecessary repeated requests.
- Use database indexes for common queries.

### Reliability

- A failed scan must not crash the worker or API.
- Partial data must be clearly marked.
- Timeouts must produce structured errors.
- Database writes should be transactional where appropriate.

### Maintainability

- Keep modules small and cohesive.
- Avoid hidden global state.
- Use typed structures.
- Document security-sensitive design decisions.
- Use versioned database migrations.
- Keep rule logic testable without real network access.

### Observability

Implement:

- Structured logs
- Request IDs
- Scan IDs
- Scan-duration metrics
- Failure-category metrics
- Blocked-target metrics
- Rule execution counts

Never log:

- Full cookie values
- Credentials
- Secrets
- Sensitive query parameters without redaction

## 26. Threat Model

The `THREAT_MODEL.md` file must cover at least:

### Assets

- Scanner host
- Database
- Scan history
- Target information
- User accounts
- Reports
- Audit records
- Network access available to the scanner

### Threat actors

- Malicious unauthenticated user
- Malicious authenticated user
- Compromised target website
- External attacker
- Curious tenant attempting cross-tenant access
- Developer accidentally deploying unsafe code

### Primary threats

- SSRF
- DNS rebinding
- Redirect-based SSRF
- Cloud metadata access
- Internal network scanning
- Denial of service
- Oversized responses
- Slow responses
- Redirect loops
- Stored XSS
- Log injection
- CSV injection
- Sensitive cookie storage
- Broken object-level authorisation
- Cross-tenant data exposure
- Dependency compromise
- Secrets committed to source control
- Unsafe error disclosure
- Abuse as a public scanning service

### Trust boundaries

Document boundaries between:

- User and frontend
- Frontend and API
- API and scanner
- Scanner and external target
- Backend and database
- Export generator and user
- Development environment and production deployment

## 27. Secure Development Requirements

The repository must include:

- README.md
- SECURITY.md
- THREAT_MODEL.md
- AI_DEVELOPMENT_LOG.md
- .env.example
- Dependency lock files
- Automated formatting
- Linting
- Type-checking
- Unit tests
- Integration tests
- CI configuration
- Secret scanning
- Dependency scanning
- Static analysis where appropriate

No secrets may be committed.

Configuration must come from environment variables or an approved secrets mechanism.

## 28. AI-Native Development Log

Maintain `AI_DEVELOPMENT_LOG.md`.

For each significant AI-assisted task, record:

```
## Task
Describe the engineering task.

## AI contribution
Describe what the AI proposed or implemented.

## Human verification
Describe how the result was reviewed.

## Problems identified
Record incorrect, incomplete, insecure or unnecessary suggestions.

## Corrections
Describe changes made after review.

## Tests and evidence
List tests, commands, documentation or manual checks used to verify the work.
```

Do not record secrets, client data or sensitive internal information in this log.

The purpose of this document is to demonstrate responsible AI-assisted engineering, not merely the quantity of AI usage.

## 29. Development Milestones

### Milestone 1: Repository foundation

Deliver:

- Repository structure
- Frontend and backend applications
- PostgreSQL
- Docker Compose
- Health endpoints
- Configuration loading
- Basic CI
- README

Acceptance criteria:

- All services start locally.
- Health endpoints respond.
- Formatting, linting and tests run successfully.
- No outbound scanning exists yet.

### Milestone 2: Data model and target management

Deliver:

- Database migrations
- Target entity
- Target CRUD API
- Target submission UI
- Authorisation acknowledgement
- Input validation

Acceptance criteria:

- Valid targets can be stored.
- Invalid schemes and credentials are rejected.
- Authorisation confirmation is required.
- Tests cover validation.

### Milestone 3: Safe outbound scanner

Deliver:

- SSRF-safe URL validation
- DNS resolution
- IP classification
- Validated connection handling
- Timeouts
- Size limits
- Redirect validation
- Redirect-chain recording

Acceptance criteria:

- Private, loopback, link-local and metadata targets are blocked.
- Redirects are revalidated.
- The connection uses the validated destination.
- Required SSRF tests pass.
- No rule engine is required yet.
- Security review is mandatory before continuing.

### Milestone 4: Header and transport rules

Deliver:

- Response-header collection
- HSTS evaluation
- HTTPS enforcement checks
- Redirect security checks
- MIME protection checks
- Referrer Policy checks
- Framing checks
- Information-disclosure checks

Acceptance criteria:

- Findings contain evidence and remediation.
- Rules are deterministic and versioned.
- Unit tests cover strong, weak, missing and malformed configurations.

### Milestone 5: CSP, cookies and CORS

Deliver:

- CSP parser
- CSP rules
- Cookie parser
- Cookie rules
- Controlled CORS requests
- CORS rules

Acceptance criteria:

- Multiple headers and cookies are parsed correctly.
- Cookie values are redacted.
- CORS severity is contextual.
- Malformed input does not crash the scanner.

### Milestone 6: Dashboard and reports

Deliver:

- Scan results interface
- Filtering
- Category scores
- Finding details
- JSON export
- CSV export
- Printable HTML report

Acceptance criteria:

- Results are understandable to technical users.
- Target-controlled output is safely escaped.
- CSV injection protections are tested.

### Milestone 7: Scan history and comparison

Deliver:

- Scan history
- Comparison algorithm
- New, resolved, changed and unchanged classifications
- Score-difference view

Acceptance criteria:

- Findings are matched using stable rule and target identifiers.
- Comparisons are deterministic.
- Historical rule versions remain visible.

### Milestone 8: Demonstration and hardening

Deliver:

- Dockerised demonstration target
- Secure and insecure profiles
- Threat model
- Security review
- End-to-end tests
- Final documentation
- Demo script

Acceptance criteria:

- The project can be demonstrated without external websites.
- The insecure profile produces expected findings.
- The secure profile resolves expected findings.
- Scan comparison clearly shows improvement.
- All automated checks pass.

## 30. Definition of Done

A feature is complete only when:

- Requirements are implemented.
- Input validation exists.
- Error cases are handled.
- Security implications have been considered.
- Unit or integration tests exist.
- Existing tests pass.
- Formatting passes.
- Linting passes.
- Type-checking passes.
- Relevant documentation is updated.
- No secrets or sensitive data have been added.
- The AI development log is updated for significant AI-assisted work.

## 31. Agent Coding Rules

The AI agent must:

- Prefer clear, auditable code.
- Avoid unnecessary dependencies.
- Avoid speculative features.
- Avoid major refactors unrelated to the current task.
- Preserve backward compatibility unless instructed otherwise.
- Add tests before or alongside security-sensitive changes.
- Use parameterised database queries.
- Use context cancellation for outbound requests.
- Return typed errors.
- Keep user-facing errors sanitised.
- Use structured logging.
- Redact sensitive values.
- Validate on the backend.
- Explain assumptions.
- Stop and report when requirements conflict.

The AI agent must not:

- Disable security controls to make tests pass.
- Add blanket TLS verification bypasses.
- Use an "allow all" CORS policy for the application itself.
- Log full cookies or credentials.
- Expose raw stack traces.
- Use shell commands built from user input.
- Introduce unsafe HTML rendering.
- Connect to a target before completing destination validation.
- Rely solely on string-prefix checks for IP blocking.
- Trust DNS validation performed only before an uncontrolled second resolution.
- Silently ignore failing tests.
- Claim vulnerabilities are exploitable without sufficient evidence.
- Classify missing headers as critical without strong justification.

## 32. Agent Task Format

When asking the agent to implement work, use narrowly scoped tasks.

Example:

```
Implement Milestone 1 only.

Before making changes, inspect the repository and summarise its current state.
Create the React TypeScript frontend, Go backend, PostgreSQL service and
Docker Compose development environment. Add liveness and readiness endpoints.
Do not implement target submission or outbound HTTP scanning yet.

Add formatting, linting and test commands. Run all checks and report the
results. Update the README and AI_DEVELOPMENT_LOG.md.
```

For security-sensitive work:

```
Implement the SSRF-safe destination validation module only.
Do not expose it through an API yet.

Requirements:
- HTTP and HTTPS only
- Reject URL credentials
- Resolve all destination addresses
- Block private, loopback, link-local, multicast, unspecified and reserved
  IPv4 and IPv6 addresses
- Block IPv4-mapped IPv6 representations
- Block cloud metadata destinations
- Return typed errors
- Add table-driven tests for every blocked address category

Do not implement redirects or the outbound HTTP connection in this task.
Run the tests and explain any unresolved edge cases.
```

For review:

```
Perform a security review of the outbound scanner without modifying files.

Focus on:
- SSRF
- DNS rebinding
- time-of-check/time-of-use resolution
- redirect handling
- proxy inheritance
- IPv4-mapped IPv6
- alternate IP representations
- cloud metadata access
- timeouts
- response-size limits
- denial of service
- log injection

Return findings ordered by severity. Include file paths, affected code,
attack scenario and recommended correction. Do not make changes until the
review is complete.
```

## 33. Final Product Statement

WebGuard Auditor is a defensive configuration-assurance platform for authorised web targets.

It helps organisations identify weaknesses in:

- Browser security controls
- HTTPS enforcement
- HTTP security headers
- Content Security Policy
- Cookie protections
- Cross-origin configuration
- TLS certificate configuration
- Information exposure

The platform provides evidence-based findings, practical remediation and historical comparison while protecting its own infrastructure from SSRF and malicious target behaviour.

The product must remain deterministic, explainable, safely scoped and suitable for review by professional cybersecurity engineers.
