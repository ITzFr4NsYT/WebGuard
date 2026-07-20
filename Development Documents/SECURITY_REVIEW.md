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
