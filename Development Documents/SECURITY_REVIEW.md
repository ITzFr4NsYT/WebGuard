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
