# Security Policy

## Supported status

WebGuard Auditor is an early local-development prototype. It is not approved for
public or shared deployment. It contains isolated IP, DNS, destination
validation, pinned outbound HTTP, per-hop redirect revalidation, and a bounded
local scan API with minimal transaction persistence. It includes a
deterministic versioned rules foundation, bounded/redacted findings, and
constrained immutable finding rows whose persistence is atomic with
transactions and scan completion. Phase 10 registers ten production header and
transport rules and exposes persisted findings through the API and frontend.

Production evaluates HTTPS enforcement/downgrade, HSTS
presence/syntax/max-age, X-Content-Type-Options, Referrer-Policy,
X-Frame-Options, Server, and X-Powered-By. Findings are retrievable and rendered
as text by the frontend. Authentication, tenant isolation, rate limiting, and
reporting are not implemented, so the scanner must remain bound to a trusted
local-development environment. SR-022 report generation is not implemented.

## Reporting a security issue

Do not open a public issue containing exploit details, credentials, tokens, private
target information, or other sensitive data. Report concerns privately to the
repository owner and include:

- the affected version or commit;
- a concise description and reproduction steps;
- impact and any known prerequisites;
- suggested remediation, if available.

## Secure development expectations

- Never commit secrets. Use environment variables and placeholder-only examples.
- Treat user, target, database, and imported data as untrusted.
- Keep TLS verification and other security controls enabled.
- Add regression tests for confirmed security defects where practical.
- Require human review before releasing security-sensitive networking code.
- Require human review of security-sensitive rules, finding
  validation/redaction, persistence, API output, and frontend rendering before
  release. The immediate Phase 11 transition is proceeding only under explicit
  user override; it does not constitute review evidence.

Phase 10 automated checks against baseline commit `d572a6f` passed: Go
formatting, module verification, vet, the serial uncached PostgreSQL-backed
suite, API and migrate builds, frontend format/lint/type-check/9
tests/build/audit, Compose configuration/build, and Gitleaks with no leaks.
`govulncheck` is not recorded as a Phase 10 pass: its latest baseline attempt
was blocked by Windows sandbox `Access denied`. Human review and hosted CI
remain pending; no Phase 10 status is Verified or Mitigated.

The full requirements, threat model, and review record are linked from
[`SECURITY_REQUIREMENTS.md`](SECURITY_REQUIREMENTS.md) and
[`THREAT_MODEL.md`](THREAT_MODEL.md), and
[`SECURITY_REVIEW.md`](SECURITY_REVIEW.md).
