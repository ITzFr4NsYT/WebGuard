# Security Policy

## Supported status

WebGuard Auditor is an early local-development prototype. It is not approved for
public or shared deployment. It contains isolated IP, DNS, destination
validation, pinned outbound HTTP, per-hop redirect revalidation, and a bounded
local scan API with minimal transaction persistence. It includes a
deterministic versioned rules foundation, bounded/redacted findings, and
constrained immutable finding rows whose persistence is atomic with
transactions and scan completion. Phase 11 adds a bounded deterministic CSP
parser and 13 registered CSP rules to the ten Phase 10 header/transport rules.

Production evaluates HTTPS enforcement/downgrade, HSTS
presence/syntax/max-age, X-Content-Type-Options, Referrer-Policy,
X-Frame-Options, Server, X-Powered-By, and CSP. CSP checks cover missing
enforcement; report-only without enforcement; missing `default-src`,
`object-src`, `base-uri`, and `frame-ancestors`; unsafe inline/eval, wildcard,
plain HTTP, and broad scheme sources; duplicate directives; and invalid or
suspicious syntax. Multiple enforced and report-only headers are parsed as
separate policies; the first duplicate directive wins and a diagnostic is
retained. Findings are retrievable and rendered as text by the frontend.
Authentication, tenant isolation, rate limiting, and reporting are not
implemented, so the scanner must remain bound to a trusted local-development
environment. SR-022 report generation is not implemented.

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
  release. Stop at phase boundaries unless the next phase is explicitly
  assigned.

Phase 11 automated checks against baseline commit `786e543` passed: Go
formatting, module verification, vet, the serial uncached PostgreSQL-backed
suite including `internal/csp`, API and migrate builds, frontend
format/lint/type-check/9 tests/build/audit with 0 vulnerabilities, Compose
configuration/build, Gitleaks with no leaks, and IDE lints with no diagnostics.
A dedicated AI security review found no medium, high, or critical issues.
`govulncheck` was not rerun successfully and remains blocked from the baseline
Windows sandbox attempt. Human review and hosted CI remain pending; no security
requirement is Verified and no threat is Mitigated.

CSP parsing is capped at 16 headers per type, 8192 bytes per header, 32768 bytes
total, 128 directives per policy, 256 tokens per directive, 1024 bytes per
token, and 128 diagnostics, with no more than 64 findings per CSP rule. Nonces,
hashes, URL queries, and secret-like evidence are redacted. CSP is documented
only as defence in depth; findings do not prove XSS or exploitability.

The full requirements, threat model, and review record are linked from
[`SECURITY_REQUIREMENTS.md`](SECURITY_REQUIREMENTS.md) and
[`THREAT_MODEL.md`](THREAT_MODEL.md), and
[`SECURITY_REVIEW.md`](SECURITY_REVIEW.md).
