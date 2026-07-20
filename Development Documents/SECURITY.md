# Security Policy

## Supported status

WebGuard Auditor is an early local-development prototype. It is not approved for
public or shared deployment. It contains isolated IP, DNS, destination
validation, pinned outbound HTTP, per-hop redirect revalidation, and a bounded
local scan API with minimal transaction persistence. Phase 9 adds a
deterministic versioned rules foundation, bounded/redacted findings, and
constrained immutable finding rows whose persistence is atomic with
transactions and scan completion.

Production intentionally uses an empty rule registry. No header or transport
rules, findings API or UI, authentication, tenant isolation, rate limiting, or
reporting are implemented, so the scanner must remain bound to a trusted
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
- Require human review of Phase 9 rules, finding validation/redaction, and
  persistence before starting Phase 10.

Phase 9 automated checks passed, including Go formatting, tests, vet, API and
migrate builds, module verification, vulnerability analysis, frontend
format/lint/type-check/8 tests/build/audit, Compose configuration/build, the
PostgreSQL migration 3 integration test, and IDE lint. Gitleaks was unavailable
and was not run; a hosted-CI or manual secret scan remains required. Human
review is pending, no Phase 9 status is Verified or Mitigated, and no commit was
created.

The full requirements, threat model, and review record are linked from
[`SECURITY_REQUIREMENTS.md`](SECURITY_REQUIREMENTS.md) and
[`THREAT_MODEL.md`](THREAT_MODEL.md), and
[`SECURITY_REVIEW.md`](SECURITY_REVIEW.md).
