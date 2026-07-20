# Security Policy

## Supported status

WebGuard Auditor is an early local-development prototype. It is not approved for
public or shared deployment. It contains isolated IP, DNS, destination
validation, and single-hop outbound HTTP modules, but no public scanning,
redirect handling, or scan orchestration functionality.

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

The full requirements, threat model, and review record are linked from
[`SECURITY_REQUIREMENTS.md`](SECURITY_REQUIREMENTS.md) and
[`THREAT_MODEL.md`](THREAT_MODEL.md), and
[`SECURITY_REVIEW.md`](SECURITY_REVIEW.md).
