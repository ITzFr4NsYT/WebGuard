# Security Policy

## Supported status

WebGuard Auditor is an early local-development prototype. It is not approved for
public or shared deployment. It contains isolated IP, DNS, destination
validation, pinned outbound HTTP, per-hop redirect revalidation, and a bounded
local scan API with minimal transaction persistence. It includes a
deterministic versioned rules foundation, bounded/redacted findings, and
constrained immutable finding rows whose persistence is atomic with
transactions and scan completion. Phase 11 added a bounded deterministic CSP
parser and 13 registered CSP rules. Phase 12 adds a bounded, value-free cookie
parser and ten registered cookie rules. Phase 13 adds a controlled final-URL
CORS prober and seven contextual rules, bringing the production registry to 40
rules. Phase 14 adds bounded TLS leaf-certificate observations and seven rules,
bringing the registry to 47 rules. Phase 15 adds a deterministic versioned
100-point posture model, immutable score snapshots, bounded value-free cookie
snapshots, score/cookie/certificate APIs, and the focused results interface.
Phase 16 adds read-only same-target scan history comparison over persisted
findings, scores, headers, cookie attributes, redirects, and certificates.

Production evaluates HTTPS enforcement/downgrade, HSTS
presence/syntax/max-age, X-Content-Type-Options, Referrer-Policy,
X-Frame-Options, Server, X-Powered-By, and CSP. CSP checks cover missing
enforcement; report-only without enforcement; missing `default-src`,
`object-src`, `base-uri`, and `frame-ancestors`; unsafe inline/eval, wildcard,
plain HTTP, and broad scheme sources; duplicate directives; and invalid or
suspicious syntax. Cookie checks cover missing Secure, HttpOnly, and SameSite;
SameSite=None without Secure; broad Domain and root Path scope; cookie-prefix
violations; conflicting same-name scope; and long-lived sensitive-looking
cookies. CORS checks cover wildcard origin, attacker-origin reflection,
credentials, missing `Vary: Origin`, broad methods, broad headers, and
inconsistent preflight behavior. Multiple enforced and report-only headers are parsed as
separate policies; the first duplicate directive wins and a diagnostic is
retained. Findings, transparent root-deduplicated score deductions, redirect
data, value-free cookie attributes, and bounded TLS observations are
retrievable and rendered as text by the frontend. Timestamped scan history and
comparison results also render historical target-controlled values as inert
text.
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
At the Phase 11 checkpoint, `govulncheck` had not rerun successfully because of
the baseline Windows sandbox attempt; the final Phase 12–13 result below
supersedes that historical status. Human review of all implemented work through
Phase 11 was completed on 2026-07-20; hosted CI remains pending. Manual review completion
does not by itself promote every security requirement to Verified or every
threat to Mitigated while the documented hosted, tooling, deployment, and
product-scope gaps remain.

CSP parsing is capped at 16 headers per type, 8192 bytes per header, 32768 bytes
total, 128 directives per policy, 256 tokens per directive, 1024 bytes per
token, and 128 diagnostics, with no more than 64 findings per CSP rule. Nonces,
hashes, URL queries, and secret-like evidence are redacted. CSP is documented
only as defence in depth; findings do not prove XSS or exploitability.

Phase 12 cookie parsing runs on every response hop and is capped at 64
observations, 8192 bytes per header, 256 characters per name, 1024 per retained
attribute, and 16 duplicate/conflict notices. Observations contain no cookie
values and remain in memory only for cloned rule evaluation. Raw `Set-Cookie`
is redacted before transaction persistence; only validated, value-free findings
are persisted and returned through the existing generic findings path.

Phase 13 issues exactly two credential-free requests to the final canonical
URL: `GET` with `Origin: https://attacker.invalid`, then `OPTIONS` with that
origin and fixed `Access-Control-Request-Method: GET` and
`Access-Control-Request-Headers: Content-Type`. The destination is independently
validated immediately before each request, the strict client follows no
redirects, and probe failures remain optional analysis failures. Probe bodies,
arbitrary headers, credentials, and probe transactions are not persisted.
Only bounded status and relevant CORS metadata are cloned into rule evaluation.
Findings explicitly state their route-specific, unauthenticated limitations.
A wildcard by itself is informational and never critical.

Phase 14 reads bounded leaf metadata from the existing verified HTTPS
connection or typed Go TLS/X.509 verification failures. It adds no request,
retry, trust bypass, alternate resolver, or independent handshake. Raw DER,
raw errors, complete chains, OCSP, SCTs, and URL queries are excluded. At most
six observations are retained and stored in constrained immutable rows
atomically with the scan outcome. Seven rules cover expiry, not-yet-valid
dates, hostname mismatch, untrusted chains, self-signing, expiry within 30
days, and MD2/MD5/SHA-1 signatures or RSA keys below 2048 bits. This is not a
complete TLS, cipher-suite, revocation, CT, or path-building assessment.

Final Phase 12–13 local verification passed: `go test ./...`, vet, clean gofmt,
module verification, both Go command builds, frontend Prettier, ESLint,
typecheck, Vitest 10/10, build, audit with 0 vulnerabilities, Compose
configuration/build, `govulncheck` with no vulnerabilities, IDE lints, and
`git diff --check` aside from LF/CRLF warnings. The local Gitleaks executable
was unavailable; Docker Gitleaks passed over six commits with no leaks.
`WEBGUARD_TEST_DATABASE_URL` was not configured, so conditional PostgreSQL
tests skipped. Hosted CI was not run, and no commit was created.

Phase 15 scoring starts at 100, uses 25/15/8/3/0 deductions for
Critical/High/Medium/Low/Informational root issues, clamps overall and all six
category scores to 0–100, and records model version 1. Explicit root mappings
prevent overlapping findings from being penalised twice. Migration 6 stores
normalised immutable score/category/deduction records and at most 384 bounded
value-free cookie observations. Completed scans persist them atomically with
transactions, findings, certificates, and terminal state. Historical scans are
not rescored and expose score unavailability.

Phase 15 local verification passed full Go tests, vet, formatting, migrations
through 6, sequential PostgreSQL repository integrations, frontend
format/lint/typecheck/15 tests/build, baseline
`govulncheck`, and `npm audit` with zero vulnerabilities. The historic Phase 14
session lacked migration 5/PostgreSQL evidence; this later session supplied it
before committing the Phase 12–14 baseline as `f5019ed`. Docker images were
built for that baseline before Phase 15, not for the Phase 15 tree.

Phase 15 is complete at the local implementation boundary. Hosted CI, human
security review, and final combined Phase 15 checks remain incomplete.
Requirements remain Implemented rather than Verified, TM-007 remains Partially
Mitigated, and the application remains loopback-only. SR-026-08 records the
AI-assisted review without representing it as human review. Under the user's
explicit same-session override, Phase 16 is assigned next after a separate
verified Phase 15 commit.

Phase 16 starts from Phase 15 commit `22b04aa`. The read-only comparison service
accepts only valid, distinct, completed scans for the same target through
`GET /api/v1/scans/compare?base={scanId}&current={scanId}`. It uses persisted
snapshots only and never rescans, mutates history, or silently recomputes old
scores. Finding matching uses stable rule-family identity, affected URL, and
rule-specific identity fields; rule-version changes are shown as changed, and
conservative fallback resists unrelated multi-instance matches.

Old score and cookie snapshots are explicitly unavailable. Cookie availability
is deliberately inferred from score-snapshot presence because migration 6
introduced both atomically; this lets a snapshot-era scan with zero cookies be
available as an empty comparison. Response-header comparison defensively
redacts `Set-Cookie`, and cookie comparison contains attributes only.

Phase 16 local verification passed clean formatting, module verification, vet,
uncached full Go tests, API/migrate builds, migrations through 6, PostgreSQL
target/scan and real comparison integration, frontend
format/lint/typecheck/Vitest 20/20/build/audit, `govulncheck`, Compose
configuration and all image builds, Docker Gitleaks 8.28.0
`--no-git --redact`, and IDE diagnostics. The comparison integration proves no
mutation and cross-target rejection. A dedicated AI security review found no
medium, high, or critical defect.

Phase 16 and Milestone 7 are complete at the local implementation boundary.
Hosted CI and human security review remain incomplete; controls remain
Implemented rather than Verified, TM-007 remains Partially Mitigated, and the
application remains loopback-only. Phase 17 — Export and Reporting is next in
the plan but is not assigned. No Phase 16 commit is claimed here.

The full requirements, threat model, and review record are linked from
[`SECURITY_REQUIREMENTS.md`](SECURITY_REQUIREMENTS.md) and
[`THREAT_MODEL.md`](THREAT_MODEL.md), and
[`SECURITY_REVIEW.md`](SECURITY_REVIEW.md).
