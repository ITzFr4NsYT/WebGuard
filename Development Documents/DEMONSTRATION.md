# WebGuard Auditor — Demonstration Script

## Preparation

1. Copy `.env.example` to `.env`, replace local passwords, and keep every port
   bound to `127.0.0.1`.
2. Run `docker compose up --build --detach --wait`.
3. Confirm `docker compose ps`, API readiness, frontend health, and demo-target
   health.
4. Open `http://127.0.0.1:5173` and sign in with the configured bootstrap
   administrator.

The demonstration uses only the bundled `demo-target`; no third-party website
is required.

## Ten-step presentation

1. **Problem:** explain that WebGuard passively audits observable web security
   configuration for targets the user is authorised to assess.
2. **Architecture and boundaries:** show `ARCHITECTURE.md` and
   `SECURITY_DATA_FLOW.md`, emphasizing the browser/API, database, and hostile
   outbound-network boundaries.
3. **Weak profile:** set the comparison fixture to weak:
   `Invoke-WebRequest -Method Post http://127.0.0.1:18081/control/comparison/weak`.
   Register `https://demo-target:8443/profile/comparison`, confirm authority,
   and start a scan.
4. **Evidence:** open the completed result. Show the score, findings, bounded
   evidence, redirect/TLS/cookie summaries, and explicit limitations.
5. **SSRF rejection:** register the locally owned but disallowed loopback URL
   `http://127.0.0.1:18081/health/live`, confirm authority, and start a scan.
   Show the safe failed result; the scanner does not connect to the loopback
   service.
6. **Secure profile:** run
   `Invoke-WebRequest -Method Post http://127.0.0.1:18081/control/comparison/secure`,
   return to the comparison target, and start a second scan.
7. **Comparison:** choose the weak scan as base and secure scan as current.
   Show score improvement and resolved findings without rescanning history.
8. **Reports:** open or download JSON, CSV, and printable HTML exports. Point
   out cookie-value exclusion, CSV formula neutralisation, HTML encoding, and
   the report methodology/limitations.
9. **SSDLC evidence:** show the threat model, security requirements, Phase 21
   review SR-026-14, and traceability matrix.
10. **AI assurance:** explain that AI output was treated as untrusted, reviewed
    against explicit requirements, corrected when adversarial review found two
    limiter defects, and covered by regression tests and CI gates.

## Expected outcome

- Weak profile: multiple deterministic findings and a reduced score.
- Secure profile: no current production-rule findings and a higher score.
- Comparison: weak findings appear as resolved.
- Loopback target: safe failed scan with a sanitised destination error.
- Exports: open successfully and contain no raw cookie secret.

## Reset

Run `docker compose down --volumes --remove-orphans` only when deletion of all
local demonstration data is intended.
