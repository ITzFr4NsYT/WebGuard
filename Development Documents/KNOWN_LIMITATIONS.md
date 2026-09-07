# WebGuard Auditor — Known Limitations

- The Phase 22 release is a loopback-only demonstration, not a public,
  production, or multi-tenant hosted service.
- Compose fallback credentials are predictable, uses plain HTTP for the
  frontend, disables the session cookie `Secure` flag, and connects to
  PostgreSQL without TLS. Replace credentials and reassess transport before any
  broader deployment.
- The frontend container runs Vite's development server rather than a hardened
  static production server.
- Rate limits are bounded and process-local. Multiple API replicas multiply
  limits; high-cardinality churn may evict an older bucket; reverse proxies need
  an explicit trusted-client-IP design.
- Scans are synchronous, passive, unauthenticated, and configuration-focused.
  They do not exploit findings, crawl exhaustively, test application business
  logic, inspect source code, or prove that a site is secure.
- Users can falsely confirm target authorisation. Technical controls cannot
  replace legal permission and operator governance.
- DNS/network behavior and security headers can vary by location, route,
  authentication state, request method, and time.
- CORS checks use one fixed attacker origin and two credential-free requests.
- TLS analysis does not enumerate cipher suites or check revocation,
  certificate transparency, or complete cryptographic posture.
- Scores and comparisons summarize persisted observations under a recorded
  model version; they are prioritisation aids, not exploitability measures.
- Global email uniqueness can expose account existence to an administrator
  creating users.
- Hosted CI, human security review, local Trivy/SBOM generation, and Gitleaks v3
  are not claimed until those checks actually complete.
