# WebGuard Auditor — Controlled Release Security Checklist

## Configuration

- [ ] Release is restricted to an isolated workstation and loopback ports.
- [ ] Bootstrap and database fallback passwords are replaced in an uncommitted
      `.env` file.
- [ ] All four bootstrap settings are configured together.
- [ ] Session cookie settings match the transport; the Compose `Secure=false`
      exception is used only for loopback HTTP.
- [ ] Demo host and CA settings name only `demo-target` and are absent outside
      the controlled demo.
- [ ] Rate-limit windows, attempts, cooldown, and bounded entry count are
      appropriate for one API process.

## Quality and security gates

- [ ] Go formatting, module verification, vet, tests, and builds pass.
- [ ] Frontend formatting, lint, typecheck, unit tests, build, and high-severity
      dependency audit pass.
- [ ] Compose configuration validates and all services become healthy.
- [ ] Authenticated weak/secure demo integration and focused Playwright flow
      pass without third-party targets.
- [ ] Staticcheck, Gosec, govulncheck, Gitleaks, Trivy, and SBOM validation pass
      in hosted CI before any release claim.
- [ ] No `.env`, credentials, binaries, `node_modules`, build output, reports
      containing secrets, or test artifacts are included unintentionally.

## Evidence and approval

- [ ] Threat model, security requirements, traceability matrix, security review,
      known limitations, AI development log, and handoff agree.
- [ ] Critical/high findings are closed; remaining risks are explicitly
      accepted for the loopback demonstration.
- [ ] Example reports contain synthetic local-demo data only.
- [ ] A human reviewer approves security-sensitive controls before promotion
      from Implemented to Verified.
- [ ] Hosted CI run URL and commit identifier are recorded when available.
