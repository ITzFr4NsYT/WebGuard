# WebGuard Auditor — Architecture

## Controlled release topology

The Phase 22 release is a loopback-only Docker Compose demonstration. It is not
a public or multi-instance production deployment.

```mermaid
flowchart LR
    Analyst[Analyst browser] -->|HTTP on loopback| Frontend[React and Vite frontend]
    Frontend -->|Same-origin API proxy| API[Go API]
    API -->|Parameterized queries| PostgreSQL[(PostgreSQL)]
    API -->|Validated pinned HTTPS| DemoTarget[Isolated demo target]
    DemoControl[Loopback demo control] -->|Switch comparison profile| DemoTarget
    Migrate[One-shot migration service] --> PostgreSQL
```

## Component responsibilities

- The React frontend handles sign-in, authorised target registration, scan
  history, findings, comparison, and export links. It treats API and target data
  as untrusted text.
- The Go API owns authentication, CSRF, RBAC, tenant scoping, rate limits,
  destination validation, scanning, deterministic rules, reporting, and
  sanitised errors.
- PostgreSQL stores organisations, users, hash-only sessions/CSRF state,
  authorised targets, immutable scan evidence, findings, scores, and audit
  events.
- The scanner resolves and validates every destination, dials only validated IP
  candidates, retains TLS hostname verification, ignores environment proxies,
  and revalidates every redirect.
- The demo target provides deterministic weak and secure HTTPS profiles. Its
  private-address and local-CA exceptions are exact-host, paired, and disabled
  outside Compose.

## Trust boundaries

1. Browser to frontend/API: authenticated session and CSRF boundary.
2. API to PostgreSQL: parameterised persistence and tenant predicates.
3. API to scanned target: hostile-network boundary protected by URL, DNS, IP,
   redirect, TLS, timeout, size, concurrency, and rate controls.
4. Host to demo control port: local operator boundary; the control API must
   remain bound to `127.0.0.1`.
