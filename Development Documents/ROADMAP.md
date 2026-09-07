# WebGuard Auditor — Future Development Roadmap

## Before hosted deployment

- Replace the Vite demo server with a hardened static frontend and TLS reverse
  proxy.
- Introduce trusted-proxy configuration, distributed rate-limit state, and
  multi-instance tests.
- Add secret-managed bootstrap or invitation workflows and remove predictable
  fallback credentials.
- Define production PostgreSQL TLS, backup, retention, recovery, and migration
  procedures.
- Add whole-request timeout and deployment-level connection limits.
- Complete human security review and obtain green hosted CI/container/SBOM
  evidence.

## Product evolution

- Add queued asynchronous scans with progress and cancellation.
- Add scheduled scans, retention policies, audit-log viewing, and organisation
  administration.
- Expand deterministic rules only with versioning, bounded evidence, false
  positive analysis, and security review.
- Add report signing, release version metadata, and controlled evidence
  retention.
- Improve accessible analyst workflows and larger scan-history navigation.

## Security research

- Track new special-purpose and cloud metadata ranges.
- Evaluate DNS and egress enforcement at the container/network layer.
- Expand TLS posture carefully without weakening verification or increasing
  active probing.
- Reassess CORS coverage for configurable routes while preserving strict
  request bounds and credential-free behavior.
