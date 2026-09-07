# WebGuard Auditor — Security Data Flow

```mermaid
sequenceDiagram
    participant User as Analyst
    participant UI as Frontend
    participant API as Go API
    participant DB as PostgreSQL
    participant DNS as Resolver
    participant Site as Demo target

    User->>UI: Sign in
    UI->>API: Credentials over loopback HTTP
    API->>DB: Lookup user and verify Argon2id hash
    DB-->>API: User and hash-only session state
    API-->>UI: HttpOnly session cookie and CSRF token
    User->>UI: Confirm authority and start scan
    UI->>API: Target and scan requests with CSRF
    API->>DB: Tenant-scoped target lookup
    API->>API: User, peer-IP, target limits and cooldown
    API->>DNS: Resolve target
    DNS-->>API: All candidate addresses
    API->>API: Reject blocked or mixed destinations
    API->>Site: Pinned bounded HTTPS request
    Site-->>API: Untrusted headers and TLS metadata
    API->>API: Redact, bound, evaluate deterministic rules
    API->>DB: Atomic immutable scan evidence
    API-->>UI: Sanitised identifiers, findings, and scores
    User->>UI: Export report
    UI->>API: Authenticated export request
    API->>DB: Tenant-scoped persisted evidence
    API-->>UI: Encoded JSON, neutralised CSV, or escaped HTML
```

## Data handling rules

- Passwords, session tokens, and CSRF tokens are never stored in plaintext.
- Response bodies, URL query values, raw cookie values, private keys, and raw
  dependency errors are not persisted in scan evidence.
- `Set-Cookie` is reduced to bounded value-free attributes and redacted before
  transaction storage.
- Target-controlled strings remain untrusted through the UI and report paths.
- Ownership comes from the authenticated server context, never request-supplied
  owner fields.
- Detailed operational errors stay in structured logs; clients receive stable,
  request-correlated error envelopes.
