# WebGuard local demonstration target

This container is an intentionally misconfigured test website for local
development, automated integration, and product demonstrations. It must not be
deployed publicly or reused as a production configuration example.

The service contains no real credentials or secrets. It generates an ephemeral
CA and server key in memory at startup. Only the public CA certificate is
written to the shared Compose volume so the local WebGuard backend can retain
normal TLS hostname and chain verification.

## Profiles

- `/profile/secure` supplies strong HSTS, CSP, content-type, referrer, and frame
  controls. It is expected to produce no current production-rule findings.
- `/profile/missing-headers` omits security headers. Primary expected rule IDs:
  `headers.hsts_presence`, `headers.content_type_options`,
  `headers.referrer_policy`, `headers.x_frame_options`, and
  `csp.missing_enforced_policy`.
- `/profile/weak-hsts` uses `max-age=60`. Expected:
  `headers.hsts_max_age`.
- `/profile/weak-csp` deliberately permits wildcard, inline, and dynamic
  execution and omits key directives. Expected CSP findings include
  `csp.unsafe_inline`, `csp.unsafe_eval`, `csp.wildcard_source`,
  `csp.missing_base_uri`, and `csp.missing_frame_ancestors`.
- `/profile/insecure-cookie` emits a local placeholder cookie without Secure or
  HttpOnly and with `SameSite=None`. Expected cookie findings include
  `cookie.missing_secure`, `cookie.missing_http_only`,
  `cookie.same_site_none_without_secure`, and `cookie.root_path`.
- `/profile/permissive-cors` reflects the scanner's attacker origin, enables
  credentials, omits `Vary: Origin`, and permits broad methods and headers.
- `/profile/information-disclosure` deliberately sends `Server` and
  `X-Powered-By` implementation details.
- `/profile/redirect-chain` performs two same-host HTTPS redirects and ends at
  the secure profile.
- `/profile/mixed-issues` combines weak HSTS/CSP, missing browser headers, an
  insecure placeholder cookie, permissive CORS, and disclosure headers.

`/profile/comparison` is the stable same-target before/after fixture. It starts
in mixed mode. Local-only control requests switch it without changing the
registered WebGuard target:

```powershell
Invoke-WebRequest -Method Post http://127.0.0.1:18081/control/comparison/weak
Invoke-WebRequest -Method Post http://127.0.0.1:18081/control/comparison/secure
```

## Local use

Start the normal Compose stack, register
`https://demo-target:8443/profile/mixed-issues` from the WebGuard UI, and run a
scan. The hostname is intentionally resolvable only inside Compose.

The exact-host private-address exception and demo CA trust are both opt-in,
paired settings. They are enabled only for the Compose backend. Outside this
environment, leaving either setting empty preserves the normal public-target
SSRF and platform trust policy.

To run the gated complete before/after integration after Compose is healthy:

```powershell
$env:WEBGUARD_DEMO_API_URL = "http://127.0.0.1:8080"
$env:WEBGUARD_DEMO_CONTROL_URL = "http://127.0.0.1:18081"
# Optional when Compose bootstrap credentials were overridden:
$env:WEBGUARD_DEMO_EMAIL = "admin@webguard.local"
$env:WEBGUARD_DEMO_PASSWORD = "webguard-local-admin-only"
go test ./internal/api -run TestDemoEnvironmentFlow -count=1
```

The integration logs in, retains the HttpOnly session cookie, and sends the
rotating CSRF token for mutations. See
[`../Development Documents/DEMONSTRATION.md`](../Development%20Documents/DEMONSTRATION.md)
for the complete offline presentation flow.

Unit profile contracts do not require Docker:

```powershell
go test ./...
```

## Isolation controls

- Host ports bind to `127.0.0.1`.
- The container runs as a dedicated non-root user with all Linux capabilities
  dropped and a read-only root filesystem.
- The private key is never written to the repository or shared with WebGuard.
- Metadata, loopback, other private hosts, IP literals, and off-host redirects
  remain blocked by the scanner.
- The control endpoint changes only the in-memory comparison profile and is
  available on the loopback-bound health port.
