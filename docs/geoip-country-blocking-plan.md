# JoeLog GeoIP Country Blocking Plan

- Status: Implemented
- Date: 2026-09-07
- Scope: Block all inbound HTTP requests whose source IP resolves to a country other than the United States, using a MaxMind GeoLite2-Country database.

## 1. Outcome

JoeLog should refuse HTTP traffic that originates outside the United States before
any handler, session, or tenant logic runs. A request whose client IP resolves to
a non-US country receives an early `403 Forbidden`; a US request, a private/loopback
request, or an unresolved address is allowed to continue through the existing
middleware chain.

The goal is a defense-in-depth reduction of automated abuse and out-of-scope
traffic, not a compliance control or a guarantee. GeoIP is approximate, VPNs and
proxies defeat it, and MaxMind data is imperfect. This feature must fail safely and
must never block legitimate US operators or health checks.

## 2. Non-goals

- No per-tenant or per-user geo policy. This is a single application-wide gate.
- No city, ASN, or latitude/longitude lookups. Country only.
- No paid MaxMind account or license key requirement. We use the public
  GeoLite2-Country mirror described below.
- No blocking of internal, loopback, or private-range addresses (health checks,
  the NFSN proxy loopback hop, and local development must always pass).

## 3. Existing architecture to build on

- The public site builds its handler in
  [internal/web/server.go](../internal/web/server.go) `NewServer`, wrapping the mux
  as `securityHeaders(mux)` -> `requestLogger(...)` -> `requestID(...)`. Middleware
  lives in [internal/web/middleware.go](../internal/web/middleware.go).
- The admin site wraps its mux in
  [internal/adminweb/server.go](../internal/adminweb/server.go) `NewServer` as
  `requestLimit` -> `securityHeaders` -> `requestID`, and already has a
  `remoteAddress(*http.Request)` helper that reads `request.RemoteAddr`.
- Host routing between public and admin handlers happens in
  [internal/adminweb/host_router.go](../internal/adminweb/host_router.go)
  (`RouteByHost`), which is the outermost wrapper in
  [cmd/server/main.go](../cmd/server/main.go).
- Configuration is environment-driven in
  [internal/config/config.go](../internal/config/config.go) (`Config` struct plus
  `Load`), with stricter validation outside `development`/`test`.
- Deployment is a single supervised FreeBSD (`freebsd/amd64`) daemon behind the
  NearlyFreeSpeech.NET (NFSN) TLS/HTTP proxy; see
  [DEPLOYMENT.md](../DEPLOYMENT.md). The daemon binds to `127.0.0.1:<proxy-port>`,
  so `request.RemoteAddr` is **always the loopback proxy**, never the real client.
  The real client IP must come from the proxy's forwarded header.

### 3.1 Critical: real client IP behind the NFSN proxy

Because the app only ever sees the proxy on `RemoteAddr`, country lookups must use
the forwarded client address. Before implementation, confirm which header the NFSN
proxy sets (`X-Forwarded-For` is the expected one) and whether it appends or
overwrites. The gate must:

1. Only trust the forwarded header when the immediate peer (`RemoteAddr`) is a
   configured trusted proxy (loopback by default). Requests arriving directly
   (not via the proxy) must not be able to spoof their country via a forged header.
2. Parse `X-Forwarded-For` as a comma-separated `client, proxy1, proxy2 …` list and
   select the client address by walking from the right and skipping trusted-proxy
   hops, rather than blindly taking the left-most (client-controlled) entry.
3. Fall back to `RemoteAddr` when no trusted forwarded header is present (e.g. local
   development), which will resolve as loopback and therefore be allowed.

## 4. Country database

### 4.1 Source

Use the public P3TERX mirror of MaxMind GeoLite2:

- Repository: https://github.com/P3TERX/GeoLite.mmdb
- Country database (redirect): https://git.io/GeoLite2-Country.mmdb
- Direct raw path (preferred for scripts, avoids the shortener):
  `https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-Country.mmdb`

The file is the standard MaxMind `.mmdb` binary format, readable by the pure-Go
`github.com/oschwald/maxminddb-golang` reader (already MIT-licensed, no cgo, works
on `freebsd/amd64`).

> Supply-chain note: this is a third-party mirror, not MaxMind directly. Record the
> upstream commit/date and a SHA-256 checksum of the downloaded file in the release
> notes. Verify the checksum at download time in the fetch script. Do not auto-update
> from the internet at runtime.

### 4.2 Packaging and refresh

**Embed the database at build time.** Download the `.mmdb` to
`internal/platform/geoip/data/GeoLite2-Country.mmdb` (`make geoip`) and load it with
`go:embed`. Don't commit it: the MaxMind GeoLite EULA restricts disclosure to third
parties, and the data is CC BY-SA 4.0, not JoeLog's O'Saasy license.
This gives no runtime file dependency, an atomic artifact with the binary, and a
clean fit with the existing immutable `releases/` layout. The trade-off is that a
database refresh requires a rebuild and redeploy, which is acceptable given the
monthly cadence below. Keep the binary file out of unrelated diffs (consider Git LFS
or a documented, isolated refresh commit).

Provide a refresh script `scripts/update-geoip.sh` that downloads the country DB,
verifies its checksum, and writes it into the embed path
(`internal/platform/geoip/data/GeoLite2-Country.mmdb`), which `.gitignore` excludes. GeoLite2 updates
roughly weekly; a monthly refresh-and-rebuild is adequate for this use case.

## 5. New package: `internal/platform/geoip`

Create a small, dependency-light package mirroring the style of
`internal/platform/*`.

### 5.1 Reader/resolver

```go
// Resolver answers country lookups from the embedded MaxMind country database.
type Resolver struct {
	db *maxminddb.Reader
}

//go:embed data/GeoLite2-Country.mmdb
var embeddedCountryDB []byte

// NewResolver opens the embedded .mmdb database.
func NewResolver(database []byte) (*Resolver, error)

// CountryISO returns the ISO 3166-1 alpha-2 code (e.g. "US") for an IP,
// or "" when the address is unknown/unallocated.
func (r *Resolver) CountryISO(ip net.IP) (string, error)

func (r *Resolver) Close() error
```

Only decode the single field needed (`country.iso_code`) into a minimal struct to
keep lookups fast and allocation-light:

```go
var record struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}
```

### 5.2 Client IP extraction

Add a `ClientIP` helper (or extend the existing `remoteAddress` logic) that
implements §3.1: trusted-proxy check, right-to-left `X-Forwarded-For` walk, and
`RemoteAddr` fallback. Return a `net.IP`. Treat unparseable input as "no country"
(allow), never as a hard error that blocks traffic.

## 6. Middleware: `countryGuard`

Add middleware in `internal/web` (and reuse for adminweb, or place the shared logic
in the `geoip` package with thin adapters). Behavior:

1. Extract the client IP (§5.2).
2. If the IP is nil, loopback, private (RFC 1918 / RFC 4193), link-local, or
   otherwise non-global, **allow** (health checks, proxy hop, dev).
3. Look up the country. On resolver error or empty result, **allow** (fail-open) and
   log at `warn` with the request ID — do not block on data gaps.
4. If the country is `US`, allow. Otherwise, respond `403 Forbidden` with a short
   plain-text body, set `Cache-Control: no-store`, and log a structured `info` event
   (`request_id`, redacted/truncated path, country code, and a coarse/hashed IP —
   avoid logging full client IPs as PII where possible).

Placement: put `countryGuard` **outermost or just inside `requestID`** so blocked
requests still get a request ID for logs but are rejected before logging bodies,
sessions, tenant resolution, or rate limiting. Suggested public chain:

```
requestID( countryGuard( requestLogger( securityHeaders( mux ) ) ) )
```

Apply the same guard to the admin handler chain in
[internal/adminweb/server.go](../internal/adminweb/server.go). If both handlers sit
behind `RouteByHost`, an alternative is to wrap the single `rootHandler` in
[cmd/server/main.go](../cmd/server/main.go) once — simpler, and guarantees identical
policy for public and admin. Recommend wrapping the shared `rootHandler`.

## 7. Configuration

Add to `Config` and `Load` in [internal/config/config.go](../internal/config/config.go):

| Env var | Default | Meaning |
| --- | --- | --- |
| `GEOIP_BLOCKING_ENABLED` | `false` in dev/test, `true` otherwise | Master switch for the guard. |
| `GEOIP_ALLOWED_COUNTRIES` | `US` | Comma-separated ISO alpha-2 allow-list (keeps the door open for later additions without code changes). |
| `GEOIP_TRUSTED_PROXIES` | `127.0.0.0/8,::1/128` | CIDR list of proxy peers whose forwarded header is trusted. |
| `GEOIP_FAIL_OPEN` | `true` | If the embedded DB fails to load at startup, run without blocking (log loudly) instead of refusing to boot. |

Because the database is embedded at build time, no path configuration is needed and
the resolver cannot be "missing" at runtime — a load failure means a corrupt or
incompatible embedded artifact and should be caught in CI/tests before release.

Validation notes:
- Normalize country codes to upper-case; reject non-two-letter tokens.
- Parse trusted-proxy CIDRs at load; fail fast on malformed input.
- If the embedded DB fails to parse at startup and `GEOIP_FAIL_OPEN=false`, refuse to
  start (consistent with the existing "fail fast on missing production config"
  pattern); otherwise log loudly and run with the guard disabled.

Wire the resolver in [cmd/server/main.go](../cmd/server/main.go): build it once at
startup from the embedded bytes, log the DB build date/record count, inject it into
`web.Dependencies` (and adminweb if guarding separately), and wrap `rootHandler`.

## 8. Security considerations

- **Header spoofing.** Never trust `X-Forwarded-For` from a non-trusted peer. This is
  the single most important correctness/security point — see §3.1.
- **Fail-open vs fail-closed.** Default to fail-open for missing data and DB gaps to
  avoid self-inflicted outages; make the startup behavior configurable via
  `GEOIP_FAIL_OPEN`. A GeoIP outage must not take JoeLog down for US users.
- **IPv6.** Ensure both the header parser and the `.mmdb` lookup handle IPv6; NFSN may
  present IPv6 client addresses.
- **PII/logging.** Client IPs and coarse geolocation are personal data. Log a hashed
  or truncated IP plus the country code, not raw IPs, and reflect this in the privacy
  policy ([internal/web/templates/privacy.html] and
  [docs/legal-pages-plan.md](legal-pages-plan.md)).
- **Licensing/attribution.** GeoLite2 requires attribution ("This product includes
  GeoLite2 data created by MaxMind, available from https://www.maxmind.com"). Add it
  to the security/technology page and NOTICE.
- **DoS shape.** The guard runs before rate limiting for the public site; keep the
  lookup O(1)-ish and allocation-light so it cannot be abused to burn CPU.

## 9. Testing

- `internal/platform/geoip` unit tests: known US IP -> `US`; known non-US IP ->
  other; loopback/private -> allowed; malformed/empty -> allowed. Use a tiny fixture
  `.mmdb` in `testdata/` or a stub resolver interface so tests do not depend on the
  full production database.
- `X-Forwarded-For` parsing tests: single client, client+proxy chain, spoofed header
  from an untrusted peer (must be ignored), IPv6, and missing header.
- Middleware tests in `internal/web` and `internal/adminweb`: US request passes;
  non-US request gets `403`; `/healthz` from loopback always passes; guard disabled
  by config is a no-op.
- Config tests: parsing of allow-list, trusted proxies, and fail-open flag, including
  invalid inputs.
- Keep the guard behind an interface so most tests inject a deterministic stub rather
  than the real database.

## 10. Rollout

1. Land the `geoip` package, config, and middleware with `GEOIP_BLOCKING_ENABLED`
   defaulting off; verify the full suite (`make test`) with the guard both on and off.
2. Deploy with blocking **disabled** but the resolver loaded; add temporary log-only
   mode (log the country decision without enforcing) to measure would-be blocks and
   confirm US traffic resolves correctly through the NFSN proxy header.
3. Confirm `X-Forwarded-For` handling against real NFSN traffic (this is the highest
   deployment risk — a wrong header assumption blocks everyone or blocks no one).
4. Enable enforcement (`GEOIP_BLOCKING_ENABLED=true`) once log-only data looks correct.
5. Document the monthly `.mmdb` refresh (script + checksum) in
   [DEPLOYMENT.md](../DEPLOYMENT.md).

## 11. Open questions

- Exact forwarded header and format emitted by the NFSN proxy (verify before enabling
  enforcement).
- Whether admin and public should ever diverge (recommend identical policy via a
  single `rootHandler` wrapper).
- Custom-domain tenants (per [ADR 0004](adr/0004-custom-domain-routing.md)): confirm
  the same forwarded-header assumptions hold for aliased hostnames.
