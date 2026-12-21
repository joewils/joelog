# Multi-client MCP connections plan

- Status: Server-side implementation authorized and implemented; deployment,
  real-client pilots, policy review, and release approval remain gated.
- Date and vendor-documentation check: 2026-11-23.
- Goal: Self-service connections from VS Code/Copilot, ChatGPT, consumer
  Gemini Apps, and Claude Desktop/web to `https://www.joelog.com/mcp`.
- Scope decision: Consumer Gemini Apps, not Gemini CLI, Gemini Enterprise, or
  the Gemini API. Those products are not substitutes for this requirement.
- Companion deliverables: [End-user connection guides](mcp-clients/README.md).

## Implementation status

Migration `00010`, the persistent registry, explicit audited legacy import,
client disablement/unused cleanup, opt-in DCR with provider callback profiles
and peer/global/storage budgets, multi-client grant/token binding, per-request
consent/CSP, issuer-bearing approval/denial, and client-owned RFC 7009 revocation
are implemented. DCR supports explicit public authentication method `none` only;
secret methods and CIMD fail/not advertised rather than being downgraded.
Existing codes, token digests, and grants are not rewritten.

Login resume now uses a five-minute, single-use server-side record and a
43-character opaque cookie, bounded to 8192-byte authorization requests and
4096 pending records. Consent forms carry a five-minute user/request-bound HMAC;
open forms must be restarted after a server restart, but established
connections and pending login-return records persist.

Help is published by the binary at `/help/mcp` and its four client paths.
The Markdown guides are the reviewed source; run `go generate ./internal/web`
and `npm run build:css` after changing them. The generated template is committed
and requires no production Markdown renderer.

Local validation includes the complete affected-package MariaDB suites,
schema-9 upgrade preservation, race-tested registration/OAuth/mutation flows,
paginated SDK tool discovery, Go vet, and FreeBSD amd64 builds of both binaries.
Chromium/axe passes 30 checks at 320/390/1440px across all five help pages,
consent/retry, and empty/active/revoked connections, including an actual local
OAuth callback and keyboard access. CI checks generated help drift and runs the
MariaDB-backed MCP suites with the Chromium flow.

**Still required outside local implementation:** real VS Code, ChatGPT, consumer
Gemini, and new Claude Desktop/web onboarding through production TLS/proxy/GeoIP,
account eligibility, vendor policy review, endpoint latency, access expiry and
two refresh cycles, and reviewed test-collection writes. No vendor pilot beyond
the earlier reported static Claude Desktop result is claimed. Gemini remains a
launch gate; do not weaken rotating refresh, PKCE, or required `resource`.
The architecture and acceptance matrix below remain the release contract.

## 1. Outcome and current state

A user adds JoeLog's endpoint in a supported client, signs in to JoeLog, chooses
collections and capabilities, and uses the connection without obtaining an
OAuth application registration or copying tokens. Each connection is separately
revocable. Existing Claude connections continue to work.

The owner reported a successful Claude Desktop production pilot on 2026-11-23.
That is not evidence that Claude web, VS Code, ChatGPT, or Gemini has passed.
The recent CSP, consent-layout, and scope-discovery corrections are prerequisites
and must be included in the release, not replaced by this work.

The following table records the pre-implementation baseline, not the current
registry's capabilities.

| Existing surface | Baseline constraint or reuse |
| --- | --- |
| [OAuth implementation](../internal/delegation/oauth.go) | One in-memory public client, one exact redirect, and single-client assumptions in authorization, grants, token exchange, and refresh |
| [Configuration](../internal/config/config.go) | One `MCP_OAUTH_CLIENT_ID`/name/redirect; production redirects must currently use HTTPS |
| [Server composition](../cmd/server/main.go) | Passes the singleton registration into web/MCP dependencies; must wire registry and registration controls end to end |
| [Consent handlers](../internal/web/mcp_handlers.go) | Client display and hidden fields come from the single configured client |
| [Login return](../internal/web/mcp_return.go) | Validated authorization request preserved through browser login; bounded return-cookie/request sizes |
| [CSP middleware](../internal/web/server.go) | Consent currently permits one configured callback |
| [MCP transport and metadata](../internal/mcpserver/server.go) | Stateless Streamable HTTP, OAuth discovery, canonical-host checks, three protocol revisions, paginated tool discovery |
| [Delegation schema](../internal/platform/database/migrations/mariadb/00006_headless_mcp.sql) | Persistent grants and hashed credentials, but no client registry; grant `client_id` is ASCII `VARCHAR(128)` |
| [Connected clients page](../internal/web/templates/connections.html) | Per-grant revocation exists; styling still uses undefined layout classes and needs alignment when updating this surface |

Preserve the existing domain tools, role/plan checks, private storage, mutation
receipts, confirmations, account-security revocation, and independent feature
flags. This is connection/authentication work, not a tool or persistence rewrite.

## 2. Client compatibility matrix

These are documented vendor capabilities, not a JoeLog support certification.
Availability depends on the user's account, region, workspace policy, and client
version. Recheck the linked sources at implementation and publication.

| Client surface | Planned self-service path | Specific acceptance gate |
| --- | --- | --- |
| VS Code with Copilot | Native remote HTTP configuration and automatic OAuth registration; retain an optional pre-registered pilot path | Stable desktop loopback callback, occupied-port fallback, HTTPS callback, and current Copilot configuration format |
| ChatGPT custom MCP app/plugin on web | Add the endpoint, select OAuth and dynamic client registration (DCR), then connect | Actual workspace eligibility, callbacks, issuer identification, tool discovery, schema/annotation interpretation, read and write approvals |
| Consumer Gemini web/mobile | Add a custom app in the web app, OAuth/DCR, then use it in web/mobile | Account eligibility, Google callback families, token-endpoint authentication, `resource` handling, refresh rotation, reconnect/unlink, and write confirmation |
| Claude Desktop/web | Add custom connector by URL and register automatically | Existing static Desktop connection survives; new DCR Desktop and web connections both work |

### Callback policy, not guessed constants

Use the exact callback URIs submitted by clients, checked against server-owned
provider rules at registration, then stored for exact authorization/code-exchange
matching. A provider URL family is a registration constraint, not permission to
redirect an authorization response anywhere in that family.

- **VS Code:** Verify the actual installed client's requests. Documented editor
  callbacks include `https://vscode.dev/redirect` and a loopback listener such as
  `http://127.0.0.1:33418/`. Support RFC 8252 loopback port variation only for
  approved IP-literal loopback callbacks, preserving scheme, IP, path, and query.
  Bind the actual redirect to the issued code and match it exactly on exchange.
  Do not admit arbitrary HTTP URLs, LAN addresses, `0.0.0.0`, or suffix matches.
  Add `localhost` or Insiders variants only with separate validation and tests.
  Verified 2026-12-21 (VS Code 1.151.1): DCR registers all of
  `https://insiders.vscode.dev/redirect`, `https://vscode.dev/redirect`,
  `http://127.0.0.1/`, and `http://127.0.0.1:33418/`; JoeLog accepts all four.
- **ChatGPT:** Read the exact callback from the connection/registration.
  Current documentation distinguishes
  `https://chatgpt.com/connector_platform_oauth_redirect` from
  `https://chatgpt.com/connector/oauth/{callback_id}`. Validate the latter's path
  structure without allowing unrelated paths. Meet RFC 9207 before relying on
  stable-callback behavior.
- **Gemini Apps:** Google's OAuth guide lists
  `https://oauth-redirect.googleusercontent.com/r/*` and `/a/*`, plus sandbox/test
  host equivalents. Interpret these as bounded registration families; persist
  each full callback and reject changed callbacks later. Production must not
  enable sandbox/test hosts unless that specific pilot needs them.
- **Claude hosted surfaces:** Preserve
  `https://claude.ai/api/mcp/auth_callback`. Claude Code and its loopback
  callbacks are out of scope.

Parse URLs, compare exact hosts/schemes/ports, reject credentials/fragments,
control characters, malformed encodings, and ambiguous paths. Never use
`strings.HasSuffix(host, "googleusercontent.com")`, arbitrary host wildcards,
or a requested callback as proof of vendor identity.

## 3. Architecture: DCR first, optional CIMD later

### Why not only four static client IDs?

Multiple static registrations enable managed pilots but still force users to
enter client IDs. They do not satisfy endpoint-only onboarding. Google currently
documents DCR as required for automatic Gemini onboarding even when an
authorization server supports Client ID Metadata Documents (CIMD).

Implement RFC 7591 DCR as the common first release. Keep static registration for
backward compatibility and operator-managed diagnostics. Do not advertise
`client_id_metadata_document_supported` until a real CIMD implementation passes
its own gates. ChatGPT/Claude can use DCR without that declaration.

### Persistent client registry

Add a forward-only embedded MariaDB migration at the next available version:

- Persist client ID, bounded display name, exact registered redirects, source
  (legacy/static/DCR), supported token authentication method, creation/last-use
  timestamps, and enabled/disabled state.
- Generate opaque, high-entropy DCR IDs that fit the existing 128-character
  grant field. Retain the current legacy `claude-desktop` identity exactly.
- For a client authentication method requiring a secret, generate and disclose
  it only once, store a verifier/digest, and never place it in logs or grants.
  End users must never need to handle these secrets.
- Load clients through the OAuth library's client-store interface. Verify a
  client's enabled state on authorization, code exchange, refresh, and protected
  requests. Disabling a client must block its active grants, not just new login.
- Preserve registrations across restart and deployment. Treat registered redirect
  changes as new registrations rather than silently changing an active client.
- Import legacy configuration explicitly with the deployment/admin identity,
  idempotently and before switching traffic. Runtime startup verifies consistency
  rather than silently overwriting registry records from environment values.
- Bound unused-registration retention with a documented cleanup operation;
  never remove clients referenced by live grants or erase retained audit data.

Continue using the existing OAuth library and hashed token store. Check its
multi-redirect and per-client authentication interfaces before implementing an
adapter; do not build a parallel OAuth protocol.

### Registration endpoint and abuse controls

Add canonical-host `POST /oauth/register` and advertise `registration_endpoint`
only when enabled and operational.

- Accept a bounded JSON RFC 7591 request; return `201` with the actual supported
  metadata. Require registered redirects and allow only authorization-code and
  refresh grants, code responses, and supported token authentication methods.
- DCR is publicly reachable without an account or shared registration secret.
  Registration grants no user or collection access. Vendor names supplied in
  metadata remain untrusted display text, not verified badges.
- Initial limits: 16 KiB request body, 8 callbacks, 160-character client name,
  2 KiB per callback, and 30 registrations/minute per TCP peer. Also impose a
  configurable global registration/storage budget; return explicit `429` with
  `Retry-After` when rate-limited, or a clear capacity error when storage is full.
  Tune against NFSN's shared proxy; never trust arbitrary forwarded IP headers.
- Permit the supported callback profiles above; unknown clients fail explicitly.
  Do not fetch client logos, policy URLs, or arbitrary metadata URLs during DCR.
- Start with public clients (`none` plus mandatory PKCE). Capture each real
  vendor's DCR request in a disposable pilot. If a target requires
  `client_secret_basic` or `client_secret_post`, implement and test that explicit
  per-client method before release. Never silently downgrade or accept an
  ignored secret as successful client authentication.
- No dynamic registration management API is needed initially; use new
  registrations and operator disablement. Return standard OAuth registration
  errors without reflecting raw payloads.
- Registration-requested scopes must be supported and remain only a ceiling;
  they cannot create a grant or expand a later user's requested/selected scopes.

### Authorization, consent, token binding, and revocation

Replace the singleton client assumptions throughout, not only in the store:

1. Resolve the registered client and validate its requested callback, resource,
   response type, PKCE S256 challenge, state, and requested scopes.
2. Carry validated client/authorization context through login, consent GET/POST,
   errors/retries, grant creation, and the final redirect. Revalidate hidden
   fields; reject forged or mixed client, scope, and redirect values.
3. Show the client name, callback hostname, exact requested capabilities,
   collections, expiry, and revocation instructions. Preserve JoeLog styling,
   CSRF, password/MFA policy, and explicit unchecked consent.
4. Build consent `form-action` from the validated callback only, on both GET
   and POST/error responses. Other routes remain `'self'`; never append every
   registered callback or an unvalidated query parameter to CSP.
5. Bind codes/tokens/grants to the actual client, redirect, canonical resource,
   user, selected scopes, and collections. A code/refresh credential from one
   client must not work under another client.
6. Preserve 15-minute access tokens, 30-day absolute grant lifetime, refresh
   rotation/replay revocation, one-use codes, and fresh membership/plan checks.
   Adding scopes requires new user consent, not registration or token refresh.
7. Verify issuer (`iss`) correctness on every redirectable success and OAuth
   error before advertising RFC 9207 support. Invalid/unregistered redirects
   must produce local errors, never external redirects.
8. Add an RFC 7009 revocation endpoint and metadata so supported clients can
   invalidate their own token family on unlink. Validate client/token ownership,
   return standard non-disclosing responses, and preserve JoeLog's per-grant and
   revoke-all controls. Client-side removal alone is not assumed to revoke access.

Validate current login-return bounds against full real-client requests; a large
scope list must fail visibly rather than lose state. If cookie/request limits
are insufficient, use a short-lived, single-use server-side authorization
transaction instead of unbounded cookies or logged authorization URLs.

### Gemini-specific compatibility gate

Google's guide combines MCP PKCE guidance with Google Account Linking guidance,
including non-rotating refresh tokens for persistent linking. Do not assume that
the custom consumer-app flow requires all persistent-linking behavior.

Before claiming Gemini support, test real custom-app DCR, token authentication,
`resource` on authorization/code/refresh, access expiry, at least two refresh
cycles, disconnect, reconnect, and app restart. Determine whether Gemini
correctly stores replacement refresh credentials.

**Keep JoeLog's rotating/replay-resistant credentials by default.** If the
consumer flow requires non-rotating tokens, omits required resource binding, or
cannot support the required PKCE flow, block that release. A separate approved
per-client security design is required; do not relax all clients, extend
credentials indefinitely, omit audience validation, or silently use a shared key.
Document the blocker and user-visible availability honestly.

### Metadata, transport, and tool discovery

- Keep one canonical HTTPS endpoint, its existing protocol revisions, and
  authentication challenge. Test each client's actual protocol negotiation.
- Publish consistent supported scopes in both metadata documents. Supported
  vocabulary does not mean granted permissions or enabled mutation tools.
- Keep tool discovery paginated; verify clients follow cursors with writes
  enabled. If a client has a documented tool limit, assess an explicit
  capability profile without changing permission checks or inventing a dispatcher.
- Review read-only/destructive/idempotent annotations for accuracy. Test
  client-required authentication metadata and structured/text tool results.
  Add vendor-specific metadata only if the real client requires it, backed by
  tests; never expose protected tools anonymously to make discovery appear to work.
- Preserve server-enforced idempotency, exact-input confirmation, and stale-write
  checks regardless of the vendor's approval dialogs. No browser CORS relaxation,
  agent signing, legal attestations, or platform administration is added.
- Run cloud-hosted clients through the existing GeoIP/host/proxy rules without
  spoofable `User-Agent` or forwarded-header exemptions. Measure discovery,
  registration, and code exchange below Claude's documented 10-second endpoint
  timeout in the pilot, and check shared-proxy rate-limit behavior under four
  simultaneous clients. Record incompatibilities rather than masking timeouts.

Optional later CIMD support requires SSRF-resistant HTTPS fetching, bounded
responses/timeouts, redirect and DNS-rebinding defenses, validated client
documents and redirects, cache/disable policy, and compatibility tests for
singular/plural authentication-method fields. Resolve the current 128-character
client-ID storage constraint before accepting URL-shaped IDs. CIMD is not a
prerequisite for the DCR release.

## 4. Delivery sequence and migration

| Phase | Deliverable | Exit condition |
| --- | --- | --- |
| 0. Compatibility and policy spike | Disposable app registrations in all four real clients; record callback/auth/refresh/protocol behavior and account eligibility | Gemini uncertainties resolved or explicitly blocked; provider-policy review completed for private firearm-record data and proposed writes |
| 1. Registry foundation | Migration, client store, legacy config import, per-client binding, disablement, scoped CSP, visible consent errors | Existing Claude grants/codes/refresh remain valid; cross-client substitutions fail |
| 2. Self-service onboarding | Protected/authorization metadata, public bounded DCR, provider callback profiles, revocation endpoint | URL-only registration and independent sign-in work without copied tokens or operator IDs |
| 3. End-user experience | Published guides, connection-management styling, support/error messages and schema refresh instructions | A new user follows each eligible client's guide without operator intervention |
| 4. Read-only pilots | Real remote client tests through NFSN TLS/proxy/GeoIP, restart, expiry/refresh, isolation, revocation | Every released client passes its matrix; partial release labels exclude any blocked client |
| 5. Writes and general availability | Test-collection writes, confirmations, retries, safe rollout, documented support policy | Per-client write gates and existing independent release gates pass |

Implemented operator controls:

- `MCP_OAUTH_DCR_ENABLED=false` initially; enable after controlled migration.
- Retain existing `MCP_OAUTH_CLIENT_*` settings as a backward-compatible legacy
  registration. Detect conflicting IDs instead of overwriting registry entries.
- When DCR is enabled, allow the legacy triplet to be absent; if supplied,
  validate the legacy registration together (retaining the existing name default).
  When DCR is off, require at least one enabled persistent registration,
  including previously registered DCR clients. This intentionally permits
  disabling new registration on DCR-only deployments without stranding
  established connections. Update configuration validation/tests, dependency
  wiring, the environment example, and the deployment runbook together.
- Keep endpoint, mutation, and sensitive-form flags independent. DCR activation
  does not activate writes or sensitive forms.
- Provide client-disable and bounded unused-client cleanup operations through
  the existing administration service/CLI with reason and audit evidence.

Apply migrations with the existing migration identity, not at production startup.
Back up and verify restore before deploying; upload binaries to temporary names,
verify, set daemon-readable permissions, and rename as in [deployment](../DEPLOYMENT.md).

Rollback first disables DCR/new client onboarding while preserving established
connections. Disable/revoke a compromised client independently. Endpoint shutdown
does not revoke saved grants; restore-time grant invalidation remains mandatory.
Do not roll back MariaDB migrations or assume the previous binary accepts the
new exact schema version. Use a schema-compatible rollback build or the existing
tested restore-to-new-database procedure.

## 5. Tests and definition of done

### Automated

- Migration/import idempotence; persistent registrations after restart; legacy
  credentials preserved; client disablement enforced at all entry points.
- DCR success and explicit malformed/oversize/unsupported metadata errors;
  full storage/rate budgets; forwarded-address spoofing; no network fetches.
- Callback attacks: lookalike domains, userinfo, fragments, encoded separators,
  unsupported ports/HTTP, cross-client substitution, modified paths/queries,
  and loopback port variation with exact code-exchange binding.
- PKCE rejection, code one-use, wrong resource, foreign client code/refresh,
  expiry, rotation/replay, revocation ownership, account suspension/reset,
  membership/plan loss, restore-time revocation, and no secret-bearing logs.
- Discovery consistency; all `tools/list` pages; protocol negotiation;
  `current_access` granted scopes versus supported scopes and runtime flags.
- Browser consent/login-return/error flows, safe CSP success and blocked foreign
  callbacks, keyboard navigation, 320/390/1440px layout without horizontal
  overflow, and automated WCAG checks. Automated checks do not replace the
  independent accessibility audit.

### Real-client acceptance, recorded separately for each surface

Record date, client version/surface, account eligibility, registration/auth
method, result and sanitized request IDs. Never record codes, secrets, cookies,
tokens, callback query strings, or actual collection contents.

1. Add endpoint from a clean connection; complete login and explicit consent.
2. Discover all expected tools and call `current_access`, `list_organizations`,
   `get_organization`, and `dashboard_stats` with explicit collection IDs.
3. Deny an unconsented collection and a consented collection after membership
   removal; do not leak record existence or contents.
4. Survive server/client restart, access expiry and two successful refreshes;
   verify replay protection separately with disposable credentials.
5. Revoke one connection and deny its next request/refresh while a different
   client's connection remains valid. Test unlink-driven revocation where sent.
6. Test writes only in a dedicated non-regulated fixture collection: one
   reviewed mutation, same-key retry with no duplicate effect, changed-payload
   key conflict, consequential confirmation, and stale-version rejection.
   Do not assume immutable fixture records can be deleted afterward.
7. Re-consent for additional scopes without expanding collection selection
   implicitly. Verify write flags off still block mutations.
8. Complete the end-user guide from a fresh account/workspace where eligible.

Run focused Go tests with the existing disposable MariaDB helper, race-enabled
delegation/MCP tests for concurrency changes, `go vet`, asset build, and the
FreeBSD cross-build. Escalate to release suites and the existing legal/security/
backup/accessibility gates before rollout. Vendor directory publication is a
separate review; no listing or regulated-use approval is implied.

## 6. End-user documentation and publication

The accompanying guides distinguish implemented server functionality from
unverified vendor support. Only the existing Claude Desktop static pilot is
user-reported successful. Do not claim certification until real-client results
exist.

| Document | Purpose |
| --- | --- |
| [Connection hub](mcp-clients/README.md) | Availability, consent, privacy, safe test prompts, write enablement, revocation, shared troubleshooting |
| [VS Code](mcp-clients/vscode.md) | Copilot remote HTTP configuration, sign-in, trust/tool approvals, refresh and diagnostics |
| [ChatGPT](mcp-clients/chatgpt.md) | Eligible custom MCP app/plugin setup, OAuth/DCR, selection, refresh, disconnect |
| [Gemini Apps](mcp-clients/gemini.md) | Consumer eligibility, web onboarding/mobile use, confirmations, unlink and current compatibility gate |
| [Claude](mcp-clients/claude.md) | Existing manual-client pilot plus opt-in automatic registration, Desktop/web verification |

The binary publishes the hub at `/help/mcp` and guides at
`/help/mcp/{vscode,chatgpt,gemini,claude}` using existing embedded web templates.
Link from Account -> Connected clients and the homepage MCP section. Keep a
single reviewed content source and test published pages against the guide
contract; do not introduce a CMS/Markdown runtime merely for these pages.
Include status badges, checked date, prerequisites, screenshots only after
piloting, consent explanations, revoke links, and sanitized support instructions.

## 7. First-party references

Verified 2026-11-23; implementation must recheck behavior rather than hard-code
vendor menus, subscription tiers, or callback identifiers from memory.

- [VS Code MCP configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)
- [VS Code adding and using MCP](https://code.visualstudio.com/docs/agent-customization/mcp-servers)
- [OpenAI connect and test](https://developers.openai.com/plugins/deploy/connect-chatgpt)
- [OpenAI OAuth, DCR/CIMD, issuer and callbacks](https://developers.openai.com/plugins/build/auth)
- [Consumer Gemini custom apps and eligibility](https://support.google.com/gemini/answer/17209137?co=GENIE.Platform%3DDesktop&hl=en)
- [Google OAuth, registration, callbacks and linking](https://developers.google.com/connected-apps/mcp/oauth)
- [Gemini Developer Mode](https://developers.google.com/connected-apps/mcp/dev-mode)
- [Google tool/schema integration standards](https://developers.google.com/connected-apps/mcp/server-optimization)
- [Google Connected Apps policies](https://developers.google.com/connected-apps/connected-apps-policy)
- [Claude custom connector setup](https://claude.com/docs/connectors/custom/add-unlisted)
- [Claude OAuth registration and network requirements](https://claude.com/docs/connectors/building/authentication)
- [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
- [RFC 7591 dynamic registration](https://www.rfc-editor.org/rfc/rfc7591)
- [RFC 8252 native-app loopback redirects](https://www.rfc-editor.org/rfc/rfc8252)
- [RFC 7009 token revocation](https://www.rfc-editor.org/rfc/rfc7009)
