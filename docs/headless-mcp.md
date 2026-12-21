# Headless MCP

JoeLog exposes collection workflows through the official Go MCP SDK at
`/mcp`, using stateless Streamable HTTP and JSON responses. It runs in the
existing server and preserves its canonical-host, GeoIP, role, plan, private
storage, and shutdown boundaries. There is no separate stdio executable.
Supported protocol revisions are `2026-07-28`, `2025-11-25`, and `2025-06-18`.
The latter two retain initialization/notification compatibility; session IDs do
not authenticate or select collections.

The [implementation plan](headless-mcp-server-plan.md) was approved. Reads,
mutations, collaboration, attachments, reports, audits, inspections, and
sensitive draft adapters are implemented. **Implementation is not production
release approval:** the existing security, legal/compliance, backup/recovery,
accessibility, and client-pilot gates still apply. All MCP flags default off.

## Setup

For client-specific onboarding, see the [end-user connection guides](mcp-clients/README.md).
The [multi-client connections plan](mcp-client-connections-plan.md) tracks
implemented server support and outstanding real-client gates for VS Code,
ChatGPT, consumer Gemini Apps, and Claude. The binary also publishes these
guides at `/help/mcp` and `/help/mcp/{vscode,chatgpt,gemini,claude}` even when MCP
is disabled, with a deployment-availability notice.

Apply migrations `00006` through `00010` using the existing controlled MariaDB
migration process before enabling the endpoint. They add delegated grants and
hashed credentials, mutation receipts, confirmations, transfer tickets, and an
encrypted notification outbox, then the persistent OAuth registry and bounded
login-return transactions. Development/test startup applies migrations;
production startup does not. Schema version **10** is required even with MCP off.

```dotenv
PUBLIC_BASE_URL=https://joelog.example
MCP_ENABLED=true
MCP_MUTATIONS_ENABLED=false
MCP_SENSITIVE_FORMS_ENABLED=false
MCP_OAUTH_DCR_ENABLED=false
MCP_OAUTH_DCR_MAX_CLIENTS=10000
MCP_OAUTH_DCR_GLOBAL_PER_MINUTE=120
MCP_OAUTH_CLIENT_ID=your-registered-client
MCP_OAUTH_CLIENT_NAME=Your MCP client
MCP_OAUTH_REDIRECT_URI=https://client.example/oauth/callback
```

For an existing static registration, preserve its **exact** ID, name and callback
and run the new administration binary before restarting:

```sh
bin/joeffl-admin migrate
bin/joeffl-admin import-mcp-client --confirm "Preserve the existing OAuth pilot"
```

Use the controlled migration/administration database identity, not daemon
startup, to perform this import. It is idempotent and audited. Conflicting
metadata fails rather than overwriting or re-enabling a registration. Existing
grants, authorization codes and token digests are unchanged; users need not
re-consent just because the registry is introduced. Runtime startup verifies
configured legacy metadata against the registry and never imports silently.

After confirming the existing connection still reads and refreshes, enable
`MCP_OAUTH_DCR_ENABLED=true` for controlled automatic-registration pilots.
For DCR-only deployments, leave the three `MCP_OAUTH_CLIENT_*` values blank.
When DCR is disabled, at least one enabled persistent client must already exist;
previously registered DCR clients still work, including on DCR-only deployments.
The existing default client name is retained if an ID/redirect are configured
without a name, but ID and redirect must be supplied together.

Start with read-only access. Enable `MCP_MUTATIONS_ENABLED` explicitly for writes.
Sensitive form reads additionally require `MCP_SENSITIVE_FORMS_ENABLED`; form
writes require both flags. Preserve the existing persistent
`FORM_4473_ENCRYPTION_KEY`: forms use it directly, while invitation delivery uses
a domain-separated derived encryption key. Invitation creation also requires a
configured SMTP mailer and the lifecycle-managed outbox worker.

Configure the client for remote HTTP at `https://joelog.example/mcp` and OAuth
authorization code with **PKCE S256**, the registered client ID, and the exact
registered redirect URI for the legacy pilot. With DCR enabled, compatible
clients register by endpoint URL without operator IDs or copied tokens.
Only public clients explicitly requesting `token_endpoint_auth_method=none`
are supported. Omission defaults to an unsupported secret method under RFC 7591
and is rejected, as are `client_secret_basic`, `client_secret_post`, and
nonempty client secrets/Authorization headers. CIMD is not implemented or
advertised. Real vendor requests must be piloted; implementation alone is not
client certification, especially for consumer Gemini refresh/resource behavior.

Discovery endpoints:

- `/.well-known/oauth-protected-resource/mcp`
- `/.well-known/oauth-authorization-server`
- `/oauth/authorize` (interactive login/consent)
- `/oauth/token` (authorization-code exchange and refresh)
- `/oauth/register` (public RFC 7591 POST; routed/advertised only with DCR enabled)
- `/oauth/revoke` (RFC 7009 POST; own access/refresh token family only)

Production requires a canonical HTTPS origin without credentials, path, query,
or fragment. Static HTTP redirects/issuers are only for development/test;
DCR permits narrow IP-literal desktop loopback HTTP callbacks in production.
Preserve the
canonical `Host` when proxying to a loopback listener. Exact application host
checks replace the SDK's localhost-only check, so a canonical-host reverse proxy
works without admitting arbitrary hosts. Do not log authorization headers,
OAuth codes, query strings containing capabilities, or tool arguments/results.
Browser-origin calls to protocol/token/registration/revocation endpoints are rejected; browser MCP
clients are not supported. Website session cookies never authenticate MCP.

Both discovery documents advertise the complete delegated scope vocabulary.
Advertising a scope does not grant it or enable its tools: runtime flags,
explicit consent, live roles, and plan requirements still apply.

The OAuth consent route (`GET` and `POST /oauth/authorize`) adds only that
request's fully validated registered callback to CSP `form-action`. Other pages
and invalid requests retain `form-action 'self'`; query parameters cannot expand
the registry. User/request-bound consent signatures reject changed client,
callback, resource, PKCE, state and requested scopes. Open consent forms expire
after five minutes or a process restart; restart those attempts, not established
connections. Login return uses a single-use five-minute server-side record,
not the authorization URL in a cookie (8192-byte URL, 4096 pending-record caps).
If consent appears to reload and the browser
reports a `form-action` violation for the client callback, deploy the corrected
binary and restart the connection from the client to load a fresh consent page.
Keep authorization codes, callback query strings, and tokens out of diagnostics.

### Registration policy and operations

DCR accepts at most 16 KiB JSON, eight callbacks, a 160-character display name,
and 2048 bytes per callback. Optional descriptive URLs are not fetched or
returned; client names are unverified text. Registration itself grants no data
access. Requested scopes are only a ceiling; user consent can grant less but
cannot expand them. If authorization omits scopes, the default is the allowed
intersection of identity, collection, and inventory reads, shown unchecked.

Approved callback profiles are Claude's hosted callback; VS Code's HTTPS
`vscode.dev/redirect` and `insiders.vscode.dev/redirect` and HTTP
`127.0.0.1`/`[::1]` loopback; ChatGPT's stable or
single-segment connector callback; and Google's production
`oauth-redirect.googleusercontent.com/r/{id}` or `/a/{id}`. Sandbox hosts,
localhost, arbitrary HTTP/LAN callbacks, encoded/ambiguous paths, userinfo,
fragments, and unrelated vendor paths are rejected. DCR loopback registrations
allow RFC 8252 port fallback while preserving IP, path and query; a portless
loopback registration (VS Code sends `http://127.0.0.1/`) matches any port.
Registration is all-or-nothing: one rejected callback fails the request, and
VS Code then falls back to prompting for a manual client ID. The actual
authorization callback must match **exactly** at code exchange.

There are 30 registration attempts/minute/TCP peer and eight concurrent
registrations/process, plus a DB-serialized global successful-registration rate
(default 120/minute) and DCR storage capacity (default 10000). The global/storage
controls persist across restart and apply across processes. Peer limits never
trust forwarded headers; NFSN's shared proxy may share a budget. A full budget
returns explicit `429`/`Retry-After`, not fake success. Tune the two documented
budget settings with pilot evidence, not spoofable proxy exemptions.

```sh
bin/joeffl-admin disable-mcp-client '<client-id>' --confirm "Compromised integration"
bin/joeffl-admin cleanup-mcp-clients --confirm "Unused registration retention"
```

Client IDs appear on Connected clients. Disablement blocks authorization,
exchange, refresh, protected use, and existing grants immediately on subsequent
requests; other clients are unaffected. Cleanup removes at most 100 unused DCR
registrations older than 30 days per invocation. Any grant history, including
expired/revoked grants, retains its client. Both operations require a reason and
append platform audit evidence; cleanup never deletes grant/audit history.
Use a new registration rather than editing active callbacks.

Disabling DCR stops new registrations only. It preserves all existing
registrations and connections. Disable the endpoint independently or revoke
grants if stopping access is intended. Never use down migrations or an older
schema-incompatible binary as a feature toggle.

### Updating the end-user help

Edit the Markdown guides in `docs/mcp-clients`, then run:

```sh
go generate ./internal/web
go run ./cmd/mcp-help-gen -check
npm run build:css
```

The generated embedded template is the website's copy of those same guides.
Goldmark is used only by the build-time generator; no Markdown renderer or
source-file access is needed in the production binary. Check generated help,
320/390/1440px layout, accessibility, consent and revocation when publishing.

## Delegation and boundaries

Consent requires an active, verified user, explicit collection and scope
selection, a fresh password and enabled MFA, and website CSRF protection.
Account-security ceremonies remain human-controlled. Access tokens last 15
minutes; codes and confirmations last five minutes; grants and refresh
credentials have an absolute 30-day lifetime. Credentials are stored as digests.
Refresh credentials rotate, and replay revokes the grant.

Every tenant operation supplies `organization_id`; no browser-selected/default
collection is inherited. Scopes are additional restrictions, not a way around
live membership, organization status, role, plan, or inspector grants.
Organization creation and invitation acceptance do not expand consent: authorize
a new grant before operating on the newly accessible collection.

Users manage grants at **Account -> Connected clients**, or with the connection
tools. Password reset and administrator account suspension/session revocation
invalidate delegated grants. Membership and inspector changes affect subsequent
operations and artifact downloads immediately. Inspector tools use the dedicated
book-grant-filtered service, never an elevated ordinary inventory service.

### Enabling writes on an existing connection

`inventory:write` is an OAuth scope, not an `inventory_write` tool. Its consent
label is **Inventory changes**; the tools include `inventory_acquire`,
`inventory_dispose`, and `inventory_correct`.

After setting `MCP_MUTATIONS_ENABLED=true`, restart the daemon. Revoke the old
read-only connection in JoeLog, reconnect the client, and explicitly approve
**Inventory changes** for a test collection. Existing grants and token refreshes
do not automatically acquire additional scopes. If the client retains stale
discovery or consent settings, remove and re-add the connector.

Call `current_access` and check `mutations_enabled` is true and `scopes` contains
`inventory:write` (not merely `supported_scopes`). Refresh tool discovery and
follow all `tools/list` continuation cursors. No inventory mutation is needed to
perform these checks.

## Tool and scope reference

The discovered input schemas are authoritative for exact fields. Tool discovery
itself is paginated; follow its continuation cursor.

| Workflow | Tools | Delegated scopes |
| --- | --- | --- |
| Identity/security | `current_access` (safe security status, grant and capabilities), `list_connections`, `connection_revoke` | `identity:read`, `connections:read`, `connections:revoke` |
| Collections | `list_organizations`, `get_organization`, `organization_create` | `organizations:read`, `organizations:create` |
| Inventory | `inventory_search`, `inventory_record`, `dashboard_stats`, `managed_values`, `inventory_clone_template`, `inventory_acquire`, `inventory_dispose`, `inventory_correct` | `inventory:read`, `inventory:write` |
| History | `inventory_history`, `audit_events` | `history:read`, plus inventory read where required |
| Profiles/books/contacts | `licenses_list`, `books_list`, `contacts_list`, `license_create`, `book_create`, `contact_create` | `inventory:read`, `inventory:write` |
| Locations | `locations_list`, `location_create`, `location_update`, `location_deactivate` | `locations:read`, `locations:manage` |
| Possession | `possession_state`, `possession_history`, `possession_change`, `possession_correct` | `locations:read`, `possession:write` |
| Documents | `documents_list`, `documents_prepare_upload`, `documents_upload_chunk`, `documents_commit_upload`, `documents_prepare_download`, `documents_read_chunk` | `documents:read`, `documents:upload` |
| Audits | `audits_list`, `audit_detail`, `audit_create`, `audit_item_found`, `audit_item_not_located`, `audit_item_reset`, `audit_complete` | `audits:read`, `audits:write` |
| Reports | `reports_list`, `report_request`, `report_status`, `report_generate`, `report_download` | `reports:read`, `reports:write` |
| Team | `team_list`, `notification_status`, `collaboration_invite`, `collaboration_revoke`, `collaboration_remove`, `collaboration_accept` | `team:read`, `team:manage`, `invitations:accept` |
| Inspectors | `inspector_grants_list`, `inspector_grant_create`, `inspector_grant_revoke`, `inspector_inventory`, `inspector_record_lookup` | `inspectors:manage`, `inventory:read` |
| Sensitive drafts | `forms4473_definition`, `forms4473_list`, `forms4473_get`, `forms4473_available_documents`, `forms4473_create`, `forms4473_save`, `forms4473_record_nics`, `forms4473_link_document`, `forms4473_void` | `forms:read`, `forms:write` |
| Human form ceremonies | `forms4473_handoff`, `forms4473_correct` | `forms:read` |
| Consequential confirmation | `prepare_confirmation` | The target operation's scope |

History and advanced operations retain existing plan requirements. Downgrades
preserve whatever historical reads the domain service permits; MCP does not
silently re-enable unavailable writes. Location/custodian redaction applies to
records, history, dashboard data, audit snapshots, and role-aware projections.
Clone templates exclude serial numbers, parties, dates, prices, disposition,
and possession; cloning requires a separate explicit acquisition.

Platform administration, arbitrary SQL/shell/URL fetching, retention deletion,
roadmap-only imports/billing, agent signing, and account-security ceremonies
are intentionally not protocol operations.

## Mutation contract

Database mutations normally use:

```json
{
  "organization_id": "consented-collection-uuid",
  "input": {"operation_specific": "values"},
  "idempotency_key": "caller-generated-stable-key",
  "confirmation": "only-for-consequential-operations"
}
```

Account operations omit the outer `organization_id`. Idempotency keys are
1-128 ASCII letters/digits or `._:-`. Receipts bind the actor, organization,
operation, and normalized input and commit with domain changes and audit events.
Chained audit payloads retain the real user and add safe client/grant/correlation
metadata under `_delegation`; raw input and credentials are not added there.
Identical retries return the saved result after live authorization checks;
changed inputs conflict. Do not change a key after an uncertain response until
checking the existing operation. Versioned mutations require `expected_version`;
location changes require the last observed `expected_updated_at`.

Disposition, corrections, possession changes, location deactivation, audit
completion, team access changes, inspector grants, connection revocation,
invitation acceptance, and form voiding require `prepare_confirmation` first:

```json
{
  "organization_id": "consented-collection-uuid",
  "operation": "audit_complete",
  "input": {"audit_id": "audit-uuid"}
}
```

Pass the returned token to the exact mutation. It is actor/operation/input-bound
and consumed atomically. For account confirmations use your user UUID as the
confirmation's `organization_id`. Confirmations are technical safeguards, **not
proof of human consent or legal attestations**.

Form tools use flat inputs rather than the nested envelope. Existing-form
writes require `form_id`, `expected_version`, and `idempotency_key`.
For `forms4473_void`, prepare the exact
`{organization_id,form_id,expected_version,reason}` payload. Sensitive responses
remain encrypted at rest and are not copied into plaintext mutation receipts.
Certification, finalization and signed correction return website handoffs only.
Recording NICS stores a supplied result; it performs no external background
check, eligibility decision, certification, or transfer authorization.
The Form 4473 definition remains an unapproved draft.

## Artifacts and durable jobs

Document upload/download preparation returns a five-minute ticket bound to
actor, delegated grant, collection, and firearm. Uploads accept PDF, JPEG, or PNG,
up to **10 MiB decoded**, with MIME, digest and quota checks. Send bytes to
`PUT /mcp/artifacts/uploads/{ticket}`, then commit the upload
with its tool. Downloads use
`GET /mcp/artifacts/downloads/{ticket}`.
URLs are locators, not credentials: each request also needs the bearer token.
For clients without authenticated binary HTTP support, use the bounded base64
chunk tools (256 KiB decoded per chunk). Resume at returned offsets and verify
the final SHA-256. Retrying an identical chunk/commit is safe.

Staging permits four uncommitted tickets per grant/collection. Each issuance
opportunistically deletes up to 100 expired tickets, including staged bytes;
there is no background staging sweeper. Retained document objects are never
deleted by these tools. Operators should monitor staging growth during idle
periods; expired tickets cannot authorize access.

`report_request` needs a book ID and queues a durable job for existing bound-book,
collection-inventory, or barcode-label formats. Call `report_generate` to process
it; it is not automatically processed by a new background report worker.
`report_status` survives restarts. Failed jobs can be retried; abandoned running
jobs can be reclaimed after ten minutes. Completed artifacts are immutable and
return unchanged. `report_download` returns integrity metadata and an authenticated
HTTP URL, or at most 256 KiB of base64 content when `length` is supplied.
Permissions and SHA-256 are checked again on download.

Invitations atomically queue encrypted notification payloads. The tracked worker
retries deliveries every five seconds with exponential failure backoff. A
successful mutation reports **queued**, not delivered; owner/admin clients use
`notification_status` to inspect attempts, retry time, and final state. Failures
are logged without recipients, bodies or capability tokens. Delivered/cancelled
payloads are erased. SMTP is at-least-once across crashes: a repeated message
contains the same single-use invitation. Delivery holds a bounded transaction
lock while sending; SMTP is cancelled after 20 seconds to allow retry state to
persist within the worker's 30-second transaction deadline.

## Limits, errors, and operations

List tools default to 25 and allow at most 100 records per page, with continuation
metadata. A full page can lead to one final empty page. Sensitive child
collections share `children_page` and `children_next_page`. Inventory/history
keep their existing total/page contract.

Requests have a two-minute context deadline, 1 MiB protocol-body limit, and 4 MiB
tool-result budget. Per process, peer limits are 180 requests/minute and 32
concurrent requests (8 per peer); authenticated accounts have 120/minute and 16
concurrent requests (4 per account). Collection resolution has a 240/minute
organization budget; report generation allows 10/minute per account/collection.
HTTP throttles include `Retry-After`. Reverse proxies must preserve the canonical
host, permit binary bodies up to 10 MiB, and use timeouts compatible with these
budgets. Peer limits use the TCP peer, not untrusted forwarding headers; size
upstream limits deliberately for shared reverse proxies.

Business failures return `ok:false`, an MCP error flag, a stable code, safe
message, retry guidance and correlation ID. Protocol/schema failures remain SDK
errors. Logs must not capture raw payloads or credentials.

Before exposing a restored database, invalidate restored delegated credentials:

```sh
bin/joeffl-admin revoke-mcp-grants --confirm "Restored database validation"
```

Run this with the restored environment's normal database configuration, while
traffic is stopped. It revokes grants/credentials and removes confirmations and
transfer tickets, including staged bytes. This is not a backup or restore tool.
Rollback can disable new registration alone; shutting down MCP disables all four
MCP flags and revokes grants if later re-enable must not restore access. Preserve migrations,
regulated records, audit events and completed report artifacts.

## Verification and release gates

Automated coverage includes OAuth/PKCE exchange, replay/rotation/revocation,
consent and login return, actual SDK HTTP discovery/calls, transactional
receipts/confirmations, live membership/plan boundaries, stale writes, private
10 MiB transfers, form human boundaries, report generation/recovery/integrity,
audit closure, invitation retry/status, and administration invalidation.
See `internal/mcpserver/*_test.go`, `internal/delegation/*_test.go`, and related
domain/web tests for executable cases.

Run `make test` with its Docker-backed disposable MariaDB, or the same Go suite
against an isolated MariaDB instance using `MARIADB_TEST_DSN`; then `go vet ./...`
and `make build`. Use race-enabled delegation/MCP tests for concurrency changes.

A passing SDK integration test does not certify VS Code or an independently
implemented client. Before production enablement, complete their OAuth/redirect/
protocol/proxy pilot matrix, an isolated restore-and-revocation drill, and the
existing independent security/legal/compliance/accessibility release gates.
