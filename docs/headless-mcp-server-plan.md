# Headless MCP Server Plan

- Status: Approved by the user; implementation and remaining release gates are documented in [Headless MCP](headless-mcp.md)
- Date: 2026-10-30
- Implementation authorization: User approved implementation. Production deployment and regulated-use approval remain separate gates.

## 1. Goal and interpretation

Give registered JoeLog users a remote Model Context Protocol (MCP) interface for operating their collections without scraping pages or driving the web application. Support both reads and writes across existing user-facing workflows, subject to the same membership roles, subscription entitlements, inspector grants, retention rules, and compliance restrictions as the website.

Proposed interpretation of **headless**:

- MCP clients connect directly over HTTPS; normal collection operations require no browser, HTMX, cookies, or local database access.
- Initial authorization may open the existing website for login, MFA, and explicit consent. Clients subsequently use delegated credentials.
- Human attestations and account-security ceremonies are not silently delegated to an AI agent. Their boundaries are explicit below.
- A separate executable is not necessary: the first release runs a headless protocol endpoint inside the existing Go server. Process separation can follow if operational evidence warrants it.

**Completion means full approved workflow coverage, not just inventory search.** The read-only phase below is a rollout checkpoint, not the finished product.

## 2. Existing foundations and gaps

The plan is grounded in the current working tree, including in-progress changes. Those changes must be preserved and reconciled when implementation starts.

| Area | Existing foundation | MCP work needed |
| --- | --- | --- |
| Composition and routing | [Server entry point](../cmd/server/main.go), [web server](../internal/web/server.go), separate administration routing, optional GeoIP guard | Compose MCP without bypassing host routing, GeoIP, logging, or shutdown |
| Identity | [Authentication](../internal/identity/auth.go), [identity lifecycle](../internal/identity/lifecycle.go), verified email, TOTP and recovery codes | Delegated authorization, consent, scoped tokens, revocation, connected-client management |
| Tenant selection | [Tenant middleware](../internal/web/tenant_context.go), [organization service](../internal/organizations/service.go), membership-bound tenant stores | Explicit, grant-constrained tenant selection instead of browser cookie/default-organization behavior |
| Permissions | [Roles](../internal/organizations/roles.go), [entitlements](../internal/entitlements/entitlements.go), service-level checks | Scope checks in addition to existing permissions, fresh membership resolution, field-safe protocol DTOs |
| Collection operations | [Inventory service](../internal/inventory/service.go), records, contacts, locations, possession, search | Typed tool adapters; reuse existing validation, transactions, versions, and audit events |
| Collaboration | [Collaboration service](../internal/organizations/collaboration.go) | Expose existing actions, preserve email delivery, prevent credential or invitation-token disclosure |
| Reports and inspections | [Reports service](../internal/reports/service.go), exports, inventory audits, inspector grants | Report status/artifact access, bounded execution, restricted inspector tools |
| Attachments | [Documents service](../internal/documents/service.go), private local/S3 storage, SHA-256 verification | Authenticated bounded binary upload/download without public object URLs |
| Form 4473 | [Form service](../internal/forms4473/service.go), encrypted responses, draft definition | Sensitive-data scope, controlled workflow exposure, explicit human-attestation boundary |
| Protocol support | No MCP SDK dependency in [go.mod](../go.mod) | Select and pin the official Go SDK and a maintained OAuth implementation after approval |

Important distinctions:

- The accepted [authentication ADR](adr/0003-authentication-and-sessions.md) describes architectural intent, not an already implemented OAuth server.
- Older planning documents are not authoritative for current limits. For example, the Starter lifetime-record limit is currently disabled for beta in the entitlement code; MCP must reuse that policy, not hard-code 25.
- Inventory's service constructor excludes the inspector role. Inspector requests must use the dedicated grant-filtered report/inspection service, not be elevated to guest.
- Some existing list methods return whole slices. MCP needs bounded service queries before exposing them at collection scale; truncating an already unbounded result is not sufficient.
- Bulk import, billing-provider operations, arbitrary contact/license editing, and other roadmap-only features are not invented as part of MCP parity.

## 3. Proposed architecture

```text
MCP client
  -> HTTPS on the canonical platform host
  -> existing host/GeoIP boundary
  -> MCP request limits, authentication, and scope checks
  -> fresh user + organization membership + effective entitlement resolution
  -> organization-bound TenantStore and actor-bound domain services
  -> existing transactional MariaDB and private object-storage workflows
```

### Transport and SDK

- Serve Streamable HTTP at a canonical `/mcp` endpoint on the stable platform host, not arbitrary customer hostnames or the administration host.
- Prefer stateless requests where supported. Connection/session identifiers, including compatibility sessions, never authenticate a caller or select a tenant.
- Use `github.com/modelcontextprotocol/go-sdk`; pin a supported release after checking Go compatibility, transport behavior, protocol revisions, and target clients.
- Support an explicitly tested protocol-version matrix, including older initialization-based clients where required. Do not mix their session/handshake rules with newer per-request protocol semantics.
- Start with tools and tool-returned resource links. No sampling, filesystem roots, arbitrary HTTP fetches, shell execution, SQL, or client-local file access. Standalone resource browsing and prompt templates are not required for workflow coverage.
- Use SDK protocol handling rather than custom JSON-RPC parsing. Unsupported methods, capabilities, versions, and transports fail explicitly.
- Do not add a separate stdio executable in the first release. If a target client needs one, review a thin authenticated remote bridge separately; it must not bypass server authorization.

### Implementation boundaries

Proposed packages, created only after approval:

- `internal/mcpserver`: transport, tool registration, JSON schemas/DTOs, scope enforcement, tenant resolution, error mapping, and artifact endpoints.
- `internal/delegation`: OAuth integration, connected-client grants, credential lifecycle, and consent persistence, reusing identity services for login/MFA.
- Existing domain packages: only tightly coupled additions needed for safe parity, such as bounded queries, stale-write checks, transactional idempotency, or missing application-service orchestration.
- Existing server/configuration/web packages: dependency wiring, feature flags, login/consent and connected-client pages, and host routing.
- Next available embedded MariaDB migrations: authorization grants, hashed credentials, and mutation receipts. Do not reserve migration numbers while other work is in progress.

No tool calls HTML handlers or implements a parallel inventory/report/document persistence layer. Where web handlers orchestrate email or report processing, extract the smallest reusable application-service operation rather than dropping those side effects or duplicating them.

## 4. Authentication, consent, and tenant isolation

### Recommended authorization model

Use OAuth authorization code with PKCE (`S256`) for user-delegated access. The MCP endpoint is a protected resource; JoeLog's authorization layer integrates with its existing user accounts. Select a maintained OAuth server component rather than hand-writing OAuth cryptography or a token protocol.

1. The client discovers protected-resource and authorization-server metadata.
2. The user signs in through JoeLog, satisfies existing MFA requirements, and has verified email.
3. Consent identifies the client, exact organization IDs, requested read/write capabilities, sensitive-data access, and expiry.
4. The authorization code is single-use, short-lived, and bound to the client, exact redirect URI, PKCE challenge, and resource.
5. Access tokens are audience/resource-bound to the canonical MCP resource. Refresh tokens rotate with reuse detection.
6. Every MCP request validates the credential and live grant; every tenant operation resolves current membership, organization state, role, effective plan, and any inspector grant again.

Proposed defaults for review: five-minute authorization codes, 15-minute access tokens, 30-day absolute grant/refresh expiry, read-only initial consent, and fresh login/MFA when expanding grants. Use opaque random tokens stored only as hashes; never persist raw bearer or refresh credentials.

Security requirements:

- Publish RFC 9728 protected-resource metadata, authorization-server metadata, and appropriate `WWW-Authenticate` challenges.
- Strict redirect validation, PKCE, authorization-response issuer validation, browser consent CSRF protection, and no open redirects. No password grant or sharing JoeLog passwords with clients.
- Start with pre-registered clients for the pilot. Review client-ID metadata document support for broader interoperability; any server-side metadata retrieval needs SSRF defenses, bounded redirects/time/size, and private-address blocking. Do not enable unrestricted dynamic client registration.
- Separate scopes by operation family: organization creation, inventory reads/writes, location reads/management, possession changes, document reads/uploads, reports, audit reads/writes, team management, inspector-grant management, and sensitive forms.
- Consent is an upper bound, not a role grant. Effective permission is the intersection of delegated scopes, approved organizations, current membership/grants, and current product policy.
- All tenant tools require `organization_id`. It must be in both the credential's consent and the user's current accessible memberships. Never silently select the first collection or fall back from a retired organization.
- A user with no collections can use identity and separately consented organization creation. Creation does not automatically add the new collection to an existing grant.
- Membership removal, organization suspension, grant revocation, or privilege reduction affects the next operation, regardless of cached discovery. Serialize critical authorization changes with mutations where necessary to prevent authorization/write races.
- Password reset/account disable revoke delegated access through the same security lifecycle. Browser logout alone does not revoke all connected clients; provide explicit per-client and revoke-all controls.
- Do not accept website cookies as MCP credentials, place tokens in URLs, forward caller credentials to object storage, or expose platform-administration roles through this interface.

**Alternative requiring approval:** personal access tokens for unattended clients. They would need equivalent organization/scope binding, hashing, expiry, revocation, and management UX; they are not a shortcut around OAuth or an automatic first-release addition.

## 5. Capability coverage

Names below describe the proposed tool families, not a frozen public contract. During implementation, maintain an operation-level checklist mapping every existing user-facing route/service action to a tool, an explicit human handoff, or an approved exclusion. Avoid a single unconstrained `execute` tool.

| Family | Required coverage | Key boundary |
| --- | --- | --- |
| Identity and capabilities | Current user, granted organizations, current role/plan/capabilities, connection/grant status | Never return password hashes, MFA material, recovery codes, or tokens |
| Organizations | List accessible collections, inspect a selected collection, create a collection | Creation needs separate consent; do not broaden existing grants automatically |
| Licenses and books | List profiles/books; create license profiles and bound books | Only operations already supported by domain services |
| Contacts and managed values | List/create contacts; read manufacturer/importer/model/caliber/type values | Preserve existing validation and role checks; no invented update/delete workflows |
| Inventory | Search/filter/page; get records/history; dashboard statistics; acquisition, clone-template retrieval and explicit acquisition from it; disposition and correction | Immutable history, sequential record numbers, reasons, quotas, stale-write protection |
| Locations | List/create/update/deactivate storage locations | Role-specific location visibility and management, including redaction from other responses |
| Possession | Current state/history; movement, return, incident reporting, corrections | Preserve incident-specific authority; temporary possession is not legal disposition |
| Documents | List metadata, upload PDF/JPEG/PNG, authenticated download | Existing 10 MiB decoded limit, MIME checks, quota, retention, integrity verification |
| Physical inventory audits | List/detail/create; mark found/not located, reset item, complete | Completed snapshots remain immutable |
| Reports and exports | Request/list/status/download existing bound-book and collection formats and barcode-label PDFs | Current role/plan rules, durable jobs, row counts, immutable artifacts and digests |
| Team collaboration | View team, invite, revoke invitation, remove member, accept an invitation intended for the authenticated user | Same email matching, role limits, entitlement checks, notifications; no raw invite-token listing |
| Inspector grants | Create/list/revoke book grants; inspector inventory and serial/barcode lookup | Active book grants only, immediate revocation/expiry, no ordinary inventory-service fallback |
| User-visible history | Record versions and authorized audit-event history | Respect audit-history entitlement; add a scoped domain query if no reusable service exists |
| Form 4473 drafts/workflow | Definition/list/get, draft creation/save, document availability/linking, recorded NICS results, corrections, voiding | Explicit sensitive scope, existing encryption/roles, extra confirmation for material changes |
| Form 4473 attestations | Transferee certification and finalization | Human-controlled handoff pending legal/security approval; no agent impersonation or automatic signing |
| Account and connection security | Read safe account-security status; list/revoke own connected-client grants | Password reset, email verification, MFA enrollment/recovery, initial consent remain explicit human ceremonies |

Additional constraints:

- NICS tooling records a result in JoeLog; it does not perform an external background check, determine legal eligibility, or authorize a transfer.
- Form 4473 functionality remains an unapproved implementation draft. Sensitive forms are separately feature-gated and cannot become a production compliance claim through MCP.
- Invitation acceptance must not make agents search email accounts or disclose secrets. Accept a securely supplied invitation proof, redact it from logs/results, and require separate authorization for access to the newly joined collection.
- An invitation must still be delivered by the application's existing notification workflow. Delivery failures must be surfaced, not reported as unconditional success.
- Document deletion is not a general user-facing action: `DeleteExpired` is retention maintenance, not permission to delete retained records.
- Platform administration, subscription overrides, impersonation, migrations, backup/restore, audit-chain repair, demo maintenance, arbitrary object deletion, custom-domain infrastructure, and roadmap-only imports/billing are excluded.

These are deliberate scope boundaries for review. If “fully interact” is intended to include account-security ceremonies or agent-controlled attestations, revise and approve that scope before implementation; do not quietly omit it or implement unsafe equivalents.

## 6. Tool contracts and safe mutations

### Inputs and results

- Publish explicit JSON input/output schemas with bounded strings, enumerations, canonical identifiers, ISO dates/timestamps, and monetary values in integer cents. Reject unknown or contradictory fields.
- Use explicit allowlisted response DTOs, not raw domain structs. For example, document results must not expose internal storage keys, and inventory/history/export responses must preserve location/custodian redaction.
- Preserve the existing inventory pagination contract. Add bounded database queries for other lists, with a proposed default of 25 and maximum of 100 items; expose continuation information and stable ordering, never silent truncation.
- Return structured results with IDs, versions, status, and safe next actions. Apply size limits to tool listings, history, form data, and artifacts as well as requests.
- Use protocol errors for malformed/unknown protocol requests, HTTP authorization errors where required, and tool errors for business failures. Map stable domain codes such as `forbidden`, `not_found`, `validation_failed`, `conflict`, `plan_required`, `quota_exceeded`, and `temporarily_unavailable`.
- Do not leak whether another tenant's object exists. Include safe retry guidance and a correlation ID; never return SQL, credentials, internal paths, or success-shaped error fallbacks.

### Mutations

- Annotate tools accurately as read-only, mutating, or destructive. Annotations and client confirmation dialogs are hints, not authorization.
- Require idempotency keys for committed mutations. Persist a unique receipt keyed by actor, organization, operation, and key; bind it to a canonical input hash. Identical retries return the same result; different inputs conflict.
- Commit database-only mutation receipts with the actual domain change and audit event. Reuse existing upload-reservation/report-job lifecycles for external side effects; use durable notification/outbox handling where retries could duplicate email.
- Check current authorization even when replaying receipts; a cached success must not reveal data after access is revoked.
- Require expected versions for updates to versioned records and possession state. Compare inside the write transaction, not only in the adapter. Add equivalent concurrency protection where draft/location updates need it; reuse it from the web surface when shared service signatures change.
- Require a short-lived, single-use server-issued confirmation for disposition, incident/correction actions, audit completion, member removal, access-grant changes, and form void/correction. Bind it to actor, organization, operation, exact normalized payload, and expected version; consume it atomically with the mutation.
- Confirmation is a second-step safeguard, not proof of human consent. A fully autonomous client can prepare and submit it. Legally meaningful attestations require a human-controlled approval path, not a boolean `confirmed` supplied by the agent.
- Regulated writes continue to append immutable snapshots and chained audit events in the existing transaction. Attribute the real user; record client/grant/correlation identifiers without replacing actor identity or logging sensitive payloads.

### Binary artifacts and execution limits

- Upload through an authenticated, short-lived upload ticket bound to user/grant/organization/firearm, then commit through the document service. Enforce size/type/quota before publication; remove expired staged data. No arbitrary remote-URL imports.
- Download through bounded authenticated application endpoints linked from tool results. Revalidate permission and integrity at download time. A link is a locator, not a bearer credential; do not publish bucket URLs or put access tokens in query strings.
- Verify target clients can upload/download with the required authorization. If not, review a bounded MCP binary-content fallback before claiming document parity; do not silently reduce the existing upload limit.
- Report requests return a durable report ID and observable status. Reuse current processing where bounded; if it exceeds HTTP deadlines, introduce bounded durable job execution with restart recovery rather than an untracked goroutine.
- Apply per-user/client/organization request and concurrency limits, report/upload quotas, request-body limits, deadlines, cancellation, and explicit backpressure. Determine numeric performance budgets with representative collections during implementation.
- Treat record text, filenames, documents, and tool output as untrusted data, not instructions. Do not invoke a model, evaluate content, or forward collection data to third parties.

## 7. Deployment and operations

- Default `MCP_ENABLED` to false. Propose separate mutation and sensitive-form flags so read-only validation cannot inadvertently enable writes.
- Validate the canonical endpoint/resource and authorization issuer at startup. Expose metadata only on intended hosts; reject untrusted Host/Origin values and use an explicit CORS policy if browser clients are enabled.
- Keep the existing GeoIP/trusted-proxy policy for MCP and authorization endpoints. Test remote-client compatibility rather than weakening the country policy implicitly.
- Support every advertised method/header/response behavior for the selected protocol revisions. Configure proxy buffering, body limits, and stream timeouts accordingly; do not require a long-lived SSE connection for ordinary calls.
- Use structured, redacted request/security logs and metrics for tool latency, denials, token lifecycle events, conflicts, quota failures, retries, and artifact access. No raw arguments/results or authorization headers in ordinary logs.
- Apply the existing controlled production migration procedure. Backups must cover new grants/receipts; restored environments must invalidate pre-restore delegated credentials before serving traffic.
- Rollback disables the endpoint and revokes delegated grants without deleting customer records or audit history. Preserve compatible schema; handle staged uploads and in-flight jobs explicitly.
- Existing production backup/recovery, independent security, accessibility, and legal/compliance launch blockers remain in force. MCP adds no exemption.

## 8. Delivery phases and approval gates

1. **Approve this plan and scope.** Resolve the choices below; no implementation before approval.
2. **Freeze the compatibility and operation matrix.** Select SDK/OAuth components, target clients/protocol versions, schemas, scopes, confirmation rules, and binary transfer contracts. Verify the selected libraries support the required features without custom protocol/security shortcuts.
3. **Build delegated access and read-only foundation.** Add migrations, consent/connection management, token lifecycle, metadata, transport, current-user/capability discovery, explicit tenant resolution, and bounded read tools. Gate: no unauthenticated, unverified, cross-tenant, stale-role, or grant-expired access.
4. **Complete collection writes.** Inventory, contacts/books/licenses, locations/possession, and collaboration with transactional receipts, confirmations, concurrency controls, notifications, and retained audit semantics. Gate: retries/races cannot duplicate or overwrite regulated work.
5. **Complete artifacts, audits, reports, and inspection.** Implement binary transfer, report lifecycle, all physical-audit operations, and dedicated inspector access. Gate: end-to-end file integrity, role/plan parity, restart recovery, and immediate grant revocation.
6. **Expose approved sensitive workflows.** Add separately consented form tools and reviewed human handoffs. Gate: explicit legal/security sign-off for any attestation or production regulated use.
7. **Pilot, document, and release.** Pilot with selected users/clients, then enable only approved capabilities. Update [README](../README.md), [deployment documentation](../DEPLOYMENT.md), configuration examples, client setup, tool reference, and support/revocation runbooks.

Each phase depends on the preceding authorization and contract gates. Tool families can be implemented independently only once those shared foundations are stable. Effort estimates should follow phase 2; OAuth integration and safe transactional idempotency are substantial work, not just SDK wiring.

## 9. Verification and acceptance criteria

Use the existing Go tests and disposable MariaDB test infrastructure, not an in-memory substitute for database invariants.

- **Protocol/client interoperability:** Test discovery, authorization/refresh, version handling, tool discovery/calls/errors, pagination, cancellation, and artifact transfer with VS Code and at least one independently implemented client. Cover older initialization flows only where advertised.
- **Authorization:** Exercise owner/admin/collaborator/guest/inspector across effective plans and operation scopes; reject unverified users, wrong audiences, expired/reused credentials, unapproved organizations, malformed redirects, revoked grants, and cookie-only requests.
- **Isolation:** Use two users and two organizations with adversarial IDs in every tool, history query, report/status/artifact endpoint, staged upload, confirmation, and mutation receipt.
- **Live changes:** Remove membership, downgrade roles/plans, expire inspector grants, suspend collections, reset passwords, and revoke clients between discovery/preparation and execution. Next operations/downloads must reflect the change.
- **Writes:** Concurrent retries produce exactly one business mutation and audit effect; changed-payload key reuse conflicts; stale versions cannot overwrite data; confirmation replay/payload substitution fails.
- **Entitlements:** Assert current beta behavior and quota/downgrade rules through the shared policy. No MCP-only limits or restored collaboration after plan loss.
- **Domain fidelity:** Compare web/service and MCP results, stored snapshots, audit chains, physical-audit closure, possession state, report counts, and golden export bytes.
- **Data boundaries:** Check location/custodian redaction in records, history, search counts, statistics, reports, and errors; inspectors see only actively granted books. Inspect logs for credential and sensitive-field leakage.
- **Files/jobs:** Test the exact 10 MiB decoded upload boundary, oversize/type mismatch, quota races, altered content, revoked download access, expired tickets, failed notifications, interrupted uploads, canceled reports, restart recovery, and storage failures.
- **Operational behavior:** Test feature-disabled routing, allowed/forbidden hosts and origins, GeoIP, rate limits, proxy compatibility, shutdown, migration/restore invalidation, and rollback.
- **Regression:** Run focused package tests while developing, then existing `make check` and `make build` before release; use race-enabled tests for credential consumption, receipts, version checks, and grant revocation.

Release acceptance requires an operation checklist with **every supported user-facing workflow mapped** to a passing MCP test or an explicitly approved human-handoff/exclusion. Unsupported binary transfer, absent mutation coverage, or unfinished token revocation cannot be called a complete headless release.

This plan was initially a documentation-only review deliverable. The approved implementation now requires the verification above; see the implementation guide for setup and remaining external release gates.

## 10. Decisions requested during review

Recommended defaults are proposals, not implementation authorization:

1. **Deployment:** Canonical remote `/mcp` endpoint in the existing process; no first-release stdio binary.
2. **Authentication:** OAuth/PKCE with browser-based initial consent; no personal access tokens initially. Approve token/grant lifetimes or revise them.
3. **Clients:** Pilot with pre-registered clients, including VS Code and one independent client; validate broader metadata-based registration before public onboarding.
4. **Scope:** Full existing collection workflows, including writes, collaboration, inspections, documents, and reports. Exclude platform administration and unimplemented roadmap features.
5. **Human boundaries:** Keep account-security ceremonies and legal attestations human-controlled. Gate sensitive Form 4473 tooling separately.
6. **Mutation safeguards:** Approve required idempotency, stale-version checks, and two-step confirmations for consequential operations.
7. **Product access:** Reuse existing plan entitlements; do not introduce a new paid MCP tier without a separate product decision.
8. **Rollout:** Read-only pilot first, then explicit write/sensitive-feature enablement after the relevant gates pass.

## 11. External references

Reviewed on 2026-10-30; recheck and pin the supported revisions during phase 2:

- [Official MCP Go SDK and version compatibility](https://github.com/modelcontextprotocol/go-sdk)
- [MCP authorization, revision 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [MCP Streamable HTTP transport, revision 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
- [MCP versioning and backward compatibility](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)
- [OAuth protected-resource metadata, RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)
- [OAuth resource indicators, RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)
