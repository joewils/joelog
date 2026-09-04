# JoeLog Super User Administration Interface Plan

- Status: Approved for implementation
- Date: 2026-09-04
- Scope: Platform-level user and organization administration

## 1. Goal

Provide a private administration interface for trusted JoeLog operators to find users and organizations, diagnose account state, and perform a small set of auditable recovery and lifecycle actions.

In this plan, a **super user** is a platform operator. It is not an organization `owner` or `admin`, does not become a tenant member, and does not inherit permission to view firearm records, Forms 4473, documents, precise storage locations, or other tenant content.

The first release should optimize for account support and platform safety rather than unrestricted database editing. Every state-changing action must require an explicit reason, recent authentication, and an immutable audit record.

## 2. Existing Boundaries to Preserve

The implementation must build on the current architecture:

- `users`, credentials, MFA methods, and sessions are global records.
- Organizations and memberships share the global schema, while business records are tenant-owned and accessed through an organization-bound store.
- Organization roles are tenant-scoped. `owner` and `admin` must never imply platform authority.
- Sessions are host-bound, CSRF protection covers state-changing web requests, and TOTP MFA is already available.
- Domain services own authorization, invariants, transactions, and audit writes. Handlers parse input and render results.
- Tenant audit events are organization-scoped and hash-chained. Platform administration needs a separate global chain because some actions have no organization.
- The existing `cmd/admin` program remains an operational CLI. The web interface should use an unambiguous `administration` domain name rather than redefining organization `admin`.

See [ADR 0001](adr/0001-mariadb-tenant-isolation.md), [ADR 0003](adr/0003-authentication-and-sessions.md), the [MariaDB schema](../internal/platform/database/migrations/mariadb/00001_schema.sql), and the [organization service](../internal/organizations/service.go).

## 3. Version 1 Scope

### Dashboard

- Show counts for active and suspended users, active and suspended organizations, failed provisioning, and active super users.
- Show recent platform administration events and failed admin authentication attempts.
- Link counts to filtered lists; do not expose customer content in dashboard summaries.

### User management

- Search by exact user ID or normalized email and by display-name prefix.
- List account status, email verification state, MFA enabled state, active-session count, organization count, and creation time.
- Show a user detail page with memberships, roles, organization statuses, session metadata, and recent account-level administration events.
- Revoke all active sessions.
- Suspend or reactivate sign-in with a required reason. Suspension revokes sessions atomically and prevents new sessions.
- Trigger the existing email-verification or password-reset delivery workflow without revealing or rendering a token.

Super users must not set a password, reveal MFA secrets or recovery codes, mark an email verified, edit identity fields, or sign in as the user.

### Organization management

- Search by exact organization ID, exact slug, display-name prefix, or owner email.
- List lifecycle status, effective plan, member count, usage summary, owner, creation time, and most recent activity time when available without scanning tenant content.
- Show a detail page with organization metadata, owners and memberships, entitlement and usage state, provisioning state, and recent organization-level administration events.
- Suspend or reactivate organization access with a required reason while preserving all tenant records.
- Retry failed tenant provisioning through an idempotent domain command.
- Run entitlement-usage reconciliation as a queued, idempotent operation and display its result.
- Revoke sessions for every current member after a security-related organization suspension.

Version 1 must not hard-delete an organization, change ownership, edit memberships, rewrite subscription records, alter regulated records, browse documents, or provide arbitrary SQL/data-edit controls.

## 4. Authorization Model

Add a platform authorization model that is independent of memberships.

Start with one role, `superuser`, whose permissions are explicit named capabilities rather than scattered role comparisons:

- `platform.dashboard.read`
- `platform.users.read`
- `platform.users.suspend`
- `platform.users.sessions.revoke`
- `platform.users.recovery.send`
- `platform.organizations.read`
- `platform.organizations.suspend`
- `platform.organizations.provision.retry`
- `platform.organizations.usage.reconcile`
- `platform.audit.read`

Keep the role-to-capability mapping in server code. This leaves room for a read-only support role later without changing handlers or domain contracts. A super user cannot grant their own privileges. Initial grants and emergency revocation use the local `joeffl-admin` CLI; delegation through the web interface is out of Version 1.

Production access requirements:

- Verified email and enabled MFA are mandatory.
- Admin sessions use a dedicated host-bound cookie and are not interchangeable with customer application sessions.
- State-changing actions require authentication within the previous five minutes. Reauthentication requires password plus MFA, not only possession of an existing session.
- Admin sessions have a 30-minute idle timeout and an eight-hour absolute lifetime.
- Privilege revocation, password change, MFA change, or account suspension revokes all admin sessions immediately.
- Repeated authentication or reauthentication failures are rate-limited and generate security telemetry.

## 5. Persistence

Add one reviewed MariaDB migration containing the following global records.

### User lifecycle fields

Extend `users` with:

| Column | Purpose |
| --- | --- |
| `status` | `active` or `suspended`; default `active` |
| `suspended_at` | UTC suspension time |
| `suspended_by_user_id` | Super user responsible for the current suspension |
| `suspension_reason` | Required bounded operational reason |
| `version` | Optimistic concurrency value for lifecycle actions |

Authentication and session validation must reject suspended users. Reactivation clears current suspension fields but retains history in the platform audit chain.

### Organization lifecycle fields

Extend the organization status constraint with `suspended` and add `suspended_at`, `suspended_by_user_id`, `suspension_reason`, and `version`. Preserve the existing `provisioning`, `active`, and `failed` meanings.

Tenant resolution must fail closed for suspended organizations. Administrative reads use global metadata repositories and must not route around the organization-bound store to inspect tenant content.

### `platform_admin_grants`

Store `user_id`, role, grant reason, granting actor, granted time, revoked time, revoking actor, and optimistic version. Retain revoked grants for auditability. Enforce at most one active grant per user and prevent the last active super user from being revoked without a documented break-glass procedure.

### `platform_admin_sessions`

Store a random token digest, user ID, audience host, issued time, last-seen time, recent-authentication time, absolute expiry, and revocation time. Never store raw tokens. Keep admin sessions separate from customer `sessions` so policy and incident response can treat them independently.

### `platform_audit_events`

Create an append-only, hash-chained global audit stream with event ID, actor user ID, action, subject type and ID, optional organization ID, bounded reason, request ID, safe JSON metadata, previous hash, event hash, and occurrence time. Protect it from update and deletion at the database layer and add a singleton chain-head row.

An action that changes an organization must append both a platform event and a tenant audit event in the same transaction. The tenant event records that JoeLog support changed access, but neither event includes firearm data, document names, precise locations, credentials, tokens, or sensitive form content.

## 6. Domain Design

Add `internal/administration` for platform authorization, metadata queries, lifecycle commands, and platform audit writes. Do not expose a general-purpose unscoped repository to web handlers.

Suggested service contracts:

```go
type Actor struct {
	UserID string
	Role   Role
}

type SuspendUserInput struct {
	UserID          string
	ExpectedVersion int64
	Reason          string
}

type SuspendOrganizationInput struct {
	OrganizationID  string
	ExpectedVersion int64
	Reason          string
	RevokeSessions  bool
}
```

Each command must:

1. Authenticate the actor and authorize a named platform capability.
2. Validate UUIDs, expected version, reason length, and requested transition.
3. Lock only the affected lifecycle row and reject stale or no-op changes.
4. Apply the state change and related session revocation or queued job atomically where possible.
5. Append the platform audit event and, for organization changes, the tenant event in the same transaction.
6. Commit before sending email or running other external work; use an outbox or job for side effects.

Prevent self-suspension through the interface. Do not use this rule as the only protection against losing all super-user access; the grant and break-glass controls are separate invariants.

List queries must use fixed allowlisted filters, deterministic ordering, and keyset pagination. Cap page size and normalize searches so broad user-controlled queries cannot become an enumeration or database-load tool.

## 7. Web Architecture and Experience

Serve the administration interface from a dedicated configured hostname such as `admin.example.com`. In development only, allow `/admin` on the normal local host. Production requests for admin routes on tenant or public hosts must fail closed.

Use a separate `internal/adminweb` package with its own middleware, handlers, page-data types, templates, and navigation. It may share low-level security helpers, but it must not inherit tenant middleware or customer page state.

Primary routes:

| Method and route | Purpose |
| --- | --- |
| `GET /admin` | Operational dashboard |
| `GET /admin/users` | Filtered, paginated user list |
| `GET /admin/users/{userID}` | User metadata and memberships |
| `POST /admin/users/{userID}/suspend` | Suspend sign-in and revoke sessions |
| `POST /admin/users/{userID}/reactivate` | Restore sign-in |
| `POST /admin/users/{userID}/sessions/revoke` | Revoke active sessions |
| `POST /admin/users/{userID}/recovery` | Queue verification or reset email |
| `GET /admin/organizations` | Filtered, paginated organization list |
| `GET /admin/organizations/{organizationID}` | Organization metadata and members |
| `POST /admin/organizations/{organizationID}/suspend` | Suspend tenant access |
| `POST /admin/organizations/{organizationID}/reactivate` | Restore tenant access |
| `POST /admin/organizations/{organizationID}/provision` | Retry failed provisioning |
| `POST /admin/organizations/{organizationID}/reconcile-usage` | Queue reconciliation |
| `GET /admin/audit` | Search platform audit metadata |

The interface should be a restrained operational workspace: compact tables, visible status labels, persistent filters, explicit empty/error states, and detail pages organized around identity, access, and history. It must support keyboard use, responsive narrow screens, semantic tables, visible focus, and announced HTMX updates.

Destructive or access-changing actions use a dedicated confirmation page or dialog that shows the subject, impact, and required reason. The server remains authoritative if a control is hidden. Follow Post/Redirect/Get for ordinary requests and existing HTMX response conventions for partial updates.

## 8. Security and Privacy Requirements

- Use the dedicated admin hostname, strict transport security, host-only `Secure`, `HttpOnly`, `SameSite=Strict` cookies, CSRF tokens, the existing restrictive CSP, and no cross-origin embedding.
- Redact admin route identifiers from logs where they could expose email addresses; routes should use UUIDs, not email addresses.
- Never log search terms, reasons, credentials, session tokens, recovery tokens, or customer content.
- Display the least metadata needed for support. Mask email addresses in list views unless an exact email search is used; show full identity only on an authorized detail page.
- Rate-limit user and organization searches as well as every state-changing action.
- Return generic authentication failures. Return `404` for admin routes to authenticated non-super-users so the interface does not become a privilege oracle.
- Do not implement impersonation in Version 1. A later proposal must define customer consent, a visible support-session banner, narrow scopes, short expiry, content exclusions, and dual audit before it can be considered.
- Alert on super-user grant changes, repeated authentication failures, user or organization suspensions, and unusual query or action volume.
- Back up and restore platform grants and audit records with the primary database, and include the platform chain in audit-verification tooling.

## 9. Delivery Stages

### Stage 0: Decisions and threat model

- Approve this plan and the Version 1 action list.
- Threat-model administrator credential theft, session theft, insider misuse, tenant-boundary bypass, account lockout, audit tampering, and recovery abuse.
- Document admin-host DNS/TLS, operator onboarding/offboarding, and break-glass ownership.

Exit gate: reviewed decisions and abuse cases are recorded before a migration or route is added.

### Stage 1: Persistence and domain foundation

- Add lifecycle state, grants, separate admin sessions, and the platform audit chain.
- Add CLI commands to grant, list, and revoke super users with non-interactive confirmation controls suitable for an operator runbook.
- Add platform authorization and audit verification services.
- Make suspended user and organization checks authoritative in authentication and tenant resolution.

Exit gate: migration, authorization, suspension, session-revocation, concurrency, rollback, and audit-chain tests pass.

### Stage 2: Read-only interface

- Add the dedicated admin host, login/session boundary, MFA enforcement, shell, dashboard, lists, detail pages, filters, and platform audit viewer.
- Deploy with all mutation capabilities disabled by configuration.

Exit gate: cross-tenant tests prove that admin metadata queries cannot return tenant content, and browser, accessibility, CSRF, rate-limit, and session-policy tests pass.

### Stage 3: Controlled actions

- Enable session revocation, recovery delivery, suspension/reactivation, provisioning retry, and usage reconciliation one action at a time.
- Add confirmation and recent-authentication flows, dual audit events, alerts, and operator runbooks.

Exit gate: each action has success, stale-write, unauthorized, self-target, rollback, idempotency, and audit tests plus a manual production-like exercise.

### Stage 4: Production readiness

- Bootstrap at least two named super users with MFA and verify emergency revocation.
- Exercise database backup restore and both platform and tenant audit verification.
- Run an independent security review focused on the admin host and global metadata access.
- Start with a limited operator group and review audit events after the first week and first month.

Exit gate: the security review has no unresolved high-severity findings and the access review is documented.

## 10. Validation Matrix

Automated coverage must include:

- A normal user, organization owner, and organization admin cannot discover or access admin routes.
- A super user without verified email or MFA cannot start an admin session.
- Customer sessions cannot authenticate admin requests, and admin sessions cannot authenticate customer requests.
- Revoked grants and suspended users lose access immediately, including already-open sessions.
- Suspended organizations cannot acquire a tenant store through web requests, jobs, or stale cookies.
- One organization cannot appear because of another organization's filter, owner, membership, or pagination cursor.
- Admin metadata pages never query or render firearm, Form 4473, document, contact, or location content.
- Concurrent lifecycle actions produce one valid transition and one stale-write response.
- A failed audit append rolls back its associated state change.
- Organization actions create matching platform and tenant audit events without sensitive payloads.
- Search, pagination, confirmation, CSRF, rate limiting, security headers, keyboard workflows, narrow-screen layout, and WCAG checks pass.

Repository validation should finish with `make check`, `make accessibility`, and `make security`, in addition to focused package tests during each stage.

## 11. Explicitly Deferred

- User impersonation or tenant-content browsing.
- Hard deletion of users or organizations.
- Editing firearm records, Forms 4473, documents, contacts, locations, audit events, or database rows.
- Ownership transfer or forced membership changes.
- Password assignment, MFA reset, recovery-code display, or manual email verification.
- Subscription mutation, refunds, invoices, or permanent entitlement changes before billing design is complete.
- Web-based creation or delegation of super-user privileges.
- Bulk actions and arbitrary exports of global user data.

Each deferred capability requires a separate use case, authorization rule, audit contract, abuse analysis, and approval before implementation.

## 12. Review Decisions

Approve or revise these defaults before work begins:

1. Use a dedicated production admin hostname and separate admin session cookie.
2. Keep `superuser` independent from organization roles and require MFA for every operator.
3. Limit Version 1 mutations to session revocation, recovery delivery, suspension/reactivation, failed-provision retry, and usage reconciliation.
4. Exclude impersonation, tenant-content access, hard deletion, membership edits, and billing mutation.
5. Require a reason and recent password-plus-MFA authentication for every state-changing action.
6. Use a separate global hash-chained audit stream and dual-audit organization changes.
7. Bootstrap and revoke super users through the local CLI only in Version 1.

No migration, domain service, route, template, or configuration change should begin until this document's status is changed from `Draft for review` to `Approved for implementation`.