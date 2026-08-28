# JoeLog Implementation Plan

## 1. Product Goal

Build a private multi-tenant web application for personal firearm collections shared among family and trusted friends, with firearm inventory and electronic bound-book management. Collection owners can invite collaborators and guests, manage one or more FFL books when needed, and serve the application from either a platform subdomain or a verified custom hostname.

The application must preserve a complete, reviewable history of regulated records. It must not be marketed as ATF compliant until qualified counsel and an independent assessor verify the implemented workflows against the current regulations and rulings.

## 2. Reference Feature Inventory

Source reviewed on August 27, 2026: [Logbooks for Guns features](https://www.logbooksforguns.com/features).

### Compliance and records

- Electronic acquisition and disposition bound books.
- ATF-formatted bound-book PDF with cover, receipt, disposition, and back-cover pages.
- Native Form 4473 covering sections A-E, eligibility questions, signatures, certification locking, NICS tracking, and multiple firearms.
- Immutable correction history containing the original value, replacement value, actor, timestamp, and reason for receipt and disposition changes.
- Support for dealer, manufacturer, importer, collector/C&R, and personal account types, including California AI numbers.
- Privately Made Firearm support, including FFL prefixes, serial guidance, and PMF indicators.
- Fast audits across serial number, manufacturer, caliber, type, dates, buyer, and other fields.
- Read-only inspector access that is explicit, temporary, and fully audited.
- Inventory audits with found/not-located status, reset workflow, and printable reports.
- Data export to PDF, CSV, JSON, XML, and ATF ASCII pipe-delimited formats.

### Inventory operations

- Multiple independently numbered books, including handgun, long gun, NFA, or custom categories.
- Dashboard totals for on-hand, received, disposed, year-to-date, and recently edited records.
- Record cloning that clears unique fields such as serial number.
- Barcode labels and scan-to-find workflows.
- Document and image attachments on firearm and 4473 records.
- Managed autocomplete lists for manufacturers, models, calibers, firearm types, and dealers.
- Contact management with FFL expiration tracking and acquisition/disposition form autofill.
- Purchase price, sale price, and margin reports by date, book, and manufacturer.

### Platform operations

- Encryption, hardened sessions, CSP, HSTS, login rate limiting, CSRF protection, and two-factor authentication.
- Automated hourly database backups, daily system backups, retention, archival, and restore testing.
- Cloud access from common desktop and mobile browsers.
- Recurring billing, payment method management, invoices, and cancellation.

### JoeLog-specific additions

- Organization-based multi-tenancy with strict data isolation.
- Owner, administrator, collaborator, guest, and inspector roles.
- Expiring organization invitations and immediate membership revocation.
- Platform subdomains and verified custom CNAME hostnames.
- Tenant-aware audit logs, background jobs, object storage, metrics, and support tooling.

## 3. Proposed Stack

| Area | Choice | Reason |
| --- | --- | --- |
| Backend | Go 1.25.13+, `net/http` | Supported patched toolchain, small dependency surface, strong concurrency, and modern route patterns. |
| Views | `html/template` | Server-rendered, escaped HTML with no SPA runtime. |
| Interactivity | HTMX 2.x | Partial HTML updates for filters, forms, tables, dialogs, and pagination. |
| Styling | Tailwind CSS 4.x | Build-time class extraction and a small production stylesheet. |
| Database | NFSN MariaDB with InnoDB | Managed durable storage and concurrency on the selected production host. Use one shared schema with composite tenant keys. |
| Database access | `database/sql`, `go-sql-driver/mysql`, and `sqlc` | Pure-Go MariaDB driver, explicit tenant-scoped SQL, generated types, and transaction control without CGO. |
| Migrations | Goose | One ordered MariaDB migration stream with reviewed tenant constraints and serialized DDL. |
| Object storage | S3-compatible storage | Private, encrypted documents with short-lived signed URLs. |
| Jobs | MariaDB-backed worker | Transactional jobs and outbox rows in the primary datastore without operating another queue initially. |
| Authentication | Server sessions, Argon2id, WebAuthn/TOTP | Revocable sessions and phishing-resistant MFA support. |
| Edge/TLS | Cloudflare for SaaS or equivalent | Managed custom-hostname validation and certificates at scale. |
| Observability | Structured logs, OpenTelemetry, Prometheus | Tenant-safe diagnostics, traces, metrics, and alerting. |

Use JavaScript only for browser APIs HTMX does not cover, such as barcode scanning, WebAuthn, and direct-to-object-storage uploads.

## 4. Architecture

Keep one deployable Go service initially, organized by domain rather than by transport:

```text
cmd/server/                 process entry point
internal/config/            environment configuration
internal/platform/database/ MariaDB pool, migrations, session checks, transaction lifecycle
internal/platform/          sessions, mail, storage, jobs, telemetry
internal/identity/          users, credentials, MFA, sessions
internal/organizations/     tenants, memberships, roles, invitations
internal/domains/           host normalization, DNS verification, routing
internal/inventory/         licenses, books, contacts, firearms, acquisitions, dispositions
internal/documents/         metadata, uploads, retention, integrity checks
internal/audit/             immutable events and inspector sessions
internal/reports/           bound books, labels, exports, profit reports
internal/web/               middleware, templates, HTMX handlers, static assets
migrations/mariadb/         ordered global and tenant-owned schema changes
```

Handlers validate transport input and call domain services. Domain services own authorization, invariants, transactions, and audit writes. Repositories execute tenant-scoped SQL but do not make authorization decisions.

One MariaDB schema stores users, organizations, memberships, invitations, custom domains, sessions, billing references, and tenant-owned licenses, bound books, firearms, contacts, documents, regulated records, audit events, jobs, and exports. Workflows that span global and tenant-owned rows may commit atomically when their invariants require it; external side effects still use idempotency keys and an outbox.

Run one application release in one region initially and connect it to NFSN MariaDB over an authenticated, verified transport. Use bounded connection pools and monitor NFSN resource limits, query latency, lock waits, and deadlocks. Add application instances or read replicas only after mixed-version, migration, and consistency behavior is tested.

## 5. Multi-Tenant Design

### Tenant resolution

1. Normalize the request host: lowercase, remove the port and trailing dot, convert internationalized names to ASCII, and reject malformed hosts.
2. Resolve a platform hostname (`organization.platform.example`) or an active custom-domain record to one organization.
3. Place the organization ID in request context.
4. Authenticate the user and load their active membership for that organization.
5. Authorize the requested operation using a named permission.
6. Acquire an organization-bound repository and begin a transaction when the operation writes data.

Unknown, pending, disabled, or ambiguous hosts fail closed. Background jobs carry an explicit organization ID and acquire the same organization-bound repository. Table names and SQL identifiers are static and never derived from request input, hostnames, slugs, or job payloads.

### Data isolation

- Give every tenant-owned row a non-null `organization_id`; primary or candidate keys begin with it.
- Include `organization_id` in every foreign key between tenant-owned tables so cross-tenant relationships fail in MariaDB.
- Request code receives a repository already bound to one organization. Tenant repository methods do not accept an arbitrary organization ID.
- Every tenant read, write, and delete includes the bound organization predicate even when an object ID is globally unique.
- Configure strict SQL mode, UTC, `READ COMMITTED`, verified connection security, and bounded pool and statement timeouts for every connection.
- Serialize schema changes. Keep transactions short, use `SELECT ... FOR UPDATE` only for explicit invariants, and never perform network calls in a transaction.
- Retain optimistic version predicates and retry deadlocks only at explicitly idempotent transaction boundaries.
- Cache keys, object paths, job payloads, metrics, and search indexes include organization ID.
- Automated isolation tests attempt reads, writes, and relationships across two organizations in one schema and verify that switching context cannot reuse a previous tenant repository.

### Roles

| Capability | Owner | Admin | Collaborator | Guest | Inspector |
| --- | --- | --- | --- | --- | --- |
| Manage billing/delete organization | Yes | No | No | No | No |
| Manage members and domains | Yes | Yes | No | No | No |
| Create and edit inventory | Yes | Yes | Yes | No | No |
| Dispose firearms/complete 4473 | Yes | Yes | By permission | No | No |
| View inventory and reports | Yes | Yes | Yes | Limited | Read-only scope |
| Export regulated records | Yes | Yes | By permission | No | Explicit scope |
| View audit history | Yes | Yes | Own changes | No | Explicit scope |

Store permissions on the server and check them in domain services. Hiding a button is not authorization. Inspector access is time-boxed, read-only, scoped to selected books, and revocable.

## 6. Custom-Domain Whitelisting

Treat custom domains as verified tenant aliases, not a free-form redirect.

### Lifecycle

1. An owner or admin submits a hostname only, never an arbitrary URL with a path, query, or scheme.
2. The service normalizes it, checks public-suffix rules, rejects IP literals and reserved/platform names, and confirms global uniqueness.
3. Create a `pending_dns` domain with a random verification token.
4. Display the required record: `customer.example CNAME <token>.domains.platform.example`.
5. Resolve DNS with multiple authoritative/public resolvers and verify the complete CNAME chain terminates at the platform target.
6. Ask the edge provider to provision the hostname and certificate.
7. Activate routing only after both DNS ownership and TLS certificate status are valid.
8. Recheck periodically. Disable routing after a documented grace period if ownership is lost.
9. On removal, delete edge configuration before releasing the hostname for reuse.

### Security requirements

- Prevent dangling-domain takeover by reserving hostnames until edge teardown completes.
- Rate-limit additions and verification checks.
- Record every domain state change in the audit log.
- Do not trust `X-Forwarded-Host` unless it comes from a configured proxy range.
- Keep authentication callbacks on a stable platform authentication domain. Use a one-time, signed handoff to establish a host-scoped session on a custom domain.
- Use `Secure`, `HttpOnly`, `SameSite=Lax` host-only cookies; never issue a wildcard cookie spanning customer domains.
- Enforce HSTS only after a hostname is active and serving a valid certificate.

For local development, use `*.localhost` or explicit `/etc/hosts` entries. Production should use a managed custom-hostname product; Caddy on-demand TLS is acceptable only with a strict authorization endpoint and operational limits.

## 7. Core Data Model

Initial entities:

- `users`, `credentials`, `mfa_methods`, `sessions`
- `organizations`, `organization_settings`, `memberships`, `invitations`
- `custom_domains`, `domain_verification_attempts`
- `licenses`, `bound_books`, `book_sequences`
- `firearms`, `acquisitions`, `dispositions`, `record_versions`
- `storage_locations`, `firearm_possession_states`, `firearm_possession_events`
- `contacts`, `contact_licenses`, `managed_list_values`
- `form_4473`, `form_4473_firearms`, `nics_checks`, `signatures`
- `documents`, `document_links`
- `inventory_audits`, `inventory_audit_items`
- `audit_events`, `inspector_grants`
- `exports`, `report_runs`, `jobs`, `outbox_events`
- `subscriptions`, `billing_customers`

Use application-generated UUIDv7/ULID-style IDs. Allocate required sequential book record numbers from an organization-scoped counter row locked with `SELECT ... FOR UPDATE` inside a short transaction. Store legal record timestamps in UTC while retaining the organization time zone used to render and interpret dates.

Acquisition/disposition records are append-versioned. A correction creates a new version and an immutable audit event; it never overwrites historical values. Finalized 4473 snapshots and signatures are immutable and content-hashed.

Location and physical custody use a separate current-state projection and append-only event timeline so ordinary movements never rewrite regulated A&D history. See the [location and possession tracking plan](docs/location-possession-plan.md).

Use reviewed MariaDB full-text or indexed relational queries for organization-scoped firearm and contact search, and JSON functions only for metadata that does not require relational constraints. Keep regulated fields in typed columns. Inspect query plans for large tenant fixtures and add explicit composite indexes beginning with `organization_id`.

## 8. HTMX Interaction Model

- Full-page GET routes work without JavaScript.
- HTMX requests return semantic HTML partials for tables, forms, status regions, and dialogs.
- POST/PUT/DELETE handlers use Post/Redirect/Get for normal requests and `HX-Redirect` or targeted swaps for HTMX requests.
- Validation failures return the same form partial with field errors and `422 Unprocessable Entity`.
- Search inputs use `hx-trigger="input changed delay:300ms"` and server-side pagination.
- Destructive or regulated actions require explicit confirmation pages, not only browser confirm dialogs.
- Use optimistic UI only for reversible, non-regulated preferences.
- Return `HX-Trigger` events for counters and activity feeds that need refreshing.
- Preserve focus, announce updated regions, and test keyboard-only operation.

## 9. Security and Compliance Baseline

- Argon2id password hashing, WebAuthn preferred, TOTP recovery, and hashed one-time recovery codes.
- Rotating opaque server sessions; revoke on password, MFA, membership, or role changes.
- CSRF tokens on every state-changing request, including HTMX requests.
- Strict CSP with no unsafe inline script, HSTS, frame denial, MIME sniffing protection, and restrictive referrer policy.
- Per-account, per-IP, and per-organization rate limits on sensitive routes.
- Envelope encryption for SSNs and similarly sensitive fields using a managed KMS.
- Private object storage, file type/size checks, content-integrity verification, and authorized downloads.
- Tamper-evident audit events using canonical payload hashes chained per organization.
- Never log firearm record contents, SSNs, credentials, session tokens, invite tokens, or signed URLs.
- Dependency, static-analysis, secret-scanning, and container-scanning gates in CI.
- NFSN MariaDB backups plus independent encrypted logical exports, documented retention, quarterly restore tests, incident response, and disaster recovery exercises.
- Envelope encryption for sensitive field values plus verified MariaDB transport and storage encryption controls.
- Data retention and deletion rules reviewed against ATF forever-retention and out-of-business requirements before launch.

Regulations to validate with counsel include 27 CFR Part 478, ATF Rulings 2016-1 and 2016-2, electronic storage requirements, and Final Rule 2021R-05F. Requirements and form revisions must be versioned by effective date.

## 10. Delivery Milestones

Status as of August 27, 2026:

| ID | Milestone | Status | Current evidence | Next checkpoint |
| --- | --- | --- | --- | --- |
| M0 | Foundation | Complete | Go/HTMX/Tailwind server, shared-schema MariaDB storage, embedded migrations, strict verified sessions, schema health checks, request IDs, structured logs, CI, ADRs, isolation tests, and local commands pass. | Maintain the persistence and tenant-isolation baseline. |
| M1 | Identity and organizations | Complete | Verified-email gating, Argon2id password reset, encrypted TOTP with recovery/replay protection, host-bound sessions, role-based collaboration, organization switching, bound tenant-store middleware, and route/repository isolation tests pass. | Maintain identity and tenant isolation while later milestones expand the application. |
| M2 | Bound-book MVP | Blocked | The complete software scope passes: license profiles, categorized books, atomic sequences, contacts and FFL warnings, acquisition/clone/disposition, immutable corrections, managed values, current inventory search/filter/pagination, real dashboard counts, role checks, chained audits, browser workflows, and cross-tenant tests. | Obtain firearms-compliance specialist review of the implemented domain rules and representative ATF workflows. |
| M3 | Audits and reports | Complete | Snapshot-based physical audits, immutable completed results, queued versioned exports, PDF labels, time-boxed inspector grants, golden fixtures, database reconciliation, browser workflows, and cross-tenant tests pass. | Maintain export fixtures and format versions as reporting requirements evolve. |
| M4 | Documents and operational hardening | Blocked | Retained private attachments, MIME/size validation, SHA-256 integrity checks, encrypted S3-compatible object storage, audit verification, 10,000-record performance coverage, zero reachable `govulncheck` findings, and an automated WCAG regression baseline are implemented. MariaDB logical backup and restore automation is not. | Implement MariaDB backup and restore, then complete an independent security review, penetration test, production restore drill, and WCAG 2.2 AA audit. |
| M5 | Custom domains | Skipped | Deferred by product decision; the existing design is retained for possible future implementation. | Revisit after higher-priority regulated workflows are delivered. |
| M6 | Electronic Form 4473 | Blocked | Software scope is implemented: encrypted versioned responses, immutable firearm snapshots and certifications, NICS event history, corrections, retained documents, role/tenant boundaries, HTTP lifecycle tests, and live desktop/mobile validation pass. The built-in August 2023 structural definition remains explicitly unapproved. | Obtain independent legal/compliance approval of the reviewed definition and workflow, then complete a dedicated security assessment. |
| M7 | Billing and launch | Not started | Billing, entitlement, onboarding, and launch requirements are documented; the MariaDB runtime migration and integration suite pass. | Complete MariaDB backup/recovery and production readiness before billing integration or launch. |

Status definitions: **Not started** has no implementation work; **In progress** has implementation work but has not passed its exit gate; **Blocked** cannot proceed because a named dependency is unresolved; **Skipped** is intentionally deferred by product decision; **Complete** has passed its exit gate. Update the date, evidence, and next checkpoint whenever a milestone changes status.

### Milestone 0: Foundation

- Go server, configuration, graceful shutdown, templates, HTMX, Tailwind, health checks, and local developer commands.
- Shared-schema MariaDB manager, embedded migration runner, CI, structured logging, and request IDs.
- Connection initialization that enforces the InnoDB schema version, strict SQL mode, UTC, `READ COMMITTED`, `utf8mb4_bin`, bounded timeouts, and health checks.
- Architecture decision records for tenant isolation, record versioning, authentication, and custom domains.

Exit gate: reproducible setup; lint, test, and asset builds pass; health and dashboard smoke tests pass.

Completed August 27, 2026, and subsequently migrated to MariaDB 11.8. Verified with `make setup`, `make check`, `make build`, the MariaDB integration suite, and live health/dashboard requests.

### Milestone 1: Identity and organizations

- Registration, email verification, login/logout, password reset, sessions, and MFA enrollment.
- Organization creation and switching.
- Memberships, role permissions, invitations, expiration, acceptance, and revocation.
- Tenant context middleware, scoped tenant-store routing, control-table organization predicates, and cross-tenant file isolation tests.

Exit gate: no tested route or repository can access another organization's data.

Completed August 27, 2026. Normalized users and active owner organizations span the control and tenant databases while opaque 256-bit sessions and all lifecycle tokens are hashed at rest, hostname-scoped where applicable, expiring, single-use, and revocable. Verified-email gating, reset-triggered session revocation, AES-256-GCM-encrypted TOTP secrets, hashed recovery codes, and atomic TOTP replay protection cover the identity lifecycle. Browser flows enforce double-submit CSRF, host-only cookies, MFA-aware login, organization creation/switching, and HTMX-aware authentication redirects. Owner and administrator collaboration uses organization-scoped role checks, invited-email matching, invitation revocation, and immediate member-session invalidation. Every app request resolves the selected organization through the authenticated membership before opening a bound `TenantStore`; route and repository tests cover forged selections, role denial, cross-organization access denial, and independent tenant files.

### Milestone 2: Bound-book MVP

- License profiles and multiple books.
- Contact directory with FFL expiration warnings.
- Acquisition, firearm, disposition, managed-list, and clone workflows.
- On-hand inventory, search, filters, pagination, and dashboard counts.
- Immutable correction reasons, versions, and audit events.

Exit gate: domain rules and representative ATF workflows are reviewed by a firearms-compliance specialist.

Software implementation completed August 27, 2026. Organization-scoped license profiles and categorized books allocate atomic sequential record numbers. The contact directory normalizes FFL data and reports current, expiring, and expired licenses. Acquisition, clone, disposition, and correction workflows operate through a membership-authorized `TenantStore`; each regulated change appends a full snapshot and a hash-chained audit event in one transaction. MariaDB triggers reject direct version updates and deletes. Managed manufacturer, importer, model, caliber, and firearm-type values feed acquisition autocomplete. Current-version inventory supports serial, descriptive-field, and contact search plus book/status filters and bounded server pagination. Dashboard counts come from tenant acquisitions, dispositions, on-hand records, and license/contact expiration warnings.

Owner, administrator, and collaborator writes are enforced in the domain service while guests remain read-only. Package tests cover validation, sequence allocation, old-version preservation, database-level immutability, role denial, dashboard aggregation, and shared-schema cross-tenant isolation. Browser tests cover CSRF, contact creation, acquisition, search, clone field clearing, correction history, disposition, and dashboard refresh. `make check`, `make build`, and race-enabled database, inventory, and web tests pass. M2 remains blocked because its exit gate requires external firearms-compliance specialist review; software completion is not compliance approval.

### Milestone 3: Audits and reports

- Physical inventory audit workflow and not-located tracking.
- Bound-book PDF, CSV/JSON/XML/ASCII exports, and queued report generation.
- Inspector grants and read-only audit mode.
- Barcode labels and scan-to-find.

Exit gate: exported fixtures pass format checks and reconcile exactly with database records.

Completed August 27, 2026. Physical inventory audits snapshot a selected book's current on-hand records, accept stable record-ID barcode scans, track found and not-located results, support reset before closure, and make completed snapshots immutable at the database layer. Owner and administrator report requests create durable MariaDB jobs before generating versioned bound-book PDF, CSV, JSON, XML, or ATF ASCII artifacts; Code 128 label sheets use the same stable record IDs. Completed artifacts store row counts and SHA-256 digests and cannot be updated or deleted.

Inspector membership is distinct from organization-scoped access grants. Owners and administrators grant selected books for at most 30 days and may revoke access immediately; inspectors are redirected into a read-only view whose serial and barcode searches return only current records from active grants. Service, migration, and browser tests cover audit closure, artifact immutability, role denial, CSRF, grant expiration/revocation, and cross-tenant isolation. Golden CSV, JSON, XML, and ASCII fixtures match byte-for-byte, every supported export reconciles with current database versions, PDF and barcode artifacts pass structural checks, and job/digest assertions pass. `make check`, `make build`, race-enabled boundary tests, editor diagnostics, and live desktop/mobile smoke tests pass, satisfying the M3 exit gate.

### Milestone 4: Documents and operational hardening

- Direct uploads, MIME and size validation, attachment metadata, retention, integrity checks, and download authorization.
- MariaDB logical backup encryption, replication, restore drills, alerting, dashboards, and support audit tools.
- Performance and accessibility testing against production-sized fixture data.

Exit gate: security review, penetration test, restore test, and WCAG 2.2 AA audit complete.

Software implementation completed August 27, 2026. Firearm records accept MIME-verified PDF, JPEG, and PNG attachments up to 10 MB. Uploads are hashed with SHA-256, stored privately, and represented by immutable metadata with indefinite retention. JoeLog does not malware-scan uploads because NFSN does not provide ClamAV utilities. Development uses a confined local object store; production requires TLS-protected S3-compatible storage with server-side encryption and a reachable private bucket. Authenticated downloads recheck tenant authorization and content integrity, and upload/download events extend the tenant audit chain.

The former SQLite snapshot workflow was removed with the MariaDB migration. Production now requires NFSN-managed backups plus independently encrypted logical exports with authenticated manifests and off-site replication. Export, verification, and restore automation remains to be implemented; restore must target a new database and verify schema version, row counts, tenant constraints, domain invariants, and every audit chain. The recovery objective is an RPO of one hour and an RTO of four hours, subject to validation in a production restore drill. CI runs dependency audits, Go vulnerability scanning, MariaDB integration tests, race-enabled tests, and real-browser axe checks; the 10,000-record inventory fixture exercises bounded search and pagination.

The supported Go 1.25.13 and `golang.org/x/net` 0.55 baseline clears all reachable `govulncheck` findings. `make check`, `make build`, the MariaDB integration suite, the frontend dependency audit, and real-browser axe checks pass. M4 remains blocked on MariaDB backup/restore automation, independent security review, penetration testing, a production restore drill, and a WCAG 2.2 AA audit.

### Milestone 5: Custom domains

- Domain registration UI, CNAME instructions, verification worker, status display, and removal.
- Edge-provider integration, TLS provisioning, host-to-tenant routing, and stable-domain login handoff.
- Takeover, proxy-header, DNS rebinding, and stale-certificate tests.

Exit gate: custom-domain lifecycle passes automated end-to-end tests and operational runbooks are exercised.

### Milestone 6: Electronic Form 4473

- Versioned form definitions, sections A-E, validation, multiple firearms, signatures, certification locking, and NICS data.
- Supporting documents, correction rules, immutable finalized snapshots, and retention.

Exit gate: independent legal/compliance approval and a dedicated security assessment. Do not release this milestone behind a generic beta disclaimer.

Software implementation completed August 27, 2026. Each tenant stores immutable form definitions, retained transaction records, append-only encrypted response versions, version-bound firearm snapshots, encrypted signer names, content-hashed certifications, append-only NICS events, and clean supporting-document links. AES-256-GCM associated data binds sensitive values to the tenant, form, version, and purpose; production requires a dedicated `FORM_4473_ENCRYPTION_KEY`. Database triggers reject historical mutation, deletion, version rollback, and invalid lifecycle transitions.

The server-rendered workflow supports incomplete drafts, multiple on-hand firearms and PMF indicators, transferee certification, ordered NICS results or exemptions, transferor finalization, owner/admin signed corrections, retained voiding, and supporting documents. Domain authorization and tenant-bound stores enforce write roles, guest denial, active-form firearm exclusivity, and cross-tenant isolation. The built-in `atf-4473-2023-08-unapproved-v1` definition contains only structurally verified question identifiers and concise implementation labels; it is stored and displayed as a draft and is not represented as official wording.

Migration, domain, and HTTP tests cover encryption at rest, certification ordering, finalization prerequisites, immutable correction history, database triggers, audit-chain verification, CSRF, role denial, multiple-firearm parsing, and cross-tenant lookups. `make check`, signed release builds, the full race suite, dependency and vulnerability scans, editor diagnostics, and axe regression checks pass. A live Chromium walkthrough completed registration, organization and inventory setup, a two-firearm PMF transaction, both certifications, NICS proceed history, finalization, and responsive validation at desktop and 390-pixel mobile widths without page-level overflow. M6 remains blocked because software validation cannot replace its independent legal/compliance approval or dedicated security-assessment exit gates.

### Milestone 7: Billing and launch

- Plans, trials, subscriptions, invoices, cancellation, grace periods, and webhook reconciliation.
- Usage/entitlement enforcement that never blocks legally required record access or export.
- Customer onboarding, migration/import tools, support procedures, status page, and launch runbook.

Exit gate: production readiness review and documented out-of-business/export process.

## 11. Testing Strategy

- Unit tests for normalization, permissions, firearm invariants, correction versioning, and export formatting.
- Repository integration tests against disposable MariaDB for two or more organizations, including composite-key and cross-tenant relationship failures.
- Handler tests for full-page and HTMX responses, CSRF, authorization, and validation errors.
- Property tests for serial/search normalization and export round trips.
- Browser tests for invitation, acquisition, disposition, audit, custom-domain, and 4473 critical paths.
- Security tests for tenant breakout, IDOR, session fixation, CSRF, unsafe uploads, host-header attacks, and domain takeover.
- Load tests for audit search, large exports, dashboard aggregation, pool saturation, lock waits, deadlocks, and concurrent organization-scoped record numbering.
- Golden-file tests for PDFs, labels, and every supported export version.

## 12. Immediate Backlog

1. Port persistence, migrations, tenant isolation, backups, and tests to MariaDB as required by ADR 0001.
2. Finalize the product name, primary platform domain, supported FFL types, and launch jurisdiction.
3. Deliver Phase 1 of the [location and possession tracking plan](docs/location-possession-plan.md).
4. Obtain firearms-compliance specialist review for the M2 bound-book workflow and Phase 2 possession rules.
5. Obtain independent legal/compliance approval for the versioned M6 form definition and transaction lifecycle.
6. Complete the M4 and M6 independent security assessments before regulated use.