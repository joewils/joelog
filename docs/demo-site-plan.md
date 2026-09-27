# JoeLog Demo Site Plan

- Status: Implemented (reset changed to collection rotation; see section 7)
- Date: 2026-09-27
- Scope: A public demo deployment with a pre-seeded Collector Plus owner whose collections are shared with every newly registered account

## 1. Outcomes

1. A single demo owner account (`aubergine@joelog.com` by default) is configured entirely through environment variables.
2. The owner has two collections (organizations): **Personal** and **Family**, both on the `collector_plus` plan with `active` status.
3. The collections contain 100+ firearms and several dozen storage locations spread across realistic premises, containers, positions, mobile, and external locations.
4. Every user who registers on the demo site after it is enabled is automatically added as a `collaborator` in both collections so they can explore a full, populated account immediately.
5. Demo registrants never see each other: other auto-shared members are suppressed everywhere members are listed.
6. Demo inventory is replaced on demand with `joeffl-admin reset-demo` so collaborator edits do not accumulate. (An access-triggered 12-hour reset exists but is disabled for now.)
7. None of this runs unless the demo is explicitly enabled; non-demo deployments are unaffected.

## 2. Existing Architecture to Reuse

- A "collection" in the UI is an `organizations` row ([organization.html](../internal/web/templates/organization.html), [layout.html](../internal/web/templates/layout.html) switcher). Each has its own `organization_subscriptions` row, so plan status is per collection.
- `entitlements.PlanCollectorPlus` ([entitlements.go](../internal/entitlements/entitlements.go)) enables collaboration, which sharing requires.
- The development seed ([seed.go](../internal/development/seed.go), [seed_inventory.go](../internal/development/seed_inventory.go)) already shows the idempotent pattern: `ensureUser`, organization provisioning via `MariaDBManager.ProvisionOrganization`, plan assignment, membership upsert, and inventory creation through `inventory.Service` (`CreateLicense`, `CreateBook`, `CreateLocation`, `Acquire`).
- `development.Seed` refuses to run outside `development`/`test`. The demo site will run with `APP_ENV=production`, so the demo seed must be a separate package and command with its own guard.
- Registration is handled by `authHandlers.registerUser` ([auth_handlers.go](../internal/web/auth_handlers.go)); users without a membership are redirected to `/organizations/new` by [tenant_context.go](../internal/web/tenant_context.go).

## 3. Configuration

Add to `config.Config` and `config.Load()` ([config.go](../internal/config/config.go)):

| Variable | Default | Purpose |
| --- | --- | --- |
| `DEMO_SITE_ENABLED` | `false` | Master switch for the demo seed command and auto-sharing on registration |
| `DEMO_OWNER_EMAIL` | `aubergine@joelog.com` | Demo owner email |
| `DEMO_OWNER_PASSWORD` | (none) | Demo owner password; required when `DEMO_SITE_ENABLED=true` |

The role granted to registrants is fixed at `collaborator` in code, not configurable.

Validation in `Load()`:

- When enabled, `DEMO_OWNER_EMAIL` must parse as an address and `DEMO_OWNER_PASSWORD` must be non-empty. Password strength is enforced by the existing `identity` password policy at registration time.
- The password is never logged or included in JSON command output.

Add placeholder entries (no real values) to the example env in [DEPLOYMENT.md](../DEPLOYMENT.md). Real values go only in the git-ignored `joeffl.env`.

## 4. Demo Seed Command

New package `internal/demo` and a new `joeffl-admin seed-demo` command in [cmd/admin/main.go](../cmd/admin/main.go).

Guard: runs only when `DEMO_SITE_ENABLED=true` (any `APP_ENV`). Idempotent: a second run creates nothing and reports the same identifiers.

Steps:

1. **Owner account** - Look up `DEMO_OWNER_EMAIL`; register it if missing with display name "Aubergine Demo", then mark the email verified. If it exists and the password does not authenticate, fail rather than silently reset it (same rule as `ensureUser`). No superuser grant and no MFA.
2. **Collections** - Create two organizations, display names "Personal" and "Family", with generated slugs (`demo-personal-<id>`, `demo-family-<id>`) because each reset creates a new pair. `demo_state` records the current pair.
   Provision each, set `status = 'active'`, set the subscription to `plan = 'collector_plus'`, `status = 'active'`, `current_period_end = NULL`, and add the owner membership with role `owner`.
3. **Books** - One personal license per collection, each with a long gun book and a handgun book (for example "Personal Rifles & Shotguns", "Personal Handguns", "Family Long Guns", "Family Handguns").
4. **Contacts** - A small shared set per collection (source dealer, private seller, gunsmith, consignment shop) so acquisitions and possession events have valid counterparties.
5. **Locations** - About 36 locations total (roughly 16 Personal, 20 Family), built as trees:
   - Personal: Home (premises) -> Basement Safe, Bedroom Safe, Office Cabinet (containers) -> Top/Middle/Bottom Shelf, Door Rack (positions); Truck Console and Range Bag (mobile); Gunsmith and Off-site Storage Unit (external).
   - Family: Family Home, Lake Cabin, Grandparents' Farm (premises), each with 1-3 safes/cabinets and 2-4 positions; Hunting Truck and Duffel (mobile); Bank Vault Box and Consignment Shop (external).
6. **Firearms** - 120 firearms total (50 Personal, 70 Family), generated deterministically from a manufacturer/model/caliber/type catalog in [data.go](../internal/demo/data.go). Serials use a `DEMO-P-###` / `DEMO-F-###` prefix, acquisition dates spread over several years, varied prices, and roughly 85% assigned an initial location.
7. **History and supporting data** - Everything the development seed covers except Form 4473 records, adapted from [seed_documents.go](../internal/development/seed_documents.go), [seed_reports.go](../internal/development/seed_reports.go), and [seed_collaboration.go](../internal/development/seed_collaboration.go):
   - Possession history: moves between locations, a gunsmith visit, a consignment, and one lost/stolen incident per collection.
   - Dispositions (about 5 per collection) and one correction version per collection.
   - Documents: receipts, appraisals, and photos from the existing `seedassets`, stored through the configured `documents.ObjectStore` (local or S3).
   - Reports: completed collection inventory and bound book report runs, one inspector grant, and a completed audit per collection. The seeded inspector is a fictitious demo account owned by the seed, not a registrant.
   - **No Form 4473 records.** `FORM_4473_ENCRYPTION_KEY` is not needed by the demo seed.

Output: JSON summary (organization IDs, counts), never the password.

## 5. Auto-Share on Registration

`demo.Service.ShareWithNewUser` ([share.go](../internal/demo/share.go)):

```go
func (service *Service) ShareWithNewUser(ctx context.Context, userID string) error
```

Behavior:

- Reads the current pair from `demo_state` under a shared lock, which serializes with the reset swap so no registration is missed.
- Inserts `memberships (organization_id, user_id, role, auto_shared)` with role `collaborator` and `auto_shared = 1`. An existing membership (for example the owner) is left unchanged.
- Only called from registration, so users who existed before the demo was enabled are not shared (no backfill).
- Skips a collection whose effective plan no longer allows collaboration (via `entitlements.LoadForUpdate`).
- Appends a `membership.demo_shared` audit event in each collection's audit log.

Wiring:

- `authHandlers` gets an optional `demoSharer` dependency, set in [cmd/server/main.go](../cmd/server/main.go) only when `DEMO_SITE_ENABLED=true`.
- `registerUser` calls `ShareWithNewUser` after `Register` succeeds. A sharing failure is logged but does not fail registration.
- Because unverified users are already blocked by `requireVerified`, shared collections are only visible after email verification. After verification the user lands on `/app` with the Personal/Family collections available in the switcher instead of being forced to `/organizations/new`. Users can still create their own collection.

## 6. Member Suppression

Demo registrants must not see each other's email or display name.

- Migration [00005_demo_site.sql](../internal/platform/database/migrations/mariadb/00005_demo_site.sql) adds `memberships.auto_shared TINYINT(1) NOT NULL DEFAULT 0`. Only the demo service sets it.
- `CollaborationService.Team` ([collaboration.go](../internal/organizations/collaboration.go)) excludes rows where `auto_shared = 1` and `user_id <> viewer`. The team page is already limited to owners and admins, so registrants (collaborators) never reach it; the filter also keeps the owner's view and the inspector lookups in [reports_handlers.go](../internal/web/reports_handlers.go) free of registrants.
- The member count and remove-member actions come from the same filtered data, so hidden members cannot be targeted from the UI. Collaborators cannot manage members anyway (`CanManageMembers`).
- Audit, possession, and document history store actor user IDs, not emails; no query in `inventory`, `reports`, or `documents` joins `users`. If any history view later adds actor names, it must apply the same rule and show auto-shared actors other than the viewer as "Demo user".
- The platform admin console ([adminweb](../internal/adminweb)) is not filtered; operators still see everyone.

## 7. Access-Triggered Reset (Twice Daily)

The reset runs inside the web server when someone visits and the demo data is more than 12 hours old. There is no cron job. If nobody visits, nothing runs; the next visitor after the 12-hour mark triggers it.

### Why rotation instead of deletion

The schema's triggers forbid deleting firearm record versions, possession events, documents, completed reports and audits, and audit events (ADR 0002). Rather than weakening those guarantees, each reset builds a new Personal/Family pair, moves auto-shared members to it, and suspends the old pair. Suspended organizations are excluded from `ListForUser`/`ForUser`, so they disappear for everyone. Retired demo data accumulates and can be purged out-of-band.

### Reset state

- Migration adds a single-row `demo_state` table: `generation`, `personal_organization_id`, `family_organization_id`, `seeded_at`, `reset_started_at`, `reset_claim`.
- `seed-demo` and every completed reset set `seeded_at` to now and clear the claim.
- The 12-hour threshold is a constant `demo.ResetInterval = 12 * time.Hour`, not an env var.

### Trigger middleware

`demo.ResetTrigger` ([trigger.go](../internal/demo/trigger.go)) can wrap the public handler in [cmd/server/main.go](../cmd/server/main.go). **It is currently disabled; resets are manual via `joeffl-admin reset-demo`.** To re-enable, wrap `publicHandler` with `demoService.ResetTrigger().Middleware` when `DEMO_SITE_ENABLED=true`. The admin host is never wrapped.

- Runs on every public request except `/static/` and `/healthz`.
- Caches the next due time in memory, so normal requests do not touch the database.
- When due, it starts a background goroutine (with its own 5-minute timeout, detached from the request) that re-reads `seeded_at` and resets only if still stale. One reset per process at a time; failures retry after a minute.

### Cross-process locking

- Claim with a conditional update: `UPDATE demo_state SET reset_started_at = ?, reset_claim = ? WHERE id = 1 AND (reset_started_at IS NULL OR reset_started_at < stale_cutoff) AND (force OR seeded_at IS NULL OR seeded_at < now - 12h)`. Only the process that gets one affected row runs the reset.
- The stale cutoff (10 minutes) lets a later visitor retry a crashed reset.

### While a reset is running

The old collections stay fully usable until the swap commits, so no refresh page is needed. After the swap, a browser whose selection cookie still points at a retired collection is moved to a current collection on its next GET. Writes with a retired selection are refused, and a selection the user never belonged to is still refused as before.

### Reset steps

Shared by the middleware and `joeffl-admin reset-demo` (which ignores the 12-hour check):

1. Claim the reset.
2. Create and fully seed the new Personal and Family collections (section 4).
3. In one transaction, re-check the claim, copy every `auto_shared` membership from each old collection to its replacement, suspend the old pair, append a `demo.collection_activated` audit event, and point `demo_state` at the new pair with a fresh `seeded_at`.
4. If any step fails, suspend the partially built collections and leave the claim to expire.

Active sessions are not revoked.

## 8. Security Considerations

- Demo code paths are disabled by default and must be explicitly enabled per deployment.
- Only `collaborator` is auto-granted, never `owner`/`admin`, so registrants cannot manage members, manage locations, or change the plan.
- Registrants cannot see each other (section 6). The registration page states that this is a public demo, that demo collections are shared, and that demo data is reset periodically.
- `seed-demo` refuses to adopt an existing owner account whose password does not match `DEMO_OWNER_PASSWORD`. The web-triggered reset never registers the owner; it requires an existing verified owner.
- Visitors cannot force a reset early: the trigger only acts on the stored `seeded_at`, and the claim is a single conditional update, so rapid requests cannot start parallel resets.
- The owner password lives only in the env file. Anyone logging in as the owner has full control, so the password should be long and random, and the owner is not a superuser.
- Seeded data is fictional (demo serials, fictitious names and addresses, a `demo.invalid` inspector account).

## 9. Testing

- `config`: defaults, required password when enabled, email validation.
- `internal/demo`: idempotent seed, counts (>= 100 firearms, >= 24 locations), Collector Plus owner in both, history present, zero Form 4473 records, valid audit chains; seed rejects an owner with another password; sharing is hidden from `Team` and carried across a forced reset while old collections are suspended; the trigger does not reset a fresh demo, ignores static requests, resets exactly once under concurrent requests, and a second process does not reset again; a stale claim is retried.
- `web`: registration with a sharer calls it and shows the notice on the registration page only; a retired selection falls back on GET and is refused on POST; the existing forged-selection denial still holds.

## 10. Implementation Summary

- [internal/config/config.go](../internal/config/config.go): demo settings.
- [00005_demo_site.sql](../internal/platform/database/migrations/mariadb/00005_demo_site.sql): `memberships.auto_shared`, `demo_state`.
- [internal/demo](../internal/demo): seed, rotation, sharing, trigger.
- [cmd/admin/main.go](../cmd/admin/main.go): `seed-demo`, `reset-demo`.
- [cmd/server/main.go](../cmd/server/main.go), [auth_handlers.go](../internal/web/auth_handlers.go), [tenant_context.go](../internal/web/tenant_context.go), [auth.html](../internal/web/templates/auth.html): wiring, sharing on registration, retired-selection fallback, demo notice.
- [collaboration.go](../internal/organizations/collaboration.go), [service.go](../internal/organizations/service.go): member suppression, retired-membership check.

## 11. Resolved Decisions

- **D1 - Role:** `collaborator`, paired with the reset.
- **D2 - Reset:** manual `joeffl-admin reset-demo` for now. The access-triggered 12-hour reset (section 7) is implemented in `demo.ResetTrigger` but not wired into the server. Implemented as collection rotation because immutability triggers block deletes.
- **D3 - Seed depth:** everything except Form 4473 records.
- **D4 - Member visibility:** not acceptable; auto-shared members are suppressed (section 6).
- **D5 - Existing users:** new registrations only, no backfill.
