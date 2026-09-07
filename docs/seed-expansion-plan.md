# JoeLog Development Seed Expansion Plan

- Status: Implemented
- Date: 2026-09-07
- Scope: Grow the `development` seed into a "full" demo organization that exercises
  attachments, collaborators and guests, locations, possession/custody, dispositions,
  corrections, Form 4473 drafts, inspectors, and audits — while staying idempotent
  and restricted to `development`/`test`.

## 1. Outcome

`joeffl-admin seed-development` should produce one richly populated organization that
demonstrates every major JoeLog capability, so a fresh developer or demo can log in as
`joe@joecode.com` and immediately see photos on firearms, multiple collaborators and a
guest, a location hierarchy, firearms in various possession states, a few disposed
records with A&D history, a Form 4473 draft, an inspector with time-boxed access, and a
completed inventory audit.

The seed must remain safe and repeatable: it runs only in `development`/`test`, is fully
idempotent (a second run creates nothing new and never errors), uses deterministic data,
and depends on no network access or external services.

## 2. What the seed builds today

Current implementation: [internal/development/seed.go](../internal/development/seed.go).

- 2 users: `joe@joecode.com` (owner + superuser) and `amy@joecode.com` (collaborator),
  both email-verified, password `LongP@ssw0rd`.
- 1 organization `Test Organization` (slug `test-organization`), `active`, on
  `PlanCollectorPlus`, provisioned with memberships.
- 1 license `Test Collection`; 2 bound books `Test Rifles` (long_gun), `Test Pistols`
  (handgun).
- 1 business contact `Development Seed Source`.
- 13 firearm acquisitions (`DEV-*`): 7 rifles, 6 handguns, all `on_hand`.

`SeedResult` reports organization, admin/collaborator emails, and firearm counts. The
seed is idempotent via existence checks; [internal/development/seed_test.go](../internal/development/seed_test.go)
asserts exact counts (13 firearms, 7 rifles, 6 pistols, one superuser grant) and that a
second run creates nothing.

## 3. Design principles (must hold for every new stage)

1. **Dev/test only.** Keep the `environment != "development" && environment != "test"`
   guard. Never seed outside these environments.
2. **Idempotent.** Every new entity is created only after an existence check (by stable
   display name, serial, slug, or a marker), mirroring the existing `ensure*` pattern. A
   re-run returns the same IDs and creates nothing.
3. **Deterministic and offline.** Fixed names, dates, and serials. No network calls.
   Attachment bytes come from small embedded sample assets, not downloads.
4. **Layered, fail-fast.** Each stage is a self-contained `ensure*` function called in
   dependency order from `Seed`, returning wrapped errors like the current code.
5. **Real services, not raw SQL.** Prefer domain service methods (they enforce
   validation, versioning, audit writes, entitlements, and possession projection) over
   direct inserts, except where the current seed already uses control-plane SQL
   (organization/membership bootstrap).

## 4. Dependency change: the seed needs an object store and a Form 4473 key

Two new capabilities require dependencies the current `Seed(ctx, environment, manager)`
signature does not carry:

- **Attachments** need a `documents.ObjectStore`
  ([internal/documents/service.go](../internal/documents/service.go): `NewService(store, objects, actorID, role)`).
- **Form 4473 drafts** need a 32-byte encryption key
  ([internal/forms4473/service.go](../internal/forms4473/service.go): `NewService(store, actorID, role, encryptionKey)`).

Introduce an options struct so callers inject these, with safe defaults that keep tests
simple:

```go
type SeedOptions struct {
	Objects     documents.ObjectStore // defaults to a temp local store when nil
	Form4473Key []byte                // defaults to the development key when nil/!=32
}

func Seed(ctx context.Context, environment string, manager *database.MariaDBManager, options SeedOptions) (SeedResult, error)
```

- `cmd/admin` (`seed-development`) already loads `config.Config`
  ([cmd/admin/main.go](../cmd/admin/main.go)); pass `storage.NewLocalStore(cfg.ObjectStorageDir)`
  and `cfg.Form4473Key`.
- `seed_test.go` can pass `SeedOptions{}`; the defaults create a `t.TempDir()`-style local
  store and the dev Form 4473 key, so document and form stages run under test without new
  wiring.

Keep the three-argument behavior working by either adding the options parameter
everywhere it is called (two call sites: admin CLI and the test) or providing a thin
`Seed` wrapper that supplies `SeedOptions{}`. Recommend updating both call sites
explicitly for clarity.

## 5. Sample assets for attachments

Add a small set of embedded, valid files under
`internal/development/seedassets/` and load them with `go:embed`:

- `firearm.jpg` (small JPEG), `firearm.png` (small PNG), `receipt.pdf` (small PDF).

Constraints from the documents service: content must be 1 byte–10 MB and its
`http.DetectContentType` result must be `image/jpeg`, `image/png`, or `application/pdf`;
`DeclaredType` must match the detected type. Keep each asset a few KB. These bytes are
committed once and never fetched at runtime.

## 6. Staged expansion

Each stage is an idempotent `ensure*` step. Ordering respects data dependencies.

### 6.1 More contacts
Add variety via `service.CreateContact`
([internal/inventory/contacts.go](../internal/inventory/contacts.go), `ContactInput`):
- An individual (`ContactPerson`) buyer for dispositions.
- An FFL dealer (`ContactBusiness`) with `FFLNumber` and `FFLExpirationDate` to show FFL
  status.
- A gunsmith/consignment business used by possession events.

### 6.2 Location hierarchy
Use `service.CreateLocation`
([internal/inventory/locations.go](../internal/inventory/locations.go), `LocationInput`,
max 6 levels deep):
- `Home` (`LocationPremises`) -> `Main Safe` (`LocationContainer`) -> `Top Shelf`
  (`LocationPosition`); plus a `Range Bag` (`LocationMobile`) and an `Off-site Storage`
  (`LocationExternal`).
Assign several firearms an `InitialLocationID` at acquisition (extend `firearmSeed` with
an optional location key) so records show a storage path.

### 6.3 Collaborators, guest, and a pending invite
Use `CollaborationService`
([internal/organizations/collaboration.go](../internal/organizations/collaboration.go)):
- Promote `amy@joecode.com` to `RoleAdmin` (or add a distinct admin user) to show the
  admin role.
- Add `gary@joecode.com` as `RoleGuest` and `ivan@joecode.com` as `RoleInspector` by
  `Invite` then `Accept(token, userID)` after `ensureUser` creates each account.
- Leave one **pending** invitation (invite an email with no accepted membership) to
  demonstrate the invitation-pending state. Idempotency: skip if an unexpired invite for
  that email already exists.
Requires the CollectorPlus plan (already set), which enables collaboration.

### 6.4 Attachments on firearms
Use `documents.NewService(store, objects, adminID, RoleOwner).Upload(UploadInput)`:
- Attach `firearm.jpg` + `firearm.png` to two or three firearms and `receipt.pdf` to one.
- Idempotency: list documents for the record (or check by filename) before uploading.
This also exercises entitlement/usage accounting (document byte counters) for CollectorPlus.

### 6.5 Possession / custody events
Use `service.ChangePossession(ChangePossessionInput)`
([internal/inventory/possession.go](../internal/inventory/possession.go)), passing the
current `ExpectedVersion`:
- Move a rifle to `PossessionWithGunsmith` (custodian = gunsmith contact), then
  `PossessionStored` back to a location (returned).
- Put a pistol `PossessionOnConsignment` with a dealer.
- Mark one firearm `PossessionInTransit`.
- Report one `PossessionLost`/stolen via the incident path and then `PossessionRecovered`
  using `CorrectPossession`/loss-reported events (Owner/Admin only). Notes must be
  3–1000 chars.
Idempotency: check the record's current possession status before applying a transition, or
gate each transition on a target firearm that is otherwise untouched.

### 6.6 Dispositions and corrections
Use `service.Dispose(DispositionInput)` and `service.Correct(CorrectionInput)`
([internal/inventory/records.go](../internal/inventory/records.go)):
- Dispose 2–3 firearms to the individual buyer / FFL dealer to produce `disposed` records
  with sale prices and A&D history. Disposition date must not precede acquisition date.
- Apply one `Correct` (e.g., fix a caliber or model) with a `Reason` to demonstrate the
  immutable version chain.
Idempotency: only dispose records still `on_hand`; only correct if the current version
does not already carry the corrected value.

### 6.7 Form 4473 draft
Use `forms4473.NewService(store, adminID, role, key).CreateDraft(DraftInput)`
([internal/forms4473/service.go](../internal/forms4473/service.go)):
- Build a `DraftInput` with one `FirearmSelection` (an `on_hand` firearm), a `SectionB`
  transferee, and `Eligibility` answers for the current definition's questions
  ([internal/forms4473/definition.go](../internal/forms4473/definition.go),
  `CurrentDefinition`, 15 questions).
- Optionally advance one form through `CertifyTransferee` -> `RecordNICS` (proceed/exempt)
  -> `Finalize` to demonstrate a finalized record; leave another as a `draft`.
Idempotency: skip creation if a form with the same `TransactionNumber` already exists.
Requires the 32-byte key from §4.

### 6.8 Inspector grant and inventory audit
Use `reports.NewService(store, adminID, role)`
([internal/reports/service.go](../internal/reports/service.go)):
- `CreateInspectorGrant(InspectorGrantInput{InspectorUserID: ivanID, BookIDs: [...], ExpiresAt: now+30d})`
  ([internal/reports/inspectors.go](../internal/reports/inspectors.go)); grant window must
  be ≤ 30 days.
- `CreateInventoryAudit(displayName, bookID)`
  ([internal/reports/audits.go](../internal/reports/audits.go)) over the rifles book to
  produce an audit with items.
Idempotency: skip if an active (unrevoked, unexpired) grant for the inspector exists, and
if an audit with the same display name exists.

## 7. SeedResult expansion

Extend `SeedResult` so the CLI output summarizes the fuller dataset, for example:

```go
type SeedResult struct {
	OrganizationID   string
	Organization     string
	AdminEmail       string
	Collaborator     string
	GuestEmail       string
	InspectorEmail   string
	FirearmsCreated  int
	FirearmsTotal    int
	FirearmsDisposed int
	DocumentsTotal   int
	LocationsTotal   int
	PossessionEvents int
	Forms4473Total   int
	InspectorGrants  int
	AuditsTotal      int
}
```

Keep existing fields for backward compatibility with current callers/log output.

## 8. Testing updates

- Update [internal/development/seed_test.go](../internal/development/seed_test.go): the
  exact-count assertions (13 firearms, 7 rifles, 6 pistols, single superuser grant) must be
  revised for the new totals, including any disposed records and the additional users.
- Add assertions for the new capabilities: at least one document row, a location tree, a
  guest and inspector membership, a pending invitation, ≥1 disposed record with a
  disposition version, ≥1 Form 4473 record, an active inspector grant, and one audit.
- Re-run the idempotency assertion: a second `Seed` creates zero new rows across **all**
  stages (extend the "second run" checks beyond firearms).
- The document and Form 4473 stages must pass under `dbtest` using the `SeedOptions`
  defaults (temp local store + dev key); confirm no S3 or network dependency.
- `make test` provisions MariaDB and runs the suite; the new stages run there.

## 9. Risks and mitigations

- **Idempotency regressions.** The biggest risk: partial re-runs creating duplicates or
  version drift. Mitigate with strict existence checks per stage and a dedicated
  idempotency test that runs `Seed` twice and asserts no deltas everywhere.
- **Possession/version coupling.** `ChangePossession` and `Dispose` require the current
  `ExpectedVersion`; read the record immediately before mutating and target firearms that
  no other stage touches to avoid version conflicts.
- **Entitlement limits.** CollectorPlus keeps limits high; if any demo scenario should
  show the Starter cap (25 firearms), do it in a separate, clearly-marked org rather than
  weakening the main demo org.
- **Asset validity.** Attachment uploads reject content whose detected MIME type does not
  match; keep the embedded samples minimal but genuinely valid JPEG/PNG/PDF.
- **Test brittleness.** Exact-count assertions will need updating as data grows; prefer
  lower-bound/`>=` checks for the richer collections where an exact count adds little
  value.

## 10. Suggested implementation order

1. Add `SeedOptions`, update the two call sites, and embed sample assets (no behavior
   change yet).
2. Contacts + locations (with `InitialLocationID` on acquisitions).
3. Collaborators, guest, inspector user, and pending invite.
4. Attachments.
5. Possession events.
6. Dispositions + one correction.
7. Form 4473 draft (+ optional finalized form).
8. Inspector grant + inventory audit.
9. Expand `SeedResult` and rewrite `seed_test.go` assertions, including full-coverage
   idempotency.
