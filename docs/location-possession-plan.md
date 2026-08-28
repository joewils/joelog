# JoeLog Location and Possession Tracking Plan

- Status: Implemented
- Date: 2026-08-27
- Scope: Private collection tracking first; FFL-specific workflows only after compliance review

## 1. Outcomes

JoeLog should answer two separate questions without weakening its existing regulated record model:

1. Does the collection still own the firearm? This remains the acquisition and disposition lifecycle represented by `firearm_records.status` and immutable `firearm_record_versions`.
2. Where is the firearm, and who currently has physical custody? This is a new possession projection backed by an append-only event timeline.

Phase 1 gives private collectors useful storage, transit, service, consignment, loss, estate, and insurance workflows. Phase 2 adds licensed-premises validation and theft/loss reporting only after a firearms-compliance specialist approves the rules and current form requirements.

This feature does not add GPS tracking, browser geolocation, or automatic claims of ATF compliance.

## 2. Existing Architecture to Preserve

The implementation must build on these existing boundaries:

- Tenant-owned rows share one MariaDB schema and include `organization_id` in primary, candidate, and foreign keys. Organization-bound stores supply the tenant predicate.
- `firearm_records.status` is the legal ownership projection with `on_hand` and `disposed` values. It must not be overloaded with vault, transit, service, or loss states.
- `firearm_record_versions` is the immutable A&D history. Possession changes must not create correction versions unless an A&D field actually changes.
- `audit_events` is the organization-wide, hash-chained security audit. Each possession command must append an audit event in the same transaction.
- `contacts` is the source of party and FFL data. Custody events reference a contact and retain an immutable snapshot rather than accepting unrelated free-form party records.
- Domain services own authorization, validation, transactions, and audit writes. Web handlers only parse transport input and render results.

See [ADR 0001](adr/0001-mariadb-tenant-isolation.md), [ADR 0002](adr/0002-regulated-record-versioning.md), the current [MariaDB schema](../internal/platform/database/migrations/mariadb/00001_schema.sql), and [inventory service](../internal/inventory/records.go).

## 3. Domain Vocabulary

### Regulatory record status

Keep the existing values unchanged:

- `on_hand`: the firearm has been acquired and has no recorded permanent disposition.
- `disposed`: a permanent disposition version has been appended.

Only the existing disposition workflow may change a record from `on_hand` to `disposed`.

### Possession status

Use Go constants whose stored values follow the repository's lowercase convention:

| Status | Meaning | Location requirement | Custodian requirement |
| --- | --- | --- | --- |
| `unknown` | Current whereabouts have not been recorded | None | None |
| `stored` | At an owner-controlled premises or storage location | Active location required | None |
| `in_transit` | Temporarily in personal transport | Optional mobile or destination location | None |
| `with_gunsmith` | Temporarily held for service or customization | Optional external location | Contact required |
| `on_consignment` | Temporarily held by a seller or auctioneer | Optional external location | Contact required |
| `stolen` | Believed or confirmed stolen | Last-known location retained in the event only | None |
| `lost` | Missing without a known theft | Last-known location retained in the event only | None |
| `destroyed` | Permanently rendered unserviceable or destroyed | Optional | None |
| `disposed` | Read-only mirror of the completed A&D disposition | No current location | Disposition contact inherited |

`unknown` is preferable to inventing an "Unassigned Safe" and is the honest backfill state for existing records. `stolen` and `lost` remain distinct because their incident and reporting facts can differ. `disposed` cannot be selected by a possession update; it is written only by the regulated disposition transaction.

### Possession event type

Use explicit event types rather than deriving intent from a status pair:

- `initialized`
- `location_changed`
- `departed`
- `temporary_transfer`
- `returned`
- `loss_reported`
- `recovered`
- `destroyed`
- `disposition_linked`
- `correction`

## 4. Implemented Tenant Schema

The tables are defined in the embedded MariaDB schema. Each includes a non-null
`organization_id`, and every tenant-owned relationship uses a composite foreign
key containing it.

### `storage_locations`

| Column | Notes |
| --- | --- |
| `id` | UUIDv7 primary key |
| `parent_id` | Nullable self-reference with `ON DELETE RESTRICT` |
| `name` | User-facing location name, 1-160 characters |
| `location_kind` | `premises`, `container`, `position`, `mobile`, or `external` |
| `address_line1`, `address_line2`, `city`, `state_code`, `postal_code`, `country_code` | Optional address group; country defaults to `US` |
| `license_id` | Optional reference to `licenses`; presence identifies a licensed premises without duplicating an FFL number |
| `contact_id` | Optional reference to `contacts` for an external custodian location |
| `active` | Boolean soft-retirement flag |
| `created_by_user_id`, `created_at`, `updated_at` | Actor and timestamps |

Service invariants:

- `premises`, `mobile`, and `external` are roots. `container` and `position` require a parent.
- Only roots store an address. Descendants inherit the root address and expose a computed path such as `Home / Liberty Safe / Top Shelf`.
- Reject cycles and cap hierarchy depth at six levels.
- A licensed premises references the canonical `licenses` row; do not copy `ffl_number` into this table.
- An external location may reference a contact. A contact does not automatically become a storage location.
- A location cannot be deactivated while it has active children or is a firearm's current location.
- Locations are never hard-deleted after use. Rename/address changes append an audit event, and possession events retain location snapshots.

### `firearm_possession_events`

This is the append-only custody timeline.

| Column | Notes |
| --- | --- |
| `id` | UUIDv7 primary key |
| `firearm_id` | Reference to `firearm_records` with `ON DELETE RESTRICT` |
| `event_type` | One of the explicit possession event types |
| `from_status`, `to_status` | Nullable initial state and required resulting state |
| `from_location_id`, `to_location_id` | Nullable location references |
| `custodian_contact_id` | Nullable canonical party reference |
| `effective_at` | UTC time the movement or status change occurred |
| `recorded_at` | Database-generated UTC insertion time |
| `performed_by_user_id` | Global user ID; nullable only for migration initialization |
| `notes` | Optional 1-1000 character operational note |
| `corrects_event_id` | Nullable self-reference used only by a correction event |
| `party_name`, party address columns, `party_ffl_number` | Immutable contact snapshot when a custodian is involved |
| `from_location_snapshot`, `to_location_snapshot` | Valid JSON snapshots of the location path and address at event time |
| `content_sha256` | Hash of a canonical representation of all event content |

Database triggers must reject every `UPDATE` and `DELETE`. A correction appends a `correction` event that references the erroneous event and writes the corrected current projection. The original event remains visible and is marked as superseded when the timeline is rendered.

Include the event content hash in the corresponding hash-chained `audit_events.payload`. Add update/delete prevention triggers to `audit_events` in the same migration so the database enforces the append-only rule already required by ADR 0002.

### `firearm_possession_states`

This table is a mutable projection optimized for current inventory queries.

| Column | Notes |
| --- | --- |
| `firearm_id` | Primary key and reference to `firearm_records` |
| `status` | Current possession status |
| `current_location_id` | Nullable active storage location |
| `current_custodian_contact_id` | Nullable contact for temporary external custody |
| `last_event_id` | Unique reference to the event that produced this state |
| `effective_at` | Effective time of the current state |
| `version` | Positive integer for optimistic concurrency |
| `updated_at` | System update time |

No route or repository updates this projection directly. It changes only inside a possession command or the existing acquisition/disposition transaction.

## 5. State Machine

The service validates both the requested transition and the related data:

| From | Allowed destinations |
| --- | --- |
| `unknown` | `stored`, `in_transit`, `with_gunsmith`, `on_consignment`, `stolen`, `lost`, `destroyed` |
| `stored` | `stored` at another location, `in_transit`, `with_gunsmith`, `on_consignment`, `stolen`, `lost`, `destroyed` |
| `in_transit` | `stored`, `with_gunsmith`, `on_consignment`, `stolen`, `lost` |
| `with_gunsmith` | `stored`, `in_transit`, `stolen`, `lost` |
| `on_consignment` | `stored`, `in_transit`, `stolen`, `lost`; permanent sale only through disposition |
| `stolen` or `lost` | `stored` or `in_transit` through an explicit recovery event |
| `destroyed` | No normal transition; append a correction to repair an erroneous entry |
| `disposed` | No possession transition |

Additional rules:

- Reject no-op transitions unless the location, custodian, effective time, or explanatory note changes meaningfully.
- A `stored` state requires an active location.
- `with_gunsmith` and `on_consignment` require an active contact and snapshot that contact in the event.
- A firearm with regulatory status `disposed` must have possession status `disposed`.
- A possession command cannot create an A&D disposition.
- Disallow an effective time earlier than the current state's effective time. Historical mistakes use the correction workflow instead of reordering the event stream.
- Use `UPDATE ... WHERE version = ?` when advancing the projection and return a conflict if another writer moved the firearm first.

## 6. Atomic Domain Workflows

Add `locations.go` and `possession.go` under `internal/inventory` with these domain contracts:

```go
type LocationInput struct {
	ParentID      string
	Name          string
	Kind          LocationKind
	AddressLine1  string
	AddressLine2  string
	City          string
	StateCode     string
	PostalCode    string
	CountryCode   string
	LicenseID     string
	ContactID     string
}

type ChangePossessionInput struct {
	RecordID          string
	ExpectedVersion   int64
	Status            PossessionStatus
	LocationID        string
	CustodianContactID string
	EffectiveAt       time.Time
	Notes             string
}
```

Exact naming can follow implementation conventions, but every command follows this transaction:

1. Authorize the actor and normalize UUIDs, time, status, and notes.
2. Load the firearm, regulatory status, current possession state, location, and custodian contact from the bound tenant store.
3. Validate the transition and all status-dependent fields.
4. Snapshot the prior and resulting location and party data.
5. Insert one immutable possession event and its content hash.
6. Advance the current projection with an optimistic version check.
7. Append a hash-chained audit event containing IDs, transition values, and the possession event hash. Do not place street addresses or container names in the general audit payload.
8. Commit. Any failure rolls back the event, projection, and audit write together.

Integrate existing workflows:

- `Acquire`: create an `initialized` event and projection in the acquisition transaction. If no initial location is supplied, use `unknown`; do not create a fake physical location. The UI should offer an optional location field so onboarding remains direct.
- `Dispose`: append the immutable disposition version, set regulatory status to `disposed`, append `disposition_linked`, clear the current location, advance the possession projection, and append the existing audit entry in one transaction.
- `Correct`: continue to correct A&D data only. Possession mistakes use `CorrectPossession`, which appends an event.
- Inventory audit: snapshot both expected possession status and location path so an audit can distinguish `not_located` from an item legitimately at a gunsmith or in transit.

## 7. Authorization and Privacy

Physical firearm locations are more sensitive than ordinary inventory metadata.

- Add explicit capabilities rather than relying only on `CanWriteInventory`.
- Owner and admin: manage locations and view full addresses.
- Collaborator: move firearms among existing locations and see location names, but redact street addresses and licensed-premises metadata.
- Guest and inspector: no location or custody visibility by default. Inspector grants remain scoped to regulated books and do not imply access to private storage locations.
- Only owner and admin may record `stolen`, `lost`, `destroyed`, or correct a possession event in Phase 1.
- Enforce every rule in the domain service; hidden controls are not authorization.
- Never write address, safe/container names, custody notes, or party snapshots to application logs, metrics, URLs, or general audit payloads.
- Exclude precise locations from existing exports by default. Add a separately authorized insurance/estate export with an explicit location-detail option and a visible sensitivity warning.
- Include location fields in the field-encryption threat-model review before cloud production. Tenant files, replicas, backups, and generated reports must remain encrypted at rest.

## 8. Web Experience

Add server-rendered routes that preserve Post/Redirect/Get and CSRF behavior:

- `GET /app/locations`: hierarchical location list with counts, active state, and redacted/full detail according to role.
- `POST /app/locations`: create a location.
- `POST /app/locations/{locationID}`: rename or update address metadata.
- `POST /app/locations/{locationID}/deactivate`: retire an unused location.
- `POST /app/inventory/{recordID}/possession`: append a movement or status event.
- `POST /app/inventory/{recordID}/possession/corrections`: append a correction.

Update existing views:

- Inventory list: add possession and location columns, status/location filters, and clear visual separation from the existing `on_hand`/`disposed` ownership filter.
- Firearm detail: show a compact current possession panel and update form above a chronological possession timeline. Keep A&D version history as a separate section.
- Acquisition form: offer an optional initial location, defaulting to `unknown` when omitted.
- Dashboard: add counts for unknown location, away from storage, gunsmith/consignment, and stolen/lost.
- Physical audit: show the expected location and exclude or clearly classify firearms recorded in legitimate external custody.
- Mobile: make "Move firearm" a short action with status, destination/custodian, effective time, and note; do not require editing the regulated firearm record.

Do not add a JSON API until a client needs one. The Go input/output types and domain service are the first stable contract.

## 9. Migration and Backfill

The migration is additive and must not reinterpret historical facts:

1. Create location, event, and projection tables, indexes, foreign keys, and immutability triggers.
2. For each existing `on_hand` firearm, append a system `initialized` event with status `unknown`, no location, and the migration time as both effective and recorded time.
3. For each existing `disposed` firearm, append a system `initialized` event with status `disposed`, no location, and a reference to its current disposition version in the event snapshot.
4. Insert the matching current projection rows.
5. Verify that every firearm has exactly one projection and one valid last event before completing the migration.

The backfill must not claim that an existing firearm was stored at a particular address or that a historical movement occurred. Production rollback restores the pre-migration backup; a destructive Goose down migration is for empty development databases only.

## 10. Indexing and Query Plan

All tenant indexes begin with `organization_id` so access paths retain the
organization boundary. The implemented indexes include:

- `storage_locations(organization_id, parent_id, active, name)`
- `firearm_possession_states(organization_id, status, firearm_id)`
- `firearm_possession_states(organization_id, current_location_id, status, firearm_id)`
- `firearm_possession_states(organization_id, current_custodian_contact_id, status)`
- `firearm_possession_events(organization_id, firearm_id, effective_at DESC, recorded_at DESC, id)`
- `firearm_possession_events(organization_id, custodian_contact_id, effective_at DESC)`

The existing serial number stores entered text and uses case-insensitive lookup. Do not silently change its collation or make serial numbers globally unique as part of this feature. Benchmark joined inventory filters with the existing 10,000-record fixture and inspect `EXPLAIN` before adding further indexes.

## 11. Phase 1 Delivery Slices

### Slice A: Decision and schema

- Accept an ADR for the separate regulatory and possession lifecycles, event correction semantics, location privacy, and role visibility.
- Add migration, backfill, constraints, indexes, append-only triggers, and migration tests.
- Add domain types and read repositories for locations, current state, and timeline.

Exit gate: every existing firearm has an honest current projection; direct update/delete of event and audit rows fails at the database boundary.

### Slice B: Commands and lifecycle integration

- Implement location management and possession transition services.
- Integrate acquisition and disposition atomically.
- Add corrections, contact/location snapshots, optimistic concurrency, and chained audit writes.
- Add table-driven tests for the complete state matrix and rollback behavior.

Exit gate: no service path can change current possession without an immutable event and audit entry in the same transaction.

### Slice C: Collector interface

- Add location management, inventory filters, firearm current-state panel, movement form, and timeline.
- Extend dashboard and physical audit views.
- Add role redaction, CSRF/IDOR tests, keyboard coverage, and mobile browser coverage.

Exit gate: a collector can locate, move, send for service, consign, report missing, recover, and correct a firearm without modifying its A&D history.

### Slice D: Reports and operational hardening

- Add location-aware estate/insurance exports with explicit authorization and redaction defaults.
- Extend backup/restore reconciliation to possession projections and event hashes.
- Add large-tenant query tests and concurrent movement tests.
- Complete the location-data threat model and field-encryption decision.

Exit gate: exports, restores, and audit verification reproduce every current projection from immutable events without exposing precise locations to unauthorized roles.

## 12. Phase 2 Compliance Gate

Do not automatically equate possession events with A&D dispositions. Before enabling an FFL mode, obtain written review of at least these points:

- When gunsmith, consignment, off-premises storage, and return movements require A&D entries for each supported license type.
- Which locations qualify as licensed premises and how multiple premises or licenses are represented.
- Current theft/loss reporting deadlines, data requirements, retention, and the approved ATF Form 3310.11 revision.
- Whether a destroyed firearm remains in the bound book and what evidence is required.
- How corrections and late-entered events must appear in electronic exports and inspector views.

A stolen or lost firearm has no transferee, so JoeLog must not require a party name or recipient address merely because that status was selected. Phase 2 should add a dedicated immutable loss incident/report model with discovery time, last-known location, law-enforcement and ATF report references, filing status, form version, and retained report artifact. It should create a review task, not silently mark the firearm disposed.

After approval, version the policy by effective date, link compliance events to the relevant firearm record version and license, add licensed-premises validation, and create golden export/report fixtures. The product remains "compliance-ready" rather than "ATF compliant" until independent assessment passes.

## 13. Required Test Coverage

- Migration tests for clean databases, populated databases, backfill counts, foreign keys, and trigger enforcement.
- Table-driven unit tests for every allowed and rejected state transition and required field combination.
- Transaction tests proving failed event, projection, or audit writes leave no partial state.
- Acquisition and disposition tests proving both lifecycles advance atomically.
- Correction tests proving original possession events cannot be changed or deleted.
- Concurrent update tests proving stale expected versions return a conflict.
- Cross-tenant and IDOR tests for location, contact, event, and firearm IDs.
- Role tests for full detail, redacted detail, and denied access.
- Handler tests for validation, CSRF, Post/Redirect/Get, and HTMX responses.
- Browser accessibility tests for location management, movement, recovery, and timeline workflows on desktop and mobile.
- Export tests proving precise locations are absent by default and included only with explicit authorization.
- Reconciliation tests that rebuild every current projection from the immutable event stream and compare content hashes.
- Query-plan and latency tests using at least 10,000 firearm records and realistic event histories.

## 14. Definition of Done

Phase 1 is complete when:

- Every firearm has one current possession projection produced by an immutable event.
- Current possession can be rebuilt deterministically from the event stream.
- A&D versions remain unchanged by ordinary custody movements.
- Acquisition, disposition, movement, recovery, and correction are atomic with the hash-chained audit log.
- Database triggers reject event and audit updates/deletes.
- Role checks and export defaults protect precise firearm locations.
- Inventory, detail, dashboard, audit, estate, and insurance workflows expose consistent state.
- Migration, package, browser, accessibility, isolation, race, backup/restore, and large-query checks pass.
- Phase 2 features remain disabled until the documented compliance gate is satisfied.