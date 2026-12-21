# CAW Legacy Collection Migration Plan

Migrate every firearm record and every photograph from the legacy firearm
management system (`firearms.sqlite3`) into a new JoeLog collection named
**CAW**, using only the JoeLog MCP server (`https://www.joelog.com/mcp`).

| Item | Value |
|---|---|
| Source database | `/Users/joewils/Code/joeffl/firearms.sqlite3` (349 firearms — authoritative; the older copy in `~/Code/caw-firearms/` has only 150) |
| Source images | `/Users/joewils/caw-firearms/pilot_out_full/organized/**/[<view>_]IMG_####.HEIC` |
| Legacy displayed images (orientation/crop ground truth) | `/Users/joewils/Code/firearms.joecode.com/public/full/IMG_####.JPEG` (1,459, all 1028×771 landscape) |
| Supplementary metadata | `/Users/joewils/caw-firearms/pilot_out_full/firearms.json`, `per_image.json` |
| Target collection | New organization, display name **CAW**, slug `caw` |
| Acquisition contact | **Cliff Wilson** (person) |
| Storage location | **Harrison Ranch** (premises) |

## 1. Source inventory (verified 2026-12-21)

| Table | Rows | Migrate? |
|---|---:|---|
| `firearms` | 349 | Yes — one JoeLog firearm record each |
| `images` | 1,459 (1,456 assigned, 3 unassigned) | Yes — one JoeLog document each |
| `categories` | 4 (Handgun, Rifle, Shotgun, Accessory) | Mapped into `firearm_type` |
| `tags`, `firearm_tags` | 0 | Nothing to migrate |
| `users`, `invitations` | 3, 2 | **No** — legacy credentials are never migrated |

### Data quality findings

JoeLog requires serial number, manufacturer, model, caliber and firearm type on
every acquisition (`internal/inventory/records.go`, `normalizeAcquisitionSnapshot`).
The legacy data has large gaps:

| Field | Blank in legacy | Count |
|---|---|---:|
| `serial_number` | empty | 233 |
| `caliber` | empty | 172 |
| `model` | empty | 141 |
| `manufacturer` | empty | 61 |
| all four | empty | 48 |
| `category_id` | NULL | 18 |
| `notes` | present (no JoeLog field) | 332 |
| `title` | present | 1 |

- No duplicate non-empty serial numbers. Longest values fit JoeLog limits
  (serial ≤ 100, other fields ≤ 120).
- 242 Rifle, 89 Shotgun, 18 uncategorized; no Handgun/Accessory rows.
- 23 images are flagged `is_primary`; ordering is by `position`.
- 68 legacy records differ from `firearms.json` (manual edits made in the
  legacy UI). **The SQLite database wins**; `firearms.json` is only used for
  `inventory_tag` and a more specific `firearm_type` hint.

### Image mapping (verified)

- Legacy `images.original_filename` is `IMG_####.JPEG`; the local originals are
  `<view>_IMG_####.HEIC` (view ∈ overall/left/right/serial/markings/…).
- **All 1,459** legacy filenames have a local HEIC; no local HEIC is missing
  from the DB. Three **assigned** images exist only without a view prefix
  (`IMG_3896` — pilot firearm 84 — plus `IMG_4079`, `IMG_4080`, e.g. in
  `organized/UNASSIGNED/`); the resolver must accept `IMG_####.HEIC` and use
  view `unknown`.
- 1,339 stems appear in more than one `organized/REVIEW_*` folder (review
  duplicates). Resolve by **stem + legacy `firearm_id`**, never by folder.
  Copies are **not** all byte-identical: 91 stems have a newer copy whose
  EXIF orientation was reset to 1. Use the **newest copy** (by mtime); final
  orientation is decided separately (below).
- Every stored HEIC is 4032×3024 or 5712×4284 **landscape**; 1,722 carry an
  EXIF Orientation tag (3/6/8) that would display them portrait or upside
  down. All 1,459 legacy JPEGs are landscape with no Orientation tag.

### Image orientation and edits (tested 2026-12-21)

**All migrated images must be landscape.** A thumbnail comparison of every
assigned HEIC (raw stored pixels, at 0° and 180°) against its legacy JPEG gave:

| Class | Count | Legacy shows | Migration source |
|---|---:|---|---|
| Raw stored pixels (Orientation 1 or 6) | 1,271 | raw pixels | HEIC, Orientation tag ignored |
| Turned 180° (mostly Orientation 3/8; 3 reset-to-1 duplicates) | 84 | raw pixels rotated 180° | HEIC, rotated 180° |
| Manually rotated **and cropped** in the legacy app (mostly `IMG_3606`–`IMG_3835`, `IMG_4062`–`IMG_4068`) | 101 | custom crop | **Legacy JPEG as-is** (1028×771) — D15 |

Counts are from the Phase 0 run. Classes separate cleanly: every `raw` /
`rot180` image differs from its legacy JPEG by < 11 (other rotation ≥ 38),
and every `legacy_edit` image by ≥ 24.

Phase 0 recomputes this classification per image and stores it in the ledger;
the pilot verifies it visually.
- Firearm ↔ group cross-check: all 349 legacy firearms overlap a
  `firearms.json` group (322 exact file-set matches).
- 3 unassigned images (`IMG_4123`, `IMG_4227`, `IMG_4640`) have no firearm.
  JoeLog documents must attach to a firearm, so these require a decision (§3).

## 2. JoeLog constraints that shape the plan

| Constraint | Source | Impact |
|---|---|---|
| Uploads accept only PDF / JPEG / PNG, ≤ 10 MiB | `documents/service.go`, `mcpserver/artifacts.go` | HEIC → JPEG conversion required |
| Document uploads need **Collector** or **Collector Plus** | `entitlements/entitlements.go` | Plans are per user; Joe Wilson's account must be upgraded before the Phase 4 pilot uploads (done in Phase 1) |
| Storage: Collector 250 MiB, Collector Plus 10 GiB | same | Phase 0 measured 910 MiB (886 MiB JPEG + 24.5 MiB PDF; largest image 1.1 MiB) → **Collector Plus required** |
| `organization_create` does not add the collection to the current grant | `mcpserver/collaboration.go` | Re-consent (re-authorize) after creating CAW |
| Books require a license | `inventory/service.go` `CreateBook` | Create a `personal` license first |
| `inventory_acquire` requires `acquisition_contact_id`, `book_id`, date `YYYY-MM-DD` | `inventory/records.go` | Cliff Wilson contact + book before import |
| Contacts require address line 1, city, state, postal code | `inventory/contacts.go` | Cliff Wilson's address supplied (D1) |
| Per-collection budget 240 ops/min; reports 10/min; **per-user HTTP guard 120 requests/min** (fixed window, counts every `/mcp` call and artifact PUT from any of the user's clients) | `mcpserver/server.go`, `delegation/limits.go` | Throttle the importer to 100 requests/min (MCP calls + PUTs); wait out the window on HTTP 429 |
| Upload chunks are 256 KiB via MCP, or one bearer `PUT /mcp/artifacts/uploads/{ticket}` | `mcpserver/artifacts.go` | Use HTTP PUT from a script |
| Tickets expire after 5 minutes | `mcpserver/artifacts.go` | Prepare → PUT → commit immediately, per image |
| At most 4 uncommitted tickets per grant + collection; there is no discard tool, failed tickets only clear on expiry | `mcpserver/artifacts.go` `createArtifactTicket` | One upload in flight; after repeated failures wait ≥ 5 min before preparing again |
| Re-committing the same ticket returns the existing document; a new ticket always creates a new document | `mcpserver/artifacts.go` `commitArtifact` | Reconcile by `sha256` via `documents_list` before re-uploading (avoid duplicates) |
| Access tokens last 15 min; grants and refresh tokens 30 days | `delegation/oauth.go` | Importer refreshes tokens routinely; finish within 30 days of consent |
| `location_create` needs scope `locations:manage`; `organization_create` needs `organizations:create` | `mcpserver/mutations.go`, `mcpserver/collaboration.go` | Request these scopes for whichever client runs Phases 1–2 |
| `report_request` is limited to owner/admin | `mcpserver/transactions.go` | Run Phase 6 report as Joe Wilson (owner) |
| Writes need `idempotency_key`; reuse only with identical input | tool schemas | Deterministic keys per legacy row |
| `inventory_acquire`, `contact_create`, `location_create`, `book_create`, `license_create` are **not** consequential | `mcpserver/mutations.go` | No `prepare_confirmation` needed for the import path |
| Acquisition records are immutable snapshots; fixes are `inventory_correct` (consequential) | same | Get mapping right in a dry run first |

### Why a scripted MCP client (not chat tool calls)

~1,456 images ≈ 0.9 GB of JPEG would be ~1.2 GB of base64 (~3,700 chunk
calls) if pushed through chat-driven `documents_upload_chunk` calls — not
feasible. The import is
therefore executed by a **headless MCP client script** that speaks the same
JoeLog MCP endpoint, authenticates with OAuth 2.1 + PKCE (dynamic client
registration, `token_endpoint_auth_method=none`, loopback redirect), calls the
same MCP tools, and streams image bytes with the bearer-authenticated
`PUT /mcp/artifacts/uploads/{ticket}`. Interactive Copilot MCP calls are used
for setup checks and spot verification.

## 3. Decisions (approved 2026-12-21)

| # | Decision | Resolution |
|---|---|---|
| D1 | Cliff Wilson's address | 934 W. Lacrosse Ave, Coeur d'Alene, ID 83814, US |
| D2 | Harrison Ranch address and kind | `premises`, same address as D1, `contact_id` = Cliff Wilson |
| D3 | Placeholder for missing serials (233) | `NSN-CAW-<legacy_id>` zero-padded to 4 digits (e.g. `NSN-CAW-0084`) |
| D4 | Placeholder for missing manufacturer / model / caliber | `Unknown` |
| D5 | `firearm_type` source | Legacy category (`Rifle`/`Shotgun`); for the 18 uncategorized use the `firearms.json` hint normalized to `Rifle`/`Shotgun`, else `Unknown` |
| D6 | Acquisition date | Legacy `firearms.created_at` date (`YYYY-MM-DD`), converted from UTC (the legacy importer writes UTC) to `America/Denver` — 10 rows move to the previous day. These are legacy data-entry dates (only 9 distinct days, 2026-01-06 → 2026-11-24), not true acquisition dates; the Legacy record PDF states this |
| D7 | Purchase price | Omitted |
| D8 | Legacy notes / tag / legacy ID | One generated **"Legacy record" PDF** per firearm, uploaded as its first document: legacy fields, mapped JoeLog fields, placeholder/date notes, legacy notes, photo list. Subset-embedded Unicode fonts (macOS Arial Unicode / Arial Bold / Courier New) keep Cyrillic and symbol stamp transcriptions; fixed PDF dates make bytes reproducible |
| D9 | Image resolution | Longest side **2048 px**, JPEG quality 85 (`sips -Z 2048`); 886 MiB of images (Phase 0 measured) |
| D10 | 3 unassigned images (`IMG_4123`, `IMG_4227`, `IMG_4640`) | **Skip**; list in the migration report |
| D11 | Bound book | One `mixed` book "CAW Collection" under a `personal` license "CAW Personal Collection" |
| D12 | CAW time zone | `America/Denver` |
| D13 | Importer code location | Separate module `~/Code/caw-firearms/migrate/` |
| D14 | Image metadata | Strip GPS/location EXIF from every JPEG and force `Orientation=1` (`exiftool -gps:all= -Orientation#=1 -overwrite_original`) |
| D15 | Orientation and legacy edits | **Every image landscape.** HEIC raw pixels, rotated 180° where the legacy image is (`sips -r 180`); the 101 images hand-cropped in the legacy app use the legacy JPEG as-is (approved 2026-12-21) |

## 4. Field mapping

### Firearm → `inventory_acquire`

| JoeLog input | Source |
|---|---|
| `book_id` | CAW book (Phase 2) |
| `serial_number` | `firearms.serial_number` (trimmed, uppercased) or D3 placeholder |
| `manufacturer` | `firearms.manufacturer` or `Unknown` |
| `model` | `firearms.model` or `Unknown` |
| `caliber` | `firearms.caliber` or `Unknown` |
| `firearm_type` | D5 |
| `importer` | omitted |
| `acquisition_date` | D6 |
| `acquisition_contact_id` | Cliff Wilson |
| `initial_location_id` | Harrison Ranch |
| `purchase_price_cents` | omitted |
| `idempotency_key` | `caw-acquire-<legacy_id>` |

Records are acquired in ascending legacy `id` order so JoeLog record numbers
follow legacy order.

### Image → document

| JoeLog input | Source |
|---|---|
| `firearm_id` | JoeLog record ID from the ledger |
| `filename` | `<legacy_pos>_<view>_IMG_####.jpg` (e.g. `01_overall_IMG_3606.jpg`; primary image sorts first) |
| `content_type` | `image/jpeg` |
| `byte_size`, `sha256` | of the final JPEG (after D14) |
| bytes | `raw` / `rot180` class: `sips -s format jpeg -s formatOptions 85 -Z 2048 [-r 180]` from the newest HEIC copy (sips keeps stored pixels and does not apply the EXIF tag), then D14. `legacy_edit` class: copy of `public/full/IMG_####.JPEG`, then D14 |

Every output is landscape with `Orientation=1` (tested on each class:
`IMG_3903`, `IMG_4096`, `IMG_4206`, `IMG_4084`, `IMG_3896` all match the legacy
image).

Order per firearm: Legacy record PDF → primary image → remaining images by
`position`. `view` comes from `per_image.json` / the HEIC filename prefix.

## 5. Execution phases

### Phase 0 — Preparation (local, no JoeLog writes)

1. Freeze sources: copy `firearms.sqlite3` to
   `~/Code/caw-firearms/migrate/source/firearms.sqlite3`, record its SHA-256.
2. Build `manifest.sqlite3` (local ledger):
   - `meta(key, value)` — source path + SHA-256, settings
   - `firearms(legacy_id, payload_json, acquire_key, placeholders, joelog_record_id, status)`
   - `documents(legacy_firearm_id, doc_order, kind, legacy_image_id, stem, view, orientation_class, diff0, diff180, source_path, file_path, filename, content_type, sha256, bytes, joelog_document_id, status)` —
     `doc_order` 0 is the Legacy record PDF (`kind = legacy_pdf`), 1… are images.
   The tool refuses to rebuild the ledger once any JoeLog ID is recorded.
3. Resolve each assigned image stem (1,456) to the newest HEIC copy, accepting
   unprefixed `IMG_####.HEIC` (view `unknown`); fail loudly on any miss.
   Exclude the 3 unassigned images (D10).
4. Classify orientation (D15): compare 32×24 thumbnails of the raw HEIC at 0°
   and 180° with the legacy JPEG. Mean pixel diff < 25 and ≥ 10 apart from the
   other rotation → `raw` / `rot180`; otherwise → `legacy_edit`. Expect
   ≈ 1,271 / 84 / 101; list every `legacy_edit` and `rot180` stem in the report.
5. Produce JPEGs per §4 into `~/Code/caw-firearms/migrate/jpeg/`, apply D14,
   then verify every file is landscape, `Orientation=1`, no GPS, ≤ 10 MiB,
   and record size + SHA-256 (hash **after** D14).
6. Compute D6 dates. Legacy `created_at` is written in **UTC** by
   `firearms.joecode.com/protected/import/import_to_db.py`; converting to
   `America/Denver` moves 10 rows to the previous day.
7. Generate the 349 Legacy record PDFs (D8).
8. Report: total bytes (JPEGs **and** PDFs) vs. plan quota minus Joe Wilson's
   existing usage, placeholders applied, orientation classes, skipped images.

**Exit:** manifest complete, 0 missing images, every image landscape with no
GPS tags, total bytes ≈ 0.9 GB (< 10 GiB).

**Status: complete (2026-12-21).** `go run ./cmd/prepare` in
`~/Code/caw-firearms/migrate/` (≈ 1.5–3 min; deterministic — reruns produce
byte-identical JPEGs and PDFs). Results in `phase0_report.md`:

| Item | Result |
|---|---|
| Source SHA-256 | `195a364a8ebcd6c29687f47614d53cb176fab5ad384984b1b65143c70ad82f34` |
| Documents | 1,805 = 349 PDFs + 1,456 JPEGs; 3 unassigned images skipped |
| Bytes | 886 MiB images + 24.5 MiB PDFs = **910 MiB** (8.9 % of 10 GiB); largest image 1.1 MiB, largest PDF 78 KiB |
| Placeholders | serial 233, caliber 172, model 141, manufacturer 61, firearm_type 5 |
| Firearm types | Rifle 251, Shotgun 93, Unknown 5 (legacy 86, 146, 168, 265, 284) |
| D6 date shifts | 10 (legacy 22–30, 61) |
| Orientation | raw 1,271 / rot180 84 / legacy_edit 101 |

### Phase 1 — Create the CAW collection (interactive MCP)

All work is performed as **Joe Wilson** (user `01a0c046-77f9-72c0-9bd8-cdb407c55df4`,
MFA enabled), who becomes the CAW **owner**. Plans belong to the user account
and apply to every collection that user owns, so CAW inherits Joe Wilson's plan.
Joe Wilson must be on `collector_plus` before uploads.

1. `organization_create` — `{slug: "caw", display_name: "CAW", time_zone: "America/Denver"}`,
   key `caw-org-create`.
2. Ensure Joe Wilson's account is on **Collector Plus**, either through billing
   or, as the platform operator, from the admin console user page ("Assign
   plan") or with `joeffl-admin set-user-plan <joe-email> collector_plus
   --confirm '<reason>'`. The change is recorded in the platform audit.
3. Re-authorize the MCP connection and **tick CAW** on the consent screen.
4. `current_access` / `get_organization` — confirm CAW is present, role
   `owner`, plan `collector_plus`, status `active`.

**Status: complete (2026-12-21).** CAW organization ID
`01a29a5a-c3eb-720d-aa1e-b6c09b29d67f`; grant `01a29a65-ec42-7bc8-9cf3-d2c7cfe74293`
includes CAW with role `owner`, plan `collector_plus` (`active`) and all
scopes needed for Phases 2–6, including `locations:manage`.
Deviation: the collection time zone is `UTC`, not `America/Denver`. Nothing
exposes a time-zone update, and the time zone is only stored and displayed;
D6 acquisition dates are sent explicitly, so this does not affect the import.

### Phase 2 — Reference data (interactive MCP or script; requires `locations:manage`)

1. `contact_create` — `{contact_type: "person", display_name: "Cliff Wilson",
   address_line1: "934 W. Lacrosse Ave", city: "Coeur d'Alene", state_code: "ID",
   postal_code: "83814", country_code: "US"}`. Key `caw-contact-cliff-wilson`.
2. `location_create` — `{name: "Harrison Ranch", kind: "premises", contact_id: <Cliff>,
   address_line1: "934 W. Lacrosse Ave", city: "Coeur d'Alene", state_code: "ID",
   postal_code: "83814", country_code: "US"}`. Key `caw-location-harrison-ranch`.
3. `license_create` — `{display_name: "CAW Personal Collection", license_type: "personal"}`.
   Key `caw-license-personal`.
4. `book_create` — `{license_id, display_name: "CAW Collection", category: "mixed"}`.
   Key `caw-book-main`.
5. `contacts_list`, `locations_list`, `books_list` — record the IDs in the ledger.

**Status: complete (2026-12-21).** Creating the organization already set up a
personal license and a mixed book, so steps 3–4 reuse them and create no
duplicates.

| Item | Name | ID |
|---|---|---|
| Contact | Cliff Wilson | `01a29a67-6753-7768-b725-ae80137ce072` |
| Location | Harrison Ranch (`premises`) | `01a29a67-7ef8-780c-8045-5c7caff2ddd8` |
| License | Personal Collection (`personal`, auto-created) | `01a29a5a-c3fd-7b45-91f5-ea4492277b36` |
| Book | Personal Firearms (`mixed`, auto-created, next record #1) | `01a29a5a-c3fd-7b49-9cd3-c19a809b7d5c` |

These IDs, plus the organization ID, are stored in the `manifest.sqlite3`
`meta` table under the `joelog_*` keys. A `prepare` rerun rebuilds `meta`, so
re-insert them if that happens.

### Phase 3 — Importer dry run

The importer (Go, `github.com/modelcontextprotocol/go-sdk` — the SDK JoeLog
itself uses) supports:

- `--dry-run` — validate every payload locally against JoeLog rules (required
  fields, lengths, date format, content types, size) and print a diff table.
- `--limit N` / `--only <legacy_id>` — pilot subsets.
- OAuth: DCR with loopback redirect, PKCE S256, token cached in the macOS
  Keychain; scopes `identity:read organizations:read inventory:read inventory:write documents:read documents:upload locations:read`
  (`identity:read` for `current_access`, `locations:read` for the
  `locations_list` preflight). Access tokens last 15 minutes, so the client
  refreshes proactively before expiry. Refresh tokens rotate and a replayed
  one revokes the grant, so each refresh is attempted once and its result is
  saved before use.
- Throttle: ≤ 100 HTTP requests/min (MCP calls + upload PUTs), 1 in-flight upload; exponential back-off on
  `rate_limited` / `temporarily_unavailable` (`retryable: true`). Upload
  failures return the generic `document_unavailable`; after 3 consecutive
  failures pause ≥ 5 minutes so expired tickets free the 4-ticket budget.

**Status: complete (2026-12-21).** Importer `~/Code/caw-firearms/migrate/cmd/import`
(`go build -o bin/caw-import ./cmd/import`). `--dry-run` validates locally
and writes `phase3_dry_run.md`. `--auth-check` signs in and runs a read-only
preflight. Without either flag the importer runs Phases 4–5 (`--only`,
`--limit`). Results:

| Item | Result |
|---|---|
| Dry run | 349 firearms, 1,805 documents (349 PDFs + 1,456 images), 910.3 MiB — **0 errors, 0 warnings**, 0 fields JoeLog would normalize, 0 duplicate serials |
| Estimate | ≈ 5,764 HTTP requests (349 acquires + 3 per document) ≈ 58 min at 100/min |
| Auth check | Grant `01a29a77-43a9-7ac1-9b28-b97ba46cb4ec` ("CAW migration importer", CAW only, 7 scopes, expires 2027-01-20); preflight: owner, `collector_plus` active; book, contact and location found and active |
| Ledger | Ledger unchanged by the dry run; live runs add `documents.ticket_id` / `ticket_expires_at` for upload resume |

Also verified: the dry-run checks report deliberately broken rows (digest,
MIME sniff, blank field, missing meta ID, duplicate serial).

### Phase 4 — Pilot (5 firearms)

1. Run for 5 representative legacy IDs: fully populated (1), blank-serial (84),
   uncategorized (58), most images (225), notes-heavy (115 — longest notes),
   plus at least one firearm containing a `rot180` image and one containing a
   `legacy_edit` image (e.g. 1, which uses `IMG_3606`–`IMG_3610`).
2. Verify in JoeLog web UI and via `inventory_record`, `documents_list`.
3. Fix mapping if needed. Pilot records stay (they're real); corrections use
   `inventory_correct` with `prepare_confirmation`.

**Status: complete (2026-12-21).** The pilot ran legacy 1–12 (`--limit 12`)
instead of the representative IDs above, so record numbers keep following
legacy order (approved). Legacy 1–12 covers a fully populated record,
placeholders (7), and all three orientation classes (`legacy_edit` 1–11,
`raw` 11, `rot180` 12).

| Item | Result |
|---|---|
| Import | 12 acquired → records #1–12 in legacy order; 60 documents (12 PDFs + 48 images); 1 m 23 s |
| `--verify` | 12 firearms, 60 documents, **0 problems**: fields == mapped payload, version 1, Harrison Ranch, every document present by SHA-256 with ledger ID/filename/type/size, no duplicates |
| Book | `next_record_number` 13 (no gaps) |
| Finding | HTTP 429 from the per-user guard (120 req/min) at legacy 6; retries recovered with no duplicate. Importer now throttles PUTs too, defaults to 100 req/min and waits 65 s on 429 |

Mapping needed no fixes. Log: `work/pilot.log`; pre-pilot ledger backup:
`work/manifest.pre-pilot.sqlite3`.

### Phase 5 — Full import

For each legacy firearm in `id` order:

1. Skip if ledger already has `joelog_record_id`.
2. `inventory_acquire` with key `caw-acquire-<legacy_id>`; store record ID.
   - On a lost response, retrying the same key + identical input is safe.
3. For each document of that firearm (PDF, then images):
   1. `documents_prepare_upload` (`organization_id`, `firearm_id`, `filename`,
      `content_type`, `byte_size`, `sha256`) → `ticket_id`, `url`.
   2. `PUT <url>` with `Authorization: Bearer <token>` and the raw bytes.
   3. `documents_commit_upload` (`organization_id`, `ticket_id`) → document ID.
   4. Store document ID and SHA-256 in the ledger.
   5. On failure or lost response:
      - If the ticket is still valid, retry `PUT` / commit with the **same**
        ticket (re-commit returns the existing document).
      - Otherwise, `documents_list` for the firearm; if a document with the
        same `sha256` and filename exists, record it and move on.
      - Only then prepare a new ticket. Abandoned tickets are never discarded
        explicitly; they expire after 5 minutes.
4. On resume, run the same `documents_list` reconciliation for any ledger row
   left in an uncommitted state before uploading.

Estimated volume: 349 acquires + 1,805 documents (1,456 images + 349 PDFs) × 3
HTTP requests (prepare, PUT, commit) ≈ 5,764 requests → ~58 min at 100/min, plus upload transfer
time for ~0.9 GB.

The run is resumable at any point from the ledger.

### Phase 6 — Verification

| Check | Method | Expected |
|---|---|---|
| Firearm count | `inventory_search` (CAW, all pages) / `dashboard_stats` | 349 |
| Field fidelity | For each ledger row, `inventory_record` == mapped payload | 0 diffs |
| Location / custodian | `possession_state` sample | Harrison Ranch, in possession |
| Document count | `documents_list` per firearm | legacy image count + 1 PDF |
| Image integrity | ledger SHA-256 == JoeLog document SHA-256 | 1,456 images + 349 PDFs match |
| No duplicates | `documents_list` per firearm, group by `sha256` | 0 duplicate documents |
| Location privacy | `exiftool -gps:all` on 10 downloaded images | No GPS tags |
| Spot checks | `documents_prepare_download` + `documents_read_chunk` on 10 random images plus 5 `rot180` and 5 `legacy_edit` images; open locally | Landscape, matches legacy image |
| Bound book | `report_request` (owner/admin) / `report_generate` for the CAW book PDF | 349 entries |
| Audit trail | `audits_list` / `inventory_history` sample | Acquisition events present |

Produce `migration_report.md` in the migrate folder with counts, placeholders
applied, skipped items, and any failures.

### Phase 7 — Cleanup

- Revoke the importer's OAuth connection (`list_connections` →
  `connection_revoke`) or from **Account → Connections**.
- Archive the ledger, report and source DB hash; delete the converted JPEG
  cache once verification passes.
- Remove the untracked `firearms.sqlite3` from the JoeLog repo working tree
  (keep the frozen copy in the migrate folder).

## 6. Rollback

Acquisitions are immutable regulated records; there is no delete tool.

- **Before Phase 5:** nothing irreversible beyond the CAW collection and its
  reference data.
- **After a bad full import:** abandon the CAW collection (platform operator
  **suspends** it — there is no archive or delete) and re-run into a fresh
  collection, rather than mass-correcting. The abandoned collection's
  documents likely still count toward Joe Wilson's 10 GiB quota (≈ 1.8 GB
  total after a re-run). This is why Phases 3–4 exist.
- **Individual errors:** `inventory_correct` (with reason and
  `prepare_confirmation`); wrong images can be re-uploaded; disposal is never
  used for migration errors.

## 7. Risks

| Risk | Mitigation |
|---|---|
| Placeholder serials look like real serials | Distinct `NSN-CAW-` prefix; Legacy record PDF explains |
| Plan not upgraded before uploads → `plan_required` | Phase 1 gate checks `plan == collector_plus` |
| Storage overrun | Phase 0 total-bytes check (910 MiB vs. 10 GiB quota; the quota is shared across all of Joe Wilson's owned collections, so subtract existing usage) |
| Token expiry mid-run | Refresh-token flow; resumable ledger |
| Rate limiting | Client throttle (100 req/min incl. PUTs) + retry on `retryable` errors and HTTP 429; avoid heavy use of other JoeLog MCP clients during the run (shared per-user budget) |
| Wrong orientation or lost legacy crop | Per-image classification against legacy JPEGs (D15); output forced to landscape `Orientation=1`; pilot + Phase 6 spot checks per class |
| 101 `legacy_edit` images are lower resolution (1028×771) | Accepted (D15) — preserves the curated crop |
| Duplicate imports on retry | Deterministic idempotency keys + ledger skip |
| Duplicate documents after a lost commit response | Same-ticket retry, then `documents_list` SHA-256 reconciliation before any new ticket |
| Upload ticket budget exhausted (4 uncommitted) | Single in-flight upload; ≥ 5 min pause after repeated failures |
| GPS coordinates leak the storage address via photo EXIF | Strip GPS in Phase 0 (D14); verify in Phase 6 |
| Acquisition dates mistaken for real purchase dates | D6 documented in each Legacy record PDF |
