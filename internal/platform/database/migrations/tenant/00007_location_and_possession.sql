-- +goose Up
CREATE TABLE storage_locations (
    id TEXT PRIMARY KEY,
    parent_id TEXT REFERENCES storage_locations(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    location_kind TEXT NOT NULL CHECK (location_kind IN ('premises', 'container', 'position', 'mobile', 'external')),
    address_line1 TEXT,
    address_line2 TEXT,
    city TEXT,
    state_code TEXT,
    postal_code TEXT,
    country_code TEXT,
    license_id TEXT REFERENCES licenses(id) ON DELETE RESTRICT,
    contact_id TEXT REFERENCES contacts(id) ON DELETE RESTRICT,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(id) = 36),
    CHECK (length(name) BETWEEN 1 AND 160),
    CHECK ((parent_id IS NULL AND location_kind IN ('premises', 'mobile', 'external')) OR
           (parent_id IS NOT NULL AND location_kind IN ('container', 'position'))),
    CHECK ((address_line1 IS NULL AND address_line2 IS NULL AND city IS NULL AND state_code IS NULL AND postal_code IS NULL AND country_code IS NULL) OR
           (address_line1 IS NOT NULL AND city IS NOT NULL AND length(state_code) = 2 AND postal_code IS NOT NULL AND length(country_code) = 2)),
    CHECK (address_line1 IS NULL OR length(address_line1) BETWEEN 1 AND 200),
    CHECK (address_line2 IS NULL OR length(address_line2) <= 200),
    CHECK (city IS NULL OR length(city) BETWEEN 1 AND 100),
    CHECK (postal_code IS NULL OR length(postal_code) BETWEEN 1 AND 20),
    CHECK (length(created_by_user_id) = 36)
) STRICT;

CREATE UNIQUE INDEX storage_locations_root_name
    ON storage_locations (name COLLATE NOCASE)
    WHERE parent_id IS NULL AND active = 1;
CREATE UNIQUE INDEX storage_locations_child_name
    ON storage_locations (parent_id, name COLLATE NOCASE)
    WHERE parent_id IS NOT NULL AND active = 1;
CREATE INDEX storage_locations_parent_active_name
    ON storage_locations (parent_id, active, name COLLATE NOCASE);

CREATE TABLE firearm_possession_events (
    id TEXT PRIMARY KEY,
    firearm_id TEXT NOT NULL REFERENCES firearm_records(id) ON DELETE RESTRICT,
    event_type TEXT NOT NULL CHECK (event_type IN ('initialized', 'location_changed', 'departed', 'temporary_transfer', 'returned', 'loss_reported', 'recovered', 'destroyed', 'disposition_linked', 'correction')),
    from_status TEXT CHECK (from_status IS NULL OR from_status IN ('unknown', 'stored', 'in_transit', 'with_gunsmith', 'on_consignment', 'stolen', 'lost', 'destroyed', 'disposed')),
    to_status TEXT NOT NULL CHECK (to_status IN ('unknown', 'stored', 'in_transit', 'with_gunsmith', 'on_consignment', 'stolen', 'lost', 'destroyed', 'disposed')),
    from_location_id TEXT REFERENCES storage_locations(id) ON DELETE RESTRICT,
    to_location_id TEXT REFERENCES storage_locations(id) ON DELETE RESTRICT,
    custodian_contact_id TEXT REFERENCES contacts(id) ON DELETE RESTRICT,
    effective_at TEXT NOT NULL,
    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    performed_by_user_id TEXT,
    notes TEXT,
    corrects_event_id TEXT REFERENCES firearm_possession_events(id) ON DELETE RESTRICT,
    party_name TEXT,
    party_address_line1 TEXT,
    party_address_line2 TEXT,
    party_city TEXT,
    party_state_code TEXT,
    party_postal_code TEXT,
    party_country_code TEXT,
    party_ffl_number TEXT,
    from_location_snapshot TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(from_location_snapshot)),
    to_location_snapshot TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(to_location_snapshot)),
    content_sha256 BLOB NOT NULL CHECK (length(content_sha256) = 32),
    CHECK (length(id) = 36),
    CHECK (notes IS NULL OR length(notes) BETWEEN 1 AND 1000),
    CHECK (performed_by_user_id IS NULL OR length(performed_by_user_id) = 36),
    CHECK (performed_by_user_id IS NOT NULL OR event_type = 'initialized'),
    CHECK ((event_type = 'correction' AND corrects_event_id IS NOT NULL) OR
           (event_type != 'correction' AND corrects_event_id IS NULL)),
    CHECK (party_name IS NULL OR length(party_name) BETWEEN 1 AND 160),
    UNIQUE (id, firearm_id)
) STRICT;

CREATE INDEX firearm_possession_events_firearm_time
    ON firearm_possession_events (firearm_id, effective_at DESC, recorded_at DESC, id);
CREATE INDEX firearm_possession_events_custodian_time
    ON firearm_possession_events (custodian_contact_id, effective_at DESC)
    WHERE custodian_contact_id IS NOT NULL;

CREATE TABLE firearm_possession_states (
    firearm_id TEXT PRIMARY KEY REFERENCES firearm_records(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (status IN ('unknown', 'stored', 'in_transit', 'with_gunsmith', 'on_consignment', 'stolen', 'lost', 'destroyed', 'disposed')),
    current_location_id TEXT REFERENCES storage_locations(id) ON DELETE RESTRICT,
    current_custodian_contact_id TEXT REFERENCES contacts(id) ON DELETE RESTRICT,
    last_event_id TEXT NOT NULL UNIQUE,
    effective_at TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (last_event_id, firearm_id) REFERENCES firearm_possession_events(id, firearm_id) ON DELETE RESTRICT,
    CHECK ((status = 'stored' AND current_location_id IS NOT NULL AND current_custodian_contact_id IS NULL) OR
           (status IN ('with_gunsmith', 'on_consignment') AND current_custodian_contact_id IS NOT NULL) OR
           (status NOT IN ('stored', 'with_gunsmith', 'on_consignment') AND current_custodian_contact_id IS NULL))
) STRICT;

CREATE INDEX firearm_possession_states_status_firearm
    ON firearm_possession_states (status, firearm_id);
CREATE INDEX firearm_possession_states_location_status_firearm
    ON firearm_possession_states (current_location_id, status, firearm_id);
CREATE INDEX firearm_possession_states_custodian_status
    ON firearm_possession_states (current_custodian_contact_id, status)
    WHERE current_custodian_contact_id IS NOT NULL;

ALTER TABLE inventory_audit_items
    ADD COLUMN expected_possession_status TEXT NOT NULL DEFAULT 'unknown'
    CHECK (expected_possession_status IN ('unknown', 'stored', 'in_transit', 'with_gunsmith', 'on_consignment', 'stolen', 'lost', 'destroyed', 'disposed'));
ALTER TABLE inventory_audit_items
    ADD COLUMN expected_location_path TEXT NOT NULL DEFAULT '';

WITH migration(value) AS (
    SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
)
INSERT INTO firearm_possession_events (
    id, firearm_id, event_type, to_status, effective_at, recorded_at,
    from_location_snapshot, to_location_snapshot, content_sha256
)
SELECT records.id, records.id, 'initialized',
       CASE records.status WHEN 'disposed' THEN 'disposed' ELSE 'unknown' END,
       migration.value, migration.value, '{}', '{}',
       joeffl_sha256(json_object(
           'id', records.id, 'firearm_id', records.id, 'event_type', 'initialized',
           'from_status', NULL,
           'to_status', CASE records.status WHEN 'disposed' THEN 'disposed' ELSE 'unknown' END,
           'effective_at', migration.value, 'recorded_at', migration.value,
           'performed_by_user_id', NULL
       ))
FROM firearm_records records, migration;

INSERT INTO firearm_possession_states (
    firearm_id, status, last_event_id, effective_at, version, updated_at
)
SELECT events.firearm_id, events.to_status, events.id, events.effective_at, 1, events.recorded_at
FROM firearm_possession_events events
WHERE events.event_type = 'initialized';

-- +goose StatementBegin
CREATE TRIGGER firearm_possession_events_prevent_update
BEFORE UPDATE ON firearm_possession_events
BEGIN
    SELECT RAISE(ABORT, 'firearm possession events are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER firearm_possession_events_prevent_delete
BEFORE DELETE ON firearm_possession_events
BEGIN
    SELECT RAISE(ABORT, 'firearm possession events are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER audit_events_prevent_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit events are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER audit_events_prevent_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit events are immutable');
END;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER audit_events_prevent_delete;
DROP TRIGGER audit_events_prevent_update;
DROP TRIGGER firearm_possession_events_prevent_delete;
DROP TRIGGER firearm_possession_events_prevent_update;
ALTER TABLE inventory_audit_items DROP COLUMN expected_location_path;
ALTER TABLE inventory_audit_items DROP COLUMN expected_possession_status;
DROP TABLE firearm_possession_states;
DROP TABLE firearm_possession_events;
DROP TABLE storage_locations;