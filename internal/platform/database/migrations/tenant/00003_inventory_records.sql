-- +goose Up
CREATE TABLE contacts (
    id TEXT PRIMARY KEY,
    contact_type TEXT NOT NULL CHECK (contact_type IN ('person', 'business')),
    display_name TEXT NOT NULL,
    ffl_number TEXT COLLATE NOCASE,
    ffl_expiration_date TEXT,
    address_line1 TEXT NOT NULL,
    address_line2 TEXT,
    city TEXT NOT NULL,
    state_code TEXT NOT NULL,
    postal_code TEXT NOT NULL,
    country_code TEXT NOT NULL DEFAULT 'US',
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(id) = 36),
    CHECK (length(display_name) BETWEEN 1 AND 160),
    CHECK (ffl_number IS NULL OR length(ffl_number) BETWEEN 3 AND 64),
    CHECK (ffl_expiration_date IS NULL OR ffl_expiration_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    CHECK (length(address_line1) BETWEEN 1 AND 200),
    CHECK (address_line2 IS NULL OR length(address_line2) <= 200),
    CHECK (length(city) BETWEEN 1 AND 100),
    CHECK (length(state_code) = 2),
    CHECK (length(postal_code) BETWEEN 1 AND 20),
    CHECK (length(country_code) = 2),
    CHECK (length(created_by_user_id) = 36)
) STRICT;

CREATE UNIQUE INDEX contacts_ffl_number_unique
    ON contacts (ffl_number)
    WHERE ffl_number IS NOT NULL;

CREATE INDEX contacts_name ON contacts (display_name COLLATE NOCASE);
CREATE INDEX contacts_ffl_expiration
    ON contacts (ffl_expiration_date)
    WHERE ffl_expiration_date IS NOT NULL;

CREATE TABLE managed_list_values (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('manufacturer', 'importer', 'model', 'caliber', 'firearm_type')),
    value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(id) = 36),
    CHECK (length(value) BETWEEN 1 AND 120),
    CHECK (length(normalized_value) BETWEEN 1 AND 120),
    UNIQUE (kind, normalized_value)
) STRICT;

CREATE INDEX managed_list_values_active ON managed_list_values (kind, active, value COLLATE NOCASE);

CREATE TABLE firearm_records (
    id TEXT PRIMARY KEY,
    book_id TEXT NOT NULL REFERENCES bound_books(id) ON DELETE RESTRICT,
    record_number INTEGER NOT NULL CHECK (record_number > 0),
    status TEXT NOT NULL CHECK (status IN ('on_hand', 'disposed')),
    current_version INTEGER NOT NULL CHECK (current_version > 0),
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(id) = 36),
    CHECK (length(created_by_user_id) = 36),
    UNIQUE (book_id, record_number)
) STRICT;

CREATE INDEX firearm_records_status_book ON firearm_records (status, book_id, record_number DESC);

CREATE TABLE firearm_record_versions (
    firearm_id TEXT NOT NULL REFERENCES firearm_records(id) ON DELETE RESTRICT,
    version INTEGER NOT NULL CHECK (version > 0),
    change_kind TEXT NOT NULL CHECK (change_kind IN ('acquisition', 'disposition', 'correction')),
    change_reason TEXT,
    supersedes_version INTEGER,
    serial_number TEXT NOT NULL COLLATE NOCASE,
    manufacturer TEXT NOT NULL,
    importer TEXT,
    model TEXT NOT NULL,
    caliber TEXT NOT NULL,
    firearm_type TEXT NOT NULL,
    acquisition_date TEXT NOT NULL,
    acquisition_contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE RESTRICT,
    purchase_price_cents INTEGER CHECK (purchase_price_cents IS NULL OR purchase_price_cents >= 0),
    disposition_date TEXT,
    disposition_contact_id TEXT REFERENCES contacts(id) ON DELETE RESTRICT,
    sale_price_cents INTEGER CHECK (sale_price_cents IS NULL OR sale_price_cents >= 0),
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (firearm_id, version),
    CHECK (length(serial_number) BETWEEN 1 AND 100),
    CHECK (length(manufacturer) BETWEEN 1 AND 120),
    CHECK (importer IS NULL OR length(importer) <= 120),
    CHECK (length(model) BETWEEN 1 AND 120),
    CHECK (length(caliber) BETWEEN 1 AND 80),
    CHECK (length(firearm_type) BETWEEN 1 AND 80),
    CHECK (acquisition_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    CHECK (disposition_date IS NULL OR disposition_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    CHECK ((disposition_date IS NULL AND disposition_contact_id IS NULL AND sale_price_cents IS NULL) OR
           (disposition_date IS NOT NULL AND disposition_contact_id IS NOT NULL)),
    CHECK ((version = 1 AND change_kind = 'acquisition' AND change_reason IS NULL AND supersedes_version IS NULL) OR
           (version > 1 AND change_kind = 'disposition' AND change_reason IS NULL AND supersedes_version = version - 1) OR
           (version > 1 AND change_kind = 'correction' AND length(change_reason) BETWEEN 3 AND 500 AND supersedes_version = version - 1)),
    CHECK (length(created_by_user_id) = 36)
) STRICT;

CREATE INDEX firearm_versions_serial ON firearm_record_versions (serial_number COLLATE NOCASE);
CREATE INDEX firearm_versions_manufacturer ON firearm_record_versions (manufacturer COLLATE NOCASE);
CREATE INDEX firearm_versions_model ON firearm_record_versions (model COLLATE NOCASE);
CREATE INDEX firearm_versions_acquisition_date ON firearm_record_versions (acquisition_date DESC);
CREATE INDEX firearm_versions_disposition_date ON firearm_record_versions (disposition_date DESC) WHERE disposition_date IS NOT NULL;

-- +goose StatementBegin
CREATE TRIGGER firearm_record_versions_prevent_update
BEFORE UPDATE ON firearm_record_versions
BEGIN
    SELECT RAISE(ABORT, 'firearm record versions are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER firearm_record_versions_prevent_delete
BEFORE DELETE ON firearm_record_versions
BEGIN
    SELECT RAISE(ABORT, 'firearm record versions are immutable');
END;
-- +goose StatementEnd

-- +goose Down
DROP TABLE firearm_record_versions;
DROP TABLE firearm_records;
DROP TABLE managed_list_values;
DROP TABLE contacts;