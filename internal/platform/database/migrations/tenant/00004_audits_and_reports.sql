-- +goose Up
CREATE TABLE inventory_audits (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    book_id TEXT NOT NULL REFERENCES bound_books(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'completed')),
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_by_user_id TEXT,
    completed_at TEXT,
    CHECK (length(id) = 36),
    CHECK (length(display_name) BETWEEN 1 AND 120),
    CHECK (length(created_by_user_id) = 36),
    CHECK (completed_by_user_id IS NULL OR length(completed_by_user_id) = 36),
    CHECK ((status = 'open' AND completed_by_user_id IS NULL AND completed_at IS NULL) OR
           (status = 'completed' AND completed_by_user_id IS NOT NULL AND completed_at IS NOT NULL))
) STRICT;

CREATE INDEX inventory_audits_status_created ON inventory_audits (status, created_at DESC);

CREATE TABLE inventory_audit_items (
    audit_id TEXT NOT NULL REFERENCES inventory_audits(id) ON DELETE CASCADE,
    firearm_id TEXT NOT NULL REFERENCES firearm_records(id) ON DELETE RESTRICT,
    expected_version INTEGER NOT NULL CHECK (expected_version > 0),
    record_number INTEGER NOT NULL CHECK (record_number > 0),
    serial_number TEXT NOT NULL COLLATE NOCASE,
    manufacturer TEXT NOT NULL,
    model TEXT NOT NULL,
    result TEXT NOT NULL DEFAULT 'pending' CHECK (result IN ('pending', 'found', 'not_located')),
    note TEXT,
    checked_by_user_id TEXT,
    checked_at TEXT,
    PRIMARY KEY (audit_id, firearm_id),
    CHECK (length(serial_number) BETWEEN 1 AND 100),
    CHECK (length(manufacturer) BETWEEN 1 AND 120),
    CHECK (length(model) BETWEEN 1 AND 120),
    CHECK (note IS NULL OR length(note) <= 500),
    CHECK (checked_by_user_id IS NULL OR length(checked_by_user_id) = 36),
    CHECK ((result = 'pending' AND checked_by_user_id IS NULL AND checked_at IS NULL) OR
           (result != 'pending' AND checked_by_user_id IS NOT NULL AND checked_at IS NOT NULL))
) STRICT;

CREATE INDEX inventory_audit_items_result ON inventory_audit_items (audit_id, result, record_number);
CREATE INDEX inventory_audit_items_serial ON inventory_audit_items (audit_id, serial_number COLLATE NOCASE);

CREATE TABLE report_runs (
    id TEXT PRIMARY KEY,
    report_kind TEXT NOT NULL CHECK (report_kind IN ('bound_book', 'barcode_labels')),
    format TEXT NOT NULL CHECK (format IN ('pdf', 'csv', 'json', 'xml', 'atf_ascii')),
    format_version TEXT NOT NULL,
    book_id TEXT NOT NULL REFERENCES bound_books(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    requested_by_user_id TEXT NOT NULL,
    requested_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TEXT,
    completed_at TEXT,
    row_count INTEGER CHECK (row_count IS NULL OR row_count >= 0),
    content_type TEXT,
    filename TEXT,
    content BLOB,
    content_sha256 BLOB,
    last_error TEXT,
    CHECK (length(id) = 36),
    CHECK (length(format_version) BETWEEN 1 AND 64),
    CHECK (length(requested_by_user_id) = 36),
    CHECK ((status IN ('pending', 'running') AND completed_at IS NULL AND content IS NULL AND content_sha256 IS NULL) OR
           (status = 'completed' AND completed_at IS NOT NULL AND row_count IS NOT NULL AND content_type IS NOT NULL AND filename IS NOT NULL AND content IS NOT NULL AND length(content_sha256) = 32) OR
           (status = 'failed' AND completed_at IS NOT NULL AND last_error IS NOT NULL))
) STRICT;

CREATE INDEX report_runs_status_requested ON report_runs (status, requested_at);
CREATE INDEX report_runs_book_requested ON report_runs (book_id, requested_at DESC);

CREATE TABLE inspector_grants (
    id TEXT PRIMARY KEY,
    inspector_user_id TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(id) = 36),
    CHECK (length(inspector_user_id) = 36),
    CHECK (length(created_by_user_id) = 36),
    CHECK (unixepoch(expires_at) > unixepoch(starts_at))
) STRICT;

CREATE TABLE inspector_grant_books (
    grant_id TEXT NOT NULL REFERENCES inspector_grants(id) ON DELETE CASCADE,
    book_id TEXT NOT NULL REFERENCES bound_books(id) ON DELETE RESTRICT,
    PRIMARY KEY (grant_id, book_id)
) STRICT;

CREATE INDEX inspector_grants_active_user
    ON inspector_grants (inspector_user_id, starts_at, expires_at)
    WHERE revoked_at IS NULL;

-- +goose StatementBegin
CREATE TRIGGER completed_audit_items_prevent_update
BEFORE UPDATE ON inventory_audit_items
WHEN (SELECT status FROM inventory_audits WHERE id = OLD.audit_id) = 'completed'
BEGIN
    SELECT RAISE(ABORT, 'completed inventory audits are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER completed_audit_items_prevent_delete
BEFORE DELETE ON inventory_audit_items
WHEN (SELECT status FROM inventory_audits WHERE id = OLD.audit_id) = 'completed'
BEGIN
    SELECT RAISE(ABORT, 'completed inventory audits are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER completed_reports_prevent_update
BEFORE UPDATE ON report_runs
WHEN OLD.status = 'completed'
BEGIN
    SELECT RAISE(ABORT, 'completed report artifacts are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER completed_reports_prevent_delete
BEFORE DELETE ON report_runs
WHEN OLD.status = 'completed'
BEGIN
    SELECT RAISE(ABORT, 'completed report artifacts are immutable');
END;
-- +goose StatementEnd

-- +goose Down
DROP TABLE inspector_grant_books;
DROP TABLE inspector_grants;
DROP TABLE report_runs;
DROP TABLE inventory_audit_items;
DROP TABLE inventory_audits;