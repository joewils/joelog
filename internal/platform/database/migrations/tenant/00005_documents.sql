-- +goose Up
CREATE TABLE documents (
    id TEXT PRIMARY KEY,
    firearm_id TEXT NOT NULL REFERENCES firearm_records(id) ON DELETE RESTRICT,
    original_filename TEXT NOT NULL,
    content_type TEXT NOT NULL CHECK (content_type IN ('application/pdf', 'image/jpeg', 'image/png')),
    byte_size INTEGER NOT NULL CHECK (byte_size BETWEEN 1 AND 10485760),
    content_sha256 BLOB NOT NULL CHECK (length(content_sha256) = 32),
    storage_key TEXT NOT NULL UNIQUE,
    scan_engine TEXT NOT NULL,
    scan_result TEXT NOT NULL CHECK (scan_result = 'clean'),
    uploaded_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    retention_until TEXT NOT NULL,
    deleted_at TEXT,
    deleted_by_user_id TEXT,
    CHECK (length(id) = 36),
    CHECK (length(original_filename) BETWEEN 1 AND 255),
    CHECK (length(storage_key) BETWEEN 1 AND 255),
    CHECK (length(scan_engine) BETWEEN 1 AND 120),
    CHECK (length(uploaded_by_user_id) = 36),
    CHECK (deleted_by_user_id IS NULL OR length(deleted_by_user_id) = 36),
    CHECK ((deleted_at IS NULL AND deleted_by_user_id IS NULL) OR
           (deleted_at IS NOT NULL AND deleted_by_user_id IS NOT NULL)),
    CHECK (unixepoch(retention_until) > unixepoch(created_at))
) STRICT;

CREATE INDEX documents_firearm_created ON documents (firearm_id, created_at DESC);
CREATE INDEX documents_retention ON documents (retention_until) WHERE deleted_at IS NULL;

-- +goose StatementBegin
CREATE TRIGGER documents_prevent_content_update
BEFORE UPDATE ON documents
WHEN NEW.id != OLD.id
  OR NEW.firearm_id != OLD.firearm_id
  OR NEW.original_filename != OLD.original_filename
  OR NEW.content_type != OLD.content_type
  OR NEW.byte_size != OLD.byte_size
  OR NEW.content_sha256 != OLD.content_sha256
  OR NEW.storage_key != OLD.storage_key
  OR NEW.scan_engine != OLD.scan_engine
  OR NEW.scan_result != OLD.scan_result
  OR NEW.uploaded_by_user_id != OLD.uploaded_by_user_id
  OR NEW.created_at != OLD.created_at
  OR NEW.retention_until != OLD.retention_until
BEGIN
    SELECT RAISE(ABORT, 'document content metadata is immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER documents_prevent_early_deletion
BEFORE UPDATE OF deleted_at ON documents
WHEN OLD.deleted_at IS NULL
  AND NEW.deleted_at IS NOT NULL
  AND unixepoch('now') < unixepoch(OLD.retention_until)
BEGIN
    SELECT RAISE(ABORT, 'document retention period has not elapsed');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER documents_prevent_delete
BEFORE DELETE ON documents
BEGIN
    SELECT RAISE(ABORT, 'document metadata cannot be deleted');
END;
-- +goose StatementEnd

-- +goose Down
DROP TABLE documents;