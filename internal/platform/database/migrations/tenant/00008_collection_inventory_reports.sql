-- +goose Up
DROP TRIGGER completed_reports_prevent_update;
ALTER TABLE report_runs RENAME TO report_runs_v1;

CREATE TABLE report_runs (
    id TEXT PRIMARY KEY,
    report_kind TEXT NOT NULL CHECK (report_kind IN ('bound_book', 'barcode_labels', 'collection_inventory')),
    format TEXT NOT NULL CHECK (format IN ('pdf', 'csv', 'json', 'xml', 'atf_ascii')),
    format_version TEXT NOT NULL,
    book_id TEXT NOT NULL REFERENCES bound_books(id) ON DELETE RESTRICT,
    options_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(options_json)),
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

INSERT INTO report_runs (
    id, report_kind, format, format_version, book_id, status, requested_by_user_id,
    requested_at, started_at, completed_at, row_count, content_type, filename,
    content, content_sha256, last_error
)
SELECT id, report_kind, format, format_version, book_id, status, requested_by_user_id,
       requested_at, started_at, completed_at, row_count, content_type, filename,
       content, content_sha256, last_error
FROM report_runs_v1;

DROP TABLE report_runs_v1;
CREATE INDEX report_runs_status_requested ON report_runs (status, requested_at);
CREATE INDEX report_runs_book_requested ON report_runs (book_id, requested_at DESC);

-- +goose StatementBegin
CREATE TRIGGER completed_reports_prevent_update
BEFORE UPDATE ON report_runs
WHEN OLD.status = 'completed'
BEGIN
    SELECT RAISE(ABORT, 'completed report artifacts are immutable');
END;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER completed_reports_prevent_update;
ALTER TABLE report_runs RENAME TO report_runs_v2;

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

INSERT INTO report_runs (
    id, report_kind, format, format_version, book_id, status, requested_by_user_id,
    requested_at, started_at, completed_at, row_count, content_type, filename,
    content, content_sha256, last_error
)
SELECT id, report_kind, format, format_version, book_id, status, requested_by_user_id,
       requested_at, started_at, completed_at, row_count, content_type, filename,
       content, content_sha256, last_error
FROM report_runs_v2
WHERE report_kind IN ('bound_book', 'barcode_labels');

DROP TABLE report_runs_v2;
CREATE INDEX report_runs_status_requested ON report_runs (status, requested_at);
CREATE INDEX report_runs_book_requested ON report_runs (book_id, requested_at DESC);

-- +goose StatementBegin
CREATE TRIGGER completed_reports_prevent_update
BEFORE UPDATE ON report_runs
WHEN OLD.status = 'completed'
BEGIN
    SELECT RAISE(ABORT, 'completed report artifacts are immutable');
END;
-- +goose StatementEnd