-- +goose Up
DROP TRIGGER documents_prevent_content_update;

ALTER TABLE documents
    DROP CONSTRAINT documents_scan_engine_length_check,
    DROP CONSTRAINT documents_scan_result_check,
    DROP COLUMN scan_engine,
    DROP COLUMN scan_result;

-- +goose StatementBegin
CREATE TRIGGER documents_prevent_content_update
BEFORE UPDATE ON documents
FOR EACH ROW
BEGIN
    IF NOT (NEW.organization_id <=> OLD.organization_id)
       OR NOT (NEW.id <=> OLD.id)
       OR NOT (NEW.firearm_id <=> OLD.firearm_id)
       OR NOT (NEW.original_filename <=> OLD.original_filename)
       OR NOT (NEW.content_type <=> OLD.content_type)
       OR NOT (NEW.byte_size <=> OLD.byte_size)
       OR NOT (NEW.content_sha256 <=> OLD.content_sha256)
       OR NOT (NEW.storage_key <=> OLD.storage_key)
       OR NOT (NEW.uploaded_by_user_id <=> OLD.uploaded_by_user_id)
       OR NOT (NEW.created_at <=> OLD.created_at)
       OR NOT (NEW.retention_until <=> OLD.retention_until) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'document content metadata is immutable';
    END IF;
END;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER documents_prevent_content_update;

ALTER TABLE documents
    ADD COLUMN scan_engine VARCHAR(120) NOT NULL DEFAULT 'legacy' AFTER storage_key,
    ADD COLUMN scan_result VARCHAR(16) NOT NULL DEFAULT 'clean' AFTER scan_engine,
    ADD CONSTRAINT documents_scan_engine_length_check CHECK (CHAR_LENGTH(scan_engine) BETWEEN 1 AND 120),
    ADD CONSTRAINT documents_scan_result_check CHECK (scan_result = 'clean');

-- +goose StatementBegin
CREATE TRIGGER documents_prevent_content_update
BEFORE UPDATE ON documents
FOR EACH ROW
BEGIN
    IF NOT (NEW.organization_id <=> OLD.organization_id)
       OR NOT (NEW.id <=> OLD.id)
       OR NOT (NEW.firearm_id <=> OLD.firearm_id)
       OR NOT (NEW.original_filename <=> OLD.original_filename)
       OR NOT (NEW.content_type <=> OLD.content_type)
       OR NOT (NEW.byte_size <=> OLD.byte_size)
       OR NOT (NEW.content_sha256 <=> OLD.content_sha256)
       OR NOT (NEW.storage_key <=> OLD.storage_key)
       OR NOT (NEW.scan_engine <=> OLD.scan_engine)
       OR NOT (NEW.scan_result <=> OLD.scan_result)
       OR NOT (NEW.uploaded_by_user_id <=> OLD.uploaded_by_user_id)
       OR NOT (NEW.created_at <=> OLD.created_at)
       OR NOT (NEW.retention_until <=> OLD.retention_until) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'document content metadata is immutable';
    END IF;
END;
-- +goose StatementEnd