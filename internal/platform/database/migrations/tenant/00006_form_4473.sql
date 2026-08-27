-- +goose Up
CREATE TABLE form_4473_definitions (
    version TEXT PRIMARY KEY,
    revision_date TEXT NOT NULL,
    approval_status TEXT NOT NULL CHECK (approval_status IN ('draft', 'approved', 'retired')),
    definition_json TEXT NOT NULL CHECK (json_valid(definition_json)),
    definition_sha256 BLOB NOT NULL CHECK (length(definition_sha256) = 32),
    effective_from TEXT,
    effective_until TEXT,
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(version) BETWEEN 1 AND 64),
    CHECK (revision_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    CHECK (length(created_by_user_id) = 36),
    CHECK (effective_from IS NULL OR effective_from GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    CHECK (effective_until IS NULL OR effective_until GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]')
) STRICT;

CREATE TABLE form_4473_records (
    id TEXT PRIMARY KEY,
    definition_version TEXT NOT NULL REFERENCES form_4473_definitions(version) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'transferee_certified', 'finalized', 'voided')),
    current_version INTEGER NOT NULL DEFAULT 1 CHECK (current_version > 0),
    transaction_number TEXT,
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    transferee_certified_at TEXT,
    finalized_at TEXT,
    voided_at TEXT,
    retention_until TEXT NOT NULL,
    CHECK (length(id) = 36),
    CHECK (transaction_number IS NULL OR length(transaction_number) <= 100),
    CHECK (length(created_by_user_id) = 36),
    CHECK (unixepoch(retention_until) > unixepoch(created_at)),
    CHECK ((status = 'draft' AND transferee_certified_at IS NULL AND finalized_at IS NULL AND voided_at IS NULL) OR
           (status = 'transferee_certified' AND transferee_certified_at IS NOT NULL AND finalized_at IS NULL AND voided_at IS NULL) OR
           (status = 'finalized' AND transferee_certified_at IS NOT NULL AND finalized_at IS NOT NULL AND voided_at IS NULL) OR
           (status = 'voided' AND voided_at IS NOT NULL))
) STRICT;

CREATE INDEX form_4473_records_status_created ON form_4473_records (status, created_at DESC);
CREATE INDEX form_4473_records_transaction ON form_4473_records (transaction_number) WHERE transaction_number IS NOT NULL;

CREATE TABLE form_4473_versions (
    form_id TEXT NOT NULL REFERENCES form_4473_records(id) ON DELETE RESTRICT,
    version INTEGER NOT NULL CHECK (version > 0),
    change_kind TEXT NOT NULL CHECK (change_kind IN ('created', 'draft_saved', 'correction')),
    correction_reason TEXT,
    response_ciphertext BLOB NOT NULL,
    response_nonce BLOB NOT NULL CHECK (length(response_nonce) = 12),
    response_sha256 BLOB NOT NULL CHECK (length(response_sha256) = 32),
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (form_id, version),
    CHECK (length(response_ciphertext) > 0),
    CHECK (length(created_by_user_id) = 36),
    CHECK ((version = 1 AND change_kind = 'created' AND correction_reason IS NULL) OR
           (version > 1 AND change_kind = 'draft_saved' AND correction_reason IS NULL) OR
           (version > 1 AND change_kind = 'correction' AND length(correction_reason) BETWEEN 3 AND 500))
) STRICT;

CREATE TABLE form_4473_firearms (
    form_id TEXT NOT NULL,
    form_version INTEGER NOT NULL,
    position INTEGER NOT NULL CHECK (position > 0),
    firearm_id TEXT NOT NULL REFERENCES firearm_records(id) ON DELETE RESTRICT,
    firearm_version INTEGER NOT NULL CHECK (firearm_version > 0),
    manufacturer TEXT NOT NULL,
    importer TEXT,
    model TEXT NOT NULL,
    serial_number TEXT NOT NULL COLLATE NOCASE,
    firearm_type TEXT NOT NULL,
    caliber TEXT NOT NULL,
    privately_made INTEGER NOT NULL DEFAULT 0 CHECK (privately_made IN (0, 1)),
    PRIMARY KEY (form_id, form_version, position),
    UNIQUE (form_id, form_version, firearm_id),
    FOREIGN KEY (form_id, form_version) REFERENCES form_4473_versions(form_id, version) ON DELETE RESTRICT,
    CHECK (length(manufacturer) BETWEEN 1 AND 120),
    CHECK (importer IS NULL OR length(importer) <= 120),
    CHECK (length(model) BETWEEN 1 AND 120),
    CHECK (length(serial_number) BETWEEN 1 AND 100),
    CHECK (length(firearm_type) BETWEEN 1 AND 80),
    CHECK (length(caliber) BETWEEN 1 AND 80)
) STRICT;

CREATE INDEX form_4473_firearms_firearm ON form_4473_firearms (firearm_id);

CREATE TABLE form_4473_signatures (
    id TEXT PRIMARY KEY,
    form_id TEXT NOT NULL,
    form_version INTEGER NOT NULL,
    signer_role TEXT NOT NULL CHECK (signer_role IN ('transferee', 'transferor', 'correction')),
    signer_name_ciphertext BLOB NOT NULL,
    signer_name_nonce BLOB NOT NULL CHECK (length(signer_name_nonce) = 12),
    attestation TEXT NOT NULL,
    signed_content_sha256 BLOB NOT NULL CHECK (length(signed_content_sha256) = 32),
    signed_by_user_id TEXT NOT NULL,
    signed_at TEXT NOT NULL,
    FOREIGN KEY (form_id, form_version) REFERENCES form_4473_versions(form_id, version) ON DELETE RESTRICT,
    CHECK (length(id) = 36),
    CHECK (length(signer_name_ciphertext) > 0),
    CHECK (length(attestation) BETWEEN 10 AND 1000),
    CHECK (length(signed_by_user_id) = 36),
    UNIQUE (form_id, form_version, signer_role)
) STRICT;

CREATE TABLE form_4473_nics_checks (
    id TEXT PRIMARY KEY,
    form_id TEXT NOT NULL REFERENCES form_4473_records(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'proceed', 'delayed', 'denied', 'cancelled', 'exempt')),
    transaction_number TEXT,
    contacted_at TEXT,
    response_at TEXT,
    transfer_allowed_at TEXT,
    additional_delay_received_at TEXT,
    under_21_no_response INTEGER NOT NULL DEFAULT 0 CHECK (under_21_no_response IN (0, 1)),
    exception_reason TEXT,
    recorded_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(id) = 36),
    CHECK (transaction_number IS NULL OR length(transaction_number) <= 100),
    CHECK (exception_reason IS NULL OR length(exception_reason) <= 500),
    CHECK (length(recorded_by_user_id) = 36)
) STRICT;

CREATE INDEX form_4473_nics_form_created ON form_4473_nics_checks (form_id, created_at DESC);

CREATE TABLE form_4473_document_links (
    form_id TEXT NOT NULL REFERENCES form_4473_records(id) ON DELETE RESTRICT,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE RESTRICT,
    linked_by_user_id TEXT NOT NULL,
    linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (form_id, document_id),
    CHECK (length(linked_by_user_id) = 36)
) STRICT;

-- +goose StatementBegin
CREATE TRIGGER form_4473_definitions_prevent_update
BEFORE UPDATE ON form_4473_definitions
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 definitions are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_definitions_prevent_delete
BEFORE DELETE ON form_4473_definitions
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 definitions cannot be deleted');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_records_protect_metadata
BEFORE UPDATE ON form_4473_records
WHEN NEW.id IS NOT OLD.id
  OR NEW.definition_version IS NOT OLD.definition_version
  OR NEW.transaction_number IS NOT OLD.transaction_number
  OR NEW.created_by_user_id IS NOT OLD.created_by_user_id
  OR NEW.created_at IS NOT OLD.created_at
  OR NEW.retention_until IS NOT OLD.retention_until
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 record metadata is immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_records_protect_lifecycle
BEFORE UPDATE ON form_4473_records
WHEN OLD.status = 'voided'
  OR (OLD.status = 'draft' AND NEW.status NOT IN ('draft', 'transferee_certified', 'voided'))
  OR (OLD.status = 'transferee_certified' AND NEW.status NOT IN ('transferee_certified', 'finalized', 'voided'))
  OR (OLD.status = 'finalized' AND NEW.status NOT IN ('finalized', 'voided'))
  OR NEW.current_version < OLD.current_version
BEGIN
    SELECT RAISE(ABORT, 'invalid Form 4473 lifecycle transition');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_records_prevent_delete
BEFORE DELETE ON form_4473_records
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 records cannot be deleted');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_versions_prevent_update
BEFORE UPDATE ON form_4473_versions
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 versions are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_versions_prevent_delete
BEFORE DELETE ON form_4473_versions
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 versions are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_firearms_prevent_update
BEFORE UPDATE ON form_4473_firearms
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 firearm snapshots are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_firearms_prevent_delete
BEFORE DELETE ON form_4473_firearms
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 firearm snapshots are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_signatures_prevent_update
BEFORE UPDATE ON form_4473_signatures
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 signatures are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_signatures_prevent_delete
BEFORE DELETE ON form_4473_signatures
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 signatures are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_nics_prevent_update
BEFORE UPDATE ON form_4473_nics_checks
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 NICS events are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_nics_prevent_delete
BEFORE DELETE ON form_4473_nics_checks
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 NICS events are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_document_links_prevent_update
BEFORE UPDATE ON form_4473_document_links
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 document links are immutable');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_document_links_prevent_delete
BEFORE DELETE ON form_4473_document_links
BEGIN
    SELECT RAISE(ABORT, 'Form 4473 document links are immutable');
END;
-- +goose StatementEnd

-- +goose Down
DROP TABLE form_4473_document_links;
DROP TABLE form_4473_nics_checks;
DROP TABLE form_4473_signatures;
DROP TABLE form_4473_firearms;
DROP TABLE form_4473_versions;
DROP TABLE form_4473_records;
DROP TABLE form_4473_definitions;