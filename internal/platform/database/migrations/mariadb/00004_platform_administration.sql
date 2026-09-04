-- +goose Up
ALTER TABLE users
    ADD COLUMN status VARCHAR(16) NOT NULL DEFAULT 'active' AFTER display_name,
    ADD COLUMN suspended_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin AFTER email_verified_at,
    ADD COLUMN suspended_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin AFTER suspended_at,
    ADD COLUMN suspension_reason VARCHAR(500) AFTER suspended_by_user_id,
    ADD COLUMN version BIGINT UNSIGNED NOT NULL DEFAULT 1 AFTER suspension_reason,
    ADD KEY users_status (status, created_at),
    ADD CONSTRAINT users_status_check CHECK (status IN ('active', 'suspended')),
    ADD CONSTRAINT users_suspension_check CHECK (
        (status = 'active' AND suspended_at IS NULL AND suspended_by_user_id IS NULL AND suspension_reason IS NULL)
        OR
        (status = 'suspended' AND suspended_at IS NOT NULL AND suspension_reason IS NOT NULL AND CHAR_LENGTH(suspension_reason) BETWEEN 1 AND 500)
    ),
    ADD CONSTRAINT users_suspended_by_fk FOREIGN KEY (suspended_by_user_id)
        REFERENCES users (id) ON DELETE RESTRICT;

ALTER TABLE organizations
    DROP CONSTRAINT organizations_status_check,
    ADD COLUMN suspended_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin AFTER status,
    ADD COLUMN suspended_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin AFTER suspended_at,
    ADD COLUMN suspension_reason VARCHAR(500) AFTER suspended_by_user_id,
    ADD COLUMN version BIGINT UNSIGNED NOT NULL DEFAULT 1 AFTER suspension_reason,
    ADD CONSTRAINT organizations_status_check CHECK (status IN ('provisioning', 'active', 'failed', 'suspended')),
    ADD CONSTRAINT organizations_suspension_check CHECK (
        (status <> 'suspended' AND suspended_at IS NULL AND suspended_by_user_id IS NULL AND suspension_reason IS NULL)
        OR
        (status = 'suspended' AND suspended_at IS NOT NULL AND suspension_reason IS NOT NULL AND CHAR_LENGTH(suspension_reason) BETWEEN 1 AND 500)
    ),
    ADD CONSTRAINT organizations_suspended_by_fk FOREIGN KEY (suspended_by_user_id)
        REFERENCES users (id) ON DELETE RESTRICT;

CREATE TABLE platform_admin_grants (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    role VARCHAR(32) NOT NULL,
    grant_reason VARCHAR(500) NOT NULL,
    granted_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    granted_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    revoked_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    revoked_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    revoke_reason VARCHAR(500),
    version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    active_marker TINYINT UNSIGNED DEFAULT 1,
    PRIMARY KEY (id),
    UNIQUE KEY platform_admin_grants_active_user (user_id, active_marker),
    KEY platform_admin_grants_user_history (user_id, granted_at DESC),
    CONSTRAINT platform_admin_grants_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT platform_admin_grants_granted_by_fk FOREIGN KEY (granted_by_user_id)
        REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT platform_admin_grants_revoked_by_fk FOREIGN KEY (revoked_by_user_id)
        REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT platform_admin_grants_role_check CHECK (role IN ('superuser')),
    CONSTRAINT platform_admin_grants_grant_reason_check CHECK (CHAR_LENGTH(grant_reason) BETWEEN 1 AND 500),
    CONSTRAINT platform_admin_grants_revocation_check CHECK (
        (revoked_at IS NULL AND revoked_by_user_id IS NULL AND revoke_reason IS NULL AND active_marker = 1)
        OR
        (revoked_at IS NOT NULL AND revoke_reason IS NOT NULL AND CHAR_LENGTH(revoke_reason) BETWEEN 1 AND 500 AND active_marker IS NULL)
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE platform_admin_sessions (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_digest BINARY(32) NOT NULL,
    audience_host VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
    issued_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    last_seen_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    recently_authenticated_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    expires_at BIGINT UNSIGNED NOT NULL,
    revoked_at BIGINT UNSIGNED,
    PRIMARY KEY (id),
    UNIQUE KEY platform_admin_sessions_token (token_digest),
    KEY platform_admin_sessions_user_active (user_id, revoked_at, expires_at),
    KEY platform_admin_sessions_expiry (expires_at),
    CONSTRAINT platform_admin_sessions_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT platform_admin_sessions_audience_check CHECK (
        CHAR_LENGTH(audience_host) BETWEEN 1 AND 253
        AND CAST(audience_host AS BINARY) = CAST(LOWER(audience_host) AS BINARY)
        AND LOCATE('/', audience_host) = 0
    ),
    CONSTRAINT platform_admin_sessions_expiry_check CHECK (expires_at > issued_at)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE platform_audit_events (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    actor_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    action VARCHAR(191) NOT NULL,
    subject_type VARCHAR(120) NOT NULL,
    subject_id VARCHAR(255),
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    reason VARCHAR(500),
    request_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin,
    payload JSON NOT NULL DEFAULT ('{}'),
    previous_hash BINARY(32),
    event_hash BINARY(32) NOT NULL,
    occurred_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (id),
    KEY platform_audit_events_occurred (occurred_at DESC, id DESC),
    KEY platform_audit_events_subject (subject_type, subject_id, occurred_at DESC),
    KEY platform_audit_events_organization (organization_id, occurred_at DESC),
    CONSTRAINT platform_audit_events_actor_fk FOREIGN KEY (actor_user_id)
        REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT platform_audit_events_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT platform_audit_events_payload_check CHECK (JSON_VALID(payload)),
    CONSTRAINT platform_audit_events_reason_check CHECK (reason IS NULL OR CHAR_LENGTH(reason) BETWEEN 1 AND 500)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE platform_audit_chain_head (
    singleton_id TINYINT UNSIGNED NOT NULL,
    last_event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    last_event_hash BINARY(32),
    version BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (singleton_id),
    CONSTRAINT platform_audit_chain_singleton_check CHECK (singleton_id = 1),
    CONSTRAINT platform_audit_chain_event_fk FOREIGN KEY (last_event_id)
        REFERENCES platform_audit_events (id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO platform_audit_chain_head (singleton_id) VALUES (1);

-- +goose StatementBegin
CREATE TRIGGER platform_audit_events_no_update
BEFORE UPDATE ON platform_audit_events
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'platform audit events are append-only';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER platform_audit_events_no_delete
BEFORE DELETE ON platform_audit_events
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'platform audit events are append-only';
END;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER platform_audit_events_no_delete;
DROP TRIGGER platform_audit_events_no_update;
DROP TABLE platform_audit_chain_head;
DROP TABLE platform_audit_events;
DROP TABLE platform_admin_sessions;
DROP TABLE platform_admin_grants;

ALTER TABLE organizations
    DROP CONSTRAINT organizations_suspended_by_fk,
    DROP CONSTRAINT organizations_suspension_check,
    DROP CONSTRAINT organizations_status_check,
    DROP COLUMN version,
    DROP COLUMN suspension_reason,
    DROP COLUMN suspended_by_user_id,
    DROP COLUMN suspended_at,
    ADD CONSTRAINT organizations_status_check CHECK (status IN ('provisioning', 'active', 'failed'));

ALTER TABLE users
    DROP CONSTRAINT users_suspended_by_fk,
    DROP CONSTRAINT users_suspension_check,
    DROP CONSTRAINT users_status_check,
    DROP KEY users_status,
    DROP COLUMN version,
    DROP COLUMN suspension_reason,
    DROP COLUMN suspended_by_user_id,
    DROP COLUMN suspended_at,
    DROP COLUMN status;