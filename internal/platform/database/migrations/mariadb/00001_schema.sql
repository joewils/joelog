-- +goose Up
CREATE TABLE users (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    email VARCHAR(320) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    display_name VARCHAR(160) NOT NULL,
    email_verified_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (id),
    UNIQUE KEY users_email_unique (email)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE organizations (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    slug VARCHAR(63) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    time_zone VARCHAR(64) NOT NULL DEFAULT 'UTC',
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    PRIMARY KEY (id),
    UNIQUE KEY organizations_slug_unique (slug),
    KEY organizations_status (status),
    CONSTRAINT organizations_slug_length_check CHECK (CHAR_LENGTH(slug) BETWEEN 3 AND 63),
    CONSTRAINT organizations_slug_lower_check CHECK (CAST(slug AS BINARY) = CAST(LOWER(slug) AS BINARY)),
    CONSTRAINT organizations_slug_format_check CHECK (slug REGEXP BINARY '^[a-z0-9-]+$'),
    CONSTRAINT organizations_status_check CHECK (status IN ('provisioning', 'active', 'failed'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE memberships (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    role VARCHAR(16) NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, user_id),
    KEY memberships_user (user_id, organization_id),
    CONSTRAINT memberships_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT memberships_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT memberships_role_check CHECK (role IN ('owner', 'admin', 'collaborator', 'guest', 'inspector'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE invitations (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    email VARCHAR(320) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    role VARCHAR(16) NOT NULL,
    token_digest BINARY(32) NOT NULL,
    invited_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    accepted_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    revoked_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    pending_email VARCHAR(320) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
        GENERATED ALWAYS AS (IF(accepted_at IS NULL AND revoked_at IS NULL, email, NULL)) PERSISTENT,
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY invitations_token_unique (organization_id, token_digest),
    UNIQUE KEY invitations_one_pending_email_per_organization (organization_id, pending_email),
    KEY invitations_token_lookup (token_digest),
    KEY invitations_inviter (invited_by_user_id),
    CONSTRAINT invitations_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT invitations_inviter_fk FOREIGN KEY (invited_by_user_id)
        REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT invitations_role_check CHECK (role IN ('admin', 'collaborator', 'guest', 'inspector')),
    CONSTRAINT invitations_expiry_check CHECK (
        CAST(REPLACE(REPLACE(expires_at, 'T', ' '), 'Z', '') AS DATETIME(6)) >
        CAST(REPLACE(REPLACE(created_at, 'T', ' '), 'Z', '') AS DATETIME(6))
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE custom_domains (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    hostname VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'pending_dns',
    verification_token_digest BINARY(32) NOT NULL,
    cname_target VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
    dns_verified_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    tls_activated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    last_checked_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    disabled_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY custom_domains_hostname_unique (organization_id, hostname),
    UNIQUE KEY custom_domains_token_unique (organization_id, verification_token_digest),
    UNIQUE KEY custom_domains_cname_unique (organization_id, cname_target),
    KEY custom_domains_hostname_lookup (hostname),
    KEY custom_domains_token_lookup (verification_token_digest),
    KEY custom_domains_cname_lookup (cname_target),
    CONSTRAINT custom_domains_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT custom_domains_status_check CHECK (status IN ('pending_dns', 'pending_tls', 'active', 'disabled')),
    CONSTRAINT custom_domains_hostname_lower_check CHECK (CAST(hostname AS BINARY) = CAST(LOWER(hostname) AS BINARY)),
    CONSTRAINT custom_domains_hostname_format_check CHECK (LOCATE(':', hostname) = 0 AND LOCATE('/', hostname) = 0)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE password_credentials (
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    password_hash VARCHAR(512) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    password_changed_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    created_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    PRIMARY KEY (user_id),
    CONSTRAINT password_credentials_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT password_credentials_hash_length_check CHECK (CHAR_LENGTH(password_hash) BETWEEN 40 AND 512)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE sessions (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_digest BINARY(32) NOT NULL,
    audience_host VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    last_seen_at BIGINT UNSIGNED,
    revoked_at BIGINT UNSIGNED,
    created_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    PRIMARY KEY (id),
    UNIQUE KEY sessions_token_unique (token_digest),
    KEY sessions_user_active (user_id, revoked_at, expires_at),
    KEY sessions_expiry (expires_at),
    CONSTRAINT sessions_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT sessions_audience_length_check CHECK (CHAR_LENGTH(audience_host) BETWEEN 1 AND 253),
    CONSTRAINT sessions_audience_lower_check CHECK (CAST(audience_host AS BINARY) = CAST(LOWER(audience_host) AS BINARY)),
    CONSTRAINT sessions_audience_format_check CHECK (LOCATE('/', audience_host) = 0),
    CONSTRAINT sessions_expiry_check CHECK (expires_at > created_at)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE email_verification_tokens (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_digest BINARY(32) NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    consumed_at BIGINT UNSIGNED,
    revoked_at BIGINT UNSIGNED,
    created_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    active_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin
        GENERATED ALWAYS AS (IF(consumed_at IS NULL AND revoked_at IS NULL, RTRIM(user_id), NULL)) PERSISTENT,
    PRIMARY KEY (id),
    UNIQUE KEY email_verification_token_unique (token_digest),
    UNIQUE KEY email_verification_one_active_per_user (active_user_id),
    KEY email_verification_user (user_id),
    CONSTRAINT email_verification_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT email_verification_expiry_check CHECK (expires_at > created_at)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE password_reset_tokens (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_digest BINARY(32) NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    consumed_at BIGINT UNSIGNED,
    revoked_at BIGINT UNSIGNED,
    created_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    active_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin
        GENERATED ALWAYS AS (IF(consumed_at IS NULL AND revoked_at IS NULL, RTRIM(user_id), NULL)) PERSISTENT,
    PRIMARY KEY (id),
    UNIQUE KEY password_reset_token_unique (token_digest),
    UNIQUE KEY password_reset_one_active_per_user (active_user_id),
    KEY password_reset_user (user_id),
    CONSTRAINT password_reset_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT password_reset_expiry_check CHECK (expires_at > created_at)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE mfa_methods (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    kind VARCHAR(16) NOT NULL,
    encrypted_secret BLOB NOT NULL,
    secret_nonce BINARY(12) NOT NULL,
    confirmed_at BIGINT UNSIGNED,
    created_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    updated_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    last_used_step BIGINT,
    PRIMARY KEY (id),
    UNIQUE KEY mfa_methods_user_unique (user_id),
    CONSTRAINT mfa_methods_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT mfa_methods_kind_check CHECK (kind = 'totp')
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE mfa_recovery_codes (
    method_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    code_digest BINARY(32) NOT NULL,
    used_at BIGINT UNSIGNED,
    created_at BIGINT UNSIGNED NOT NULL DEFAULT (UNIX_TIMESTAMP()),
    PRIMARY KEY (method_id, code_digest),
    CONSTRAINT mfa_recovery_codes_method_fk FOREIGN KEY (method_id)
        REFERENCES mfa_methods (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE audit_events (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    actor_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    action VARCHAR(191) NOT NULL,
    subject_type VARCHAR(120) NOT NULL,
    subject_id VARCHAR(255),
    payload JSON NOT NULL DEFAULT ('{}'),
    previous_hash BINARY(32),
    event_hash BINARY(32) NOT NULL,
    occurred_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    KEY audit_events_occurred_at (organization_id, occurred_at DESC, id DESC),
    KEY audit_events_hash (organization_id, event_hash),
    CONSTRAINT audit_events_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT audit_events_payload_check CHECK (JSON_VALID(payload))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE audit_chain_heads (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    last_event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    last_event_hash BINARY(32),
    version BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id),
    CONSTRAINT audit_chain_heads_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT audit_chain_heads_event_fk FOREIGN KEY (organization_id, last_event_id)
        REFERENCES audit_events (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT audit_chain_heads_pair_check CHECK (
        (last_event_id IS NULL AND last_event_hash IS NULL AND version = 0) OR
        (last_event_id IS NOT NULL AND last_event_hash IS NOT NULL AND version > 0)
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE jobs (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    kind VARCHAR(120) NOT NULL,
    payload JSON NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    attempts BIGINT UNSIGNED NOT NULL DEFAULT 0,
    available_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    locked_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    completed_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    last_error TEXT,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    KEY jobs_available (organization_id, status, available_at),
    CONSTRAINT jobs_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT jobs_payload_check CHECK (JSON_VALID(payload)),
    CONSTRAINT jobs_status_check CHECK (status IN ('pending', 'running', 'completed', 'failed'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE outbox_events (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    topic VARCHAR(191) NOT NULL,
    payload JSON NOT NULL,
    published_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    KEY outbox_events_unpublished (organization_id, published_at, created_at),
    CONSTRAINT outbox_events_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT outbox_events_payload_check CHECK (JSON_VALID(payload))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE licenses (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    license_number VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci,
    license_type VARCHAR(16) NOT NULL,
    expiration_date CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    premises_address TEXT,
    city VARCHAR(100),
    state_code CHAR(2) CHARACTER SET ascii COLLATE ascii_bin,
    postal_code VARCHAR(20),
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY licenses_number_unique (organization_id, license_number),
    KEY licenses_expiration_date (organization_id, expiration_date),
    CONSTRAINT licenses_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT licenses_type_check CHECK (license_type IN ('dealer', 'manufacturer', 'importer', 'collector', 'personal')),
    CONSTRAINT licenses_name_length_check CHECK (CHAR_LENGTH(display_name) BETWEEN 1 AND 120),
    CONSTRAINT licenses_number_length_check CHECK (license_number IS NULL OR CHAR_LENGTH(license_number) BETWEEN 3 AND 64),
    CONSTRAINT licenses_expiration_format_check CHECK (expiration_date IS NULL OR expiration_date REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE bound_books (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    license_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    category VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY bound_books_license_name_unique (organization_id, license_id, display_name),
    KEY bound_books_license_status (organization_id, license_id, status, display_name),
    CONSTRAINT bound_books_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT bound_books_license_fk FOREIGN KEY (organization_id, license_id)
        REFERENCES licenses (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT bound_books_category_check CHECK (category IN ('handgun', 'long_gun', 'nfa', 'mixed', 'custom')),
    CONSTRAINT bound_books_status_check CHECK (status IN ('active', 'closed')),
    CONSTRAINT bound_books_name_length_check CHECK (CHAR_LENGTH(display_name) BETWEEN 1 AND 120)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE book_sequences (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    book_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    next_record_number BIGINT UNSIGNED NOT NULL DEFAULT 1,
    PRIMARY KEY (organization_id, book_id),
    CONSTRAINT book_sequences_book_fk FOREIGN KEY (organization_id, book_id)
        REFERENCES bound_books (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT book_sequences_number_check CHECK (next_record_number > 0)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE contacts (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    contact_type VARCHAR(16) NOT NULL,
    display_name VARCHAR(160) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    ffl_number VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci,
    ffl_expiration_date CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    address_line1 VARCHAR(200) NOT NULL,
    address_line2 VARCHAR(200),
    city VARCHAR(100) NOT NULL,
    state_code CHAR(2) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    postal_code VARCHAR(20) NOT NULL,
    country_code CHAR(2) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'US',
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY contacts_ffl_number_unique (organization_id, ffl_number),
    KEY contacts_name (organization_id, display_name),
    KEY contacts_ffl_expiration (organization_id, ffl_expiration_date),
    CONSTRAINT contacts_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT contacts_type_check CHECK (contact_type IN ('person', 'business')),
    CONSTRAINT contacts_name_length_check CHECK (CHAR_LENGTH(display_name) BETWEEN 1 AND 160),
    CONSTRAINT contacts_ffl_length_check CHECK (ffl_number IS NULL OR CHAR_LENGTH(ffl_number) BETWEEN 3 AND 64),
    CONSTRAINT contacts_ffl_expiration_format_check CHECK (ffl_expiration_date IS NULL OR ffl_expiration_date REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    CONSTRAINT contacts_address1_length_check CHECK (CHAR_LENGTH(address_line1) BETWEEN 1 AND 200),
    CONSTRAINT contacts_address2_length_check CHECK (address_line2 IS NULL OR CHAR_LENGTH(address_line2) <= 200),
    CONSTRAINT contacts_city_length_check CHECK (CHAR_LENGTH(city) BETWEEN 1 AND 100),
    CONSTRAINT contacts_postal_length_check CHECK (CHAR_LENGTH(postal_code) BETWEEN 1 AND 20)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE managed_list_values (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    kind VARCHAR(24) NOT NULL,
    value VARCHAR(120) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    normalized_value VARCHAR(120) NOT NULL,
    active TINYINT UNSIGNED NOT NULL DEFAULT 1,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY managed_list_values_kind_unique (organization_id, kind, normalized_value),
    KEY managed_list_values_active (organization_id, kind, active, value),
    CONSTRAINT managed_list_values_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT managed_list_values_kind_check CHECK (kind IN ('manufacturer', 'importer', 'model', 'caliber', 'firearm_type')),
    CONSTRAINT managed_list_values_active_check CHECK (active IN (0, 1)),
    CONSTRAINT managed_list_values_value_length_check CHECK (CHAR_LENGTH(value) BETWEEN 1 AND 120),
    CONSTRAINT managed_list_values_normalized_length_check CHECK (CHAR_LENGTH(normalized_value) BETWEEN 1 AND 120)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE firearm_records (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    book_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    record_number BIGINT UNSIGNED NOT NULL,
    status VARCHAR(16) NOT NULL,
    current_version BIGINT UNSIGNED NOT NULL,
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY firearm_records_book_number_unique (organization_id, book_id, record_number),
    KEY firearm_records_status_book (organization_id, status, book_id, record_number DESC),
    CONSTRAINT firearm_records_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT firearm_records_book_fk FOREIGN KEY (organization_id, book_id)
        REFERENCES bound_books (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_records_status_check CHECK (status IN ('on_hand', 'disposed')),
    CONSTRAINT firearm_records_number_check CHECK (record_number > 0),
    CONSTRAINT firearm_records_version_check CHECK (current_version > 0)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE firearm_record_versions (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    version BIGINT UNSIGNED NOT NULL,
    change_kind VARCHAR(16) NOT NULL,
    change_reason VARCHAR(500),
    supersedes_version BIGINT UNSIGNED,
    serial_number VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    manufacturer VARCHAR(120) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    importer VARCHAR(120),
    model VARCHAR(120) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    caliber VARCHAR(80) NOT NULL,
    firearm_type VARCHAR(80) NOT NULL,
    acquisition_date CHAR(10) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    acquisition_contact_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    purchase_price_cents BIGINT,
    disposition_date CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    disposition_contact_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    sale_price_cents BIGINT,
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, firearm_id, version),
    KEY firearm_versions_serial (organization_id, serial_number),
    KEY firearm_versions_manufacturer (organization_id, manufacturer),
    KEY firearm_versions_model (organization_id, model),
    KEY firearm_versions_acquisition_date (organization_id, acquisition_date DESC),
    KEY firearm_versions_disposition_date (organization_id, disposition_date DESC),
    KEY firearm_versions_acquisition_contact (organization_id, acquisition_contact_id),
    KEY firearm_versions_disposition_contact (organization_id, disposition_contact_id),
    CONSTRAINT firearm_versions_firearm_fk FOREIGN KEY (organization_id, firearm_id)
        REFERENCES firearm_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_versions_acquisition_contact_fk FOREIGN KEY (organization_id, acquisition_contact_id)
        REFERENCES contacts (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_versions_disposition_contact_fk FOREIGN KEY (organization_id, disposition_contact_id)
        REFERENCES contacts (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_versions_version_check CHECK (version > 0),
    CONSTRAINT firearm_versions_kind_check CHECK (change_kind IN ('acquisition', 'disposition', 'correction')),
    CONSTRAINT firearm_versions_serial_length_check CHECK (CHAR_LENGTH(serial_number) BETWEEN 1 AND 100),
    CONSTRAINT firearm_versions_manufacturer_length_check CHECK (CHAR_LENGTH(manufacturer) BETWEEN 1 AND 120),
    CONSTRAINT firearm_versions_importer_length_check CHECK (importer IS NULL OR CHAR_LENGTH(importer) <= 120),
    CONSTRAINT firearm_versions_model_length_check CHECK (CHAR_LENGTH(model) BETWEEN 1 AND 120),
    CONSTRAINT firearm_versions_caliber_length_check CHECK (CHAR_LENGTH(caliber) BETWEEN 1 AND 80),
    CONSTRAINT firearm_versions_type_length_check CHECK (CHAR_LENGTH(firearm_type) BETWEEN 1 AND 80),
    CONSTRAINT firearm_versions_acquisition_format_check CHECK (acquisition_date REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    CONSTRAINT firearm_versions_disposition_format_check CHECK (disposition_date IS NULL OR disposition_date REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    CONSTRAINT firearm_versions_purchase_price_check CHECK (purchase_price_cents IS NULL OR purchase_price_cents >= 0),
    CONSTRAINT firearm_versions_sale_price_check CHECK (sale_price_cents IS NULL OR sale_price_cents >= 0),
    CONSTRAINT firearm_versions_disposition_check CHECK (
        (disposition_date IS NULL AND disposition_contact_id IS NULL AND sale_price_cents IS NULL) OR
        (disposition_date IS NOT NULL AND disposition_contact_id IS NOT NULL)
    ),
    CONSTRAINT firearm_versions_change_check CHECK (
        (version = 1 AND change_kind = 'acquisition' AND change_reason IS NULL AND supersedes_version IS NULL) OR
        (version > 1 AND change_kind = 'disposition' AND change_reason IS NULL AND supersedes_version = version - 1) OR
        (version > 1 AND change_kind = 'correction' AND CHAR_LENGTH(change_reason) BETWEEN 3 AND 500 AND supersedes_version = version - 1)
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE inventory_audits (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    book_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'open',
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    completed_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    completed_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    PRIMARY KEY (organization_id, id),
    KEY inventory_audits_status_created (organization_id, status, created_at DESC),
    KEY inventory_audits_book (organization_id, book_id),
    CONSTRAINT inventory_audits_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT inventory_audits_book_fk FOREIGN KEY (organization_id, book_id)
        REFERENCES bound_books (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT inventory_audits_status_check CHECK (status IN ('open', 'completed')),
    CONSTRAINT inventory_audits_name_length_check CHECK (CHAR_LENGTH(display_name) BETWEEN 1 AND 120),
    CONSTRAINT inventory_audits_completion_check CHECK (
        (status = 'open' AND completed_by_user_id IS NULL AND completed_at IS NULL) OR
        (status = 'completed' AND completed_by_user_id IS NOT NULL AND completed_at IS NOT NULL)
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE inventory_audit_items (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    audit_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expected_version BIGINT UNSIGNED NOT NULL,
    record_number BIGINT UNSIGNED NOT NULL,
    serial_number VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    manufacturer VARCHAR(120) NOT NULL,
    model VARCHAR(120) NOT NULL,
    result VARCHAR(16) NOT NULL DEFAULT 'pending',
    note VARCHAR(500),
    checked_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    checked_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    expected_possession_status VARCHAR(24) NOT NULL DEFAULT 'unknown',
    expected_location_path TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (organization_id, audit_id, firearm_id),
    KEY inventory_audit_items_result (organization_id, audit_id, result, record_number),
    KEY inventory_audit_items_serial (organization_id, audit_id, serial_number),
    KEY inventory_audit_items_firearm (organization_id, firearm_id),
    CONSTRAINT inventory_audit_items_audit_fk FOREIGN KEY (organization_id, audit_id)
        REFERENCES inventory_audits (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT inventory_audit_items_firearm_fk FOREIGN KEY (organization_id, firearm_id)
        REFERENCES firearm_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT inventory_audit_items_version_check CHECK (expected_version > 0),
    CONSTRAINT inventory_audit_items_record_check CHECK (record_number > 0),
    CONSTRAINT inventory_audit_items_result_check CHECK (result IN ('pending', 'found', 'not_located')),
    CONSTRAINT inventory_audit_items_serial_length_check CHECK (CHAR_LENGTH(serial_number) BETWEEN 1 AND 100),
    CONSTRAINT inventory_audit_items_manufacturer_length_check CHECK (CHAR_LENGTH(manufacturer) BETWEEN 1 AND 120),
    CONSTRAINT inventory_audit_items_model_length_check CHECK (CHAR_LENGTH(model) BETWEEN 1 AND 120),
    CONSTRAINT inventory_audit_items_note_length_check CHECK (note IS NULL OR CHAR_LENGTH(note) <= 500),
    CONSTRAINT inventory_audit_items_result_state_check CHECK (
        (result = 'pending' AND checked_by_user_id IS NULL AND checked_at IS NULL) OR
        (result <> 'pending' AND checked_by_user_id IS NOT NULL AND checked_at IS NOT NULL)
    ),
    CONSTRAINT inventory_audit_items_possession_check CHECK (
        expected_possession_status IN ('unknown', 'stored', 'in_transit', 'with_gunsmith', 'on_consignment', 'stolen', 'lost', 'destroyed', 'disposed')
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE report_runs (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    report_kind VARCHAR(32) NOT NULL,
    format VARCHAR(16) NOT NULL,
    format_version VARCHAR(64) NOT NULL,
    book_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    options_json JSON NOT NULL DEFAULT ('{}'),
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    requested_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    requested_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    started_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    completed_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    row_count BIGINT,
    content_type VARCHAR(255),
    filename VARCHAR(255),
    content LONGBLOB,
    content_sha256 BINARY(32),
    last_error TEXT,
    PRIMARY KEY (organization_id, id),
    KEY report_runs_status_requested (organization_id, status, requested_at),
    KEY report_runs_book_requested (organization_id, book_id, requested_at DESC),
    CONSTRAINT report_runs_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT report_runs_book_fk FOREIGN KEY (organization_id, book_id)
        REFERENCES bound_books (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT report_runs_options_check CHECK (JSON_VALID(options_json)),
    CONSTRAINT report_runs_kind_check CHECK (report_kind IN ('bound_book', 'barcode_labels', 'collection_inventory')),
    CONSTRAINT report_runs_format_check CHECK (format IN ('pdf', 'csv', 'json', 'xml', 'atf_ascii')),
    CONSTRAINT report_runs_status_check CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    CONSTRAINT report_runs_format_version_length_check CHECK (CHAR_LENGTH(format_version) BETWEEN 1 AND 64),
    CONSTRAINT report_runs_row_count_check CHECK (row_count IS NULL OR row_count >= 0),
    CONSTRAINT report_runs_state_check CHECK (
        (status IN ('pending', 'running') AND completed_at IS NULL AND content IS NULL AND content_sha256 IS NULL) OR
        (status = 'completed' AND completed_at IS NOT NULL AND row_count IS NOT NULL AND content_type IS NOT NULL AND filename IS NOT NULL AND content IS NOT NULL AND content_sha256 IS NOT NULL) OR
        (status = 'failed' AND completed_at IS NOT NULL AND last_error IS NOT NULL)
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE inspector_grants (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    inspector_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    starts_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    revoked_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    KEY inspector_grants_active_user (organization_id, inspector_user_id, revoked_at, starts_at, expires_at),
    CONSTRAINT inspector_grants_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT inspector_grants_expiry_check CHECK (
        CAST(REPLACE(REPLACE(expires_at, 'T', ' '), 'Z', '') AS DATETIME(6)) >
        CAST(REPLACE(REPLACE(starts_at, 'T', ' '), 'Z', '') AS DATETIME(6))
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE inspector_grant_books (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    grant_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    book_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (organization_id, grant_id, book_id),
    KEY inspector_grant_books_book (organization_id, book_id),
    CONSTRAINT inspector_grant_books_grant_fk FOREIGN KEY (organization_id, grant_id)
        REFERENCES inspector_grants (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT inspector_grant_books_book_fk FOREIGN KEY (organization_id, book_id)
        REFERENCES bound_books (organization_id, id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE documents (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    content_type VARCHAR(64) NOT NULL,
    byte_size BIGINT UNSIGNED NOT NULL,
    content_sha256 BINARY(32) NOT NULL,
    storage_key VARCHAR(255) NOT NULL,
    scan_engine VARCHAR(120) NOT NULL,
    scan_result VARCHAR(16) NOT NULL,
    uploaded_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    retention_until VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    deleted_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    deleted_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY documents_storage_key_unique (organization_id, storage_key),
    KEY documents_firearm_created (organization_id, firearm_id, created_at DESC),
    KEY documents_retention (organization_id, deleted_at, retention_until),
    CONSTRAINT documents_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT documents_firearm_fk FOREIGN KEY (organization_id, firearm_id)
        REFERENCES firearm_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT documents_content_type_check CHECK (content_type IN ('application/pdf', 'image/jpeg', 'image/png')),
    CONSTRAINT documents_byte_size_check CHECK (byte_size BETWEEN 1 AND 10485760),
    CONSTRAINT documents_filename_length_check CHECK (CHAR_LENGTH(original_filename) BETWEEN 1 AND 255),
    CONSTRAINT documents_storage_key_length_check CHECK (CHAR_LENGTH(storage_key) BETWEEN 1 AND 255),
    CONSTRAINT documents_scan_engine_length_check CHECK (CHAR_LENGTH(scan_engine) BETWEEN 1 AND 120),
    CONSTRAINT documents_scan_result_check CHECK (scan_result = 'clean'),
    CONSTRAINT documents_deletion_check CHECK (
        (deleted_at IS NULL AND deleted_by_user_id IS NULL) OR
        (deleted_at IS NOT NULL AND deleted_by_user_id IS NOT NULL)
    ),
    CONSTRAINT documents_retention_check CHECK (
        CAST(REPLACE(REPLACE(retention_until, 'T', ' '), 'Z', '') AS DATETIME(6)) >
        CAST(REPLACE(REPLACE(created_at, 'T', ' '), 'Z', '') AS DATETIME(6))
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE form_4473_definitions (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    version VARCHAR(64) NOT NULL,
    revision_date CHAR(10) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    approval_status VARCHAR(16) NOT NULL,
    definition_json JSON NOT NULL,
    definition_sha256 BINARY(32) NOT NULL,
    effective_from CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    effective_until CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, version),
    CONSTRAINT form_4473_definitions_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT form_4473_definitions_status_check CHECK (approval_status IN ('draft', 'approved', 'retired')),
    CONSTRAINT form_4473_definitions_json_check CHECK (JSON_VALID(definition_json)),
    CONSTRAINT form_4473_definitions_version_length_check CHECK (CHAR_LENGTH(version) BETWEEN 1 AND 64),
    CONSTRAINT form_4473_definitions_revision_format_check CHECK (revision_date REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    CONSTRAINT form_4473_definitions_effective_from_format_check CHECK (effective_from IS NULL OR effective_from REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    CONSTRAINT form_4473_definitions_effective_until_format_check CHECK (effective_until IS NULL OR effective_until REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE form_4473_records (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    definition_version VARCHAR(64) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'draft',
    current_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    transaction_number VARCHAR(100),
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    transferee_certified_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    finalized_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    voided_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    retention_until VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (organization_id, id),
    KEY form_4473_records_status_created (organization_id, status, created_at DESC),
    KEY form_4473_records_transaction (organization_id, transaction_number),
    KEY form_4473_records_definition (organization_id, definition_version),
    CONSTRAINT form_4473_records_definition_fk FOREIGN KEY (organization_id, definition_version)
        REFERENCES form_4473_definitions (organization_id, version) ON DELETE RESTRICT,
    CONSTRAINT form_4473_records_status_check CHECK (status IN ('draft', 'transferee_certified', 'finalized', 'voided')),
    CONSTRAINT form_4473_records_version_check CHECK (current_version > 0),
    CONSTRAINT form_4473_records_transaction_length_check CHECK (transaction_number IS NULL OR CHAR_LENGTH(transaction_number) <= 100),
    CONSTRAINT form_4473_records_retention_check CHECK (
        CAST(REPLACE(REPLACE(retention_until, 'T', ' '), 'Z', '') AS DATETIME(6)) >
        CAST(REPLACE(REPLACE(created_at, 'T', ' '), 'Z', '') AS DATETIME(6))
    ),
    CONSTRAINT form_4473_records_state_check CHECK (
        (status = 'draft' AND transferee_certified_at IS NULL AND finalized_at IS NULL AND voided_at IS NULL) OR
        (status = 'transferee_certified' AND transferee_certified_at IS NOT NULL AND finalized_at IS NULL AND voided_at IS NULL) OR
        (status = 'finalized' AND transferee_certified_at IS NOT NULL AND finalized_at IS NOT NULL AND voided_at IS NULL) OR
        (status = 'voided' AND voided_at IS NOT NULL)
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE form_4473_versions (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    form_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    version BIGINT UNSIGNED NOT NULL,
    change_kind VARCHAR(16) NOT NULL,
    correction_reason VARCHAR(500),
    response_ciphertext LONGBLOB NOT NULL,
    response_nonce BINARY(12) NOT NULL,
    response_sha256 BINARY(32) NOT NULL,
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, form_id, version),
    CONSTRAINT form_4473_versions_form_fk FOREIGN KEY (organization_id, form_id)
        REFERENCES form_4473_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT form_4473_versions_version_check CHECK (version > 0),
    CONSTRAINT form_4473_versions_kind_check CHECK (change_kind IN ('created', 'draft_saved', 'correction')),
    CONSTRAINT form_4473_versions_ciphertext_check CHECK (OCTET_LENGTH(response_ciphertext) > 0),
    CONSTRAINT form_4473_versions_change_check CHECK (
        (version = 1 AND change_kind = 'created' AND correction_reason IS NULL) OR
        (version > 1 AND change_kind = 'draft_saved' AND correction_reason IS NULL) OR
        (version > 1 AND change_kind = 'correction' AND CHAR_LENGTH(correction_reason) BETWEEN 3 AND 500)
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE form_4473_firearms (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    form_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    form_version BIGINT UNSIGNED NOT NULL,
    position BIGINT UNSIGNED NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_version BIGINT UNSIGNED NOT NULL,
    manufacturer VARCHAR(120) NOT NULL,
    importer VARCHAR(120),
    model VARCHAR(120) NOT NULL,
    serial_number VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    firearm_type VARCHAR(80) NOT NULL,
    caliber VARCHAR(80) NOT NULL,
    privately_made TINYINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (organization_id, form_id, form_version, position),
    UNIQUE KEY form_4473_firearms_firearm_unique (organization_id, form_id, form_version, firearm_id),
    KEY form_4473_firearms_firearm (organization_id, firearm_id),
    CONSTRAINT form_4473_firearms_version_fk FOREIGN KEY (organization_id, form_id, form_version)
        REFERENCES form_4473_versions (organization_id, form_id, version) ON DELETE RESTRICT,
    CONSTRAINT form_4473_firearms_firearm_fk FOREIGN KEY (organization_id, firearm_id)
        REFERENCES firearm_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT form_4473_firearms_position_check CHECK (position > 0),
    CONSTRAINT form_4473_firearms_version_check CHECK (firearm_version > 0),
    CONSTRAINT form_4473_firearms_manufacturer_length_check CHECK (CHAR_LENGTH(manufacturer) BETWEEN 1 AND 120),
    CONSTRAINT form_4473_firearms_importer_length_check CHECK (importer IS NULL OR CHAR_LENGTH(importer) <= 120),
    CONSTRAINT form_4473_firearms_model_length_check CHECK (CHAR_LENGTH(model) BETWEEN 1 AND 120),
    CONSTRAINT form_4473_firearms_serial_length_check CHECK (CHAR_LENGTH(serial_number) BETWEEN 1 AND 100),
    CONSTRAINT form_4473_firearms_type_length_check CHECK (CHAR_LENGTH(firearm_type) BETWEEN 1 AND 80),
    CONSTRAINT form_4473_firearms_caliber_length_check CHECK (CHAR_LENGTH(caliber) BETWEEN 1 AND 80),
    CONSTRAINT form_4473_firearms_private_check CHECK (privately_made IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE form_4473_signatures (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    form_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    form_version BIGINT UNSIGNED NOT NULL,
    signer_role VARCHAR(16) NOT NULL,
    signer_name_ciphertext BLOB NOT NULL,
    signer_name_nonce BINARY(12) NOT NULL,
    attestation VARCHAR(1000) NOT NULL,
    signed_content_sha256 BINARY(32) NOT NULL,
    signed_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    signed_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY form_4473_signatures_role_unique (organization_id, form_id, form_version, signer_role),
    CONSTRAINT form_4473_signatures_version_fk FOREIGN KEY (organization_id, form_id, form_version)
        REFERENCES form_4473_versions (organization_id, form_id, version) ON DELETE RESTRICT,
    CONSTRAINT form_4473_signatures_role_check CHECK (signer_role IN ('transferee', 'transferor', 'correction')),
    CONSTRAINT form_4473_signatures_name_check CHECK (OCTET_LENGTH(signer_name_ciphertext) > 0),
    CONSTRAINT form_4473_signatures_attestation_check CHECK (CHAR_LENGTH(attestation) BETWEEN 10 AND 1000)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE form_4473_nics_checks (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    form_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status VARCHAR(16) NOT NULL,
    transaction_number VARCHAR(100),
    contacted_at CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    response_at CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    transfer_allowed_at CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    additional_delay_received_at CHAR(10) CHARACTER SET ascii COLLATE ascii_bin,
    under_21_no_response TINYINT UNSIGNED NOT NULL DEFAULT 0,
    exception_reason VARCHAR(500),
    recorded_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    KEY form_4473_nics_form_created (organization_id, form_id, created_at DESC),
    CONSTRAINT form_4473_nics_form_fk FOREIGN KEY (organization_id, form_id)
        REFERENCES form_4473_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT form_4473_nics_status_check CHECK (status IN ('pending', 'proceed', 'delayed', 'denied', 'cancelled', 'exempt')),
    CONSTRAINT form_4473_nics_transaction_length_check CHECK (transaction_number IS NULL OR CHAR_LENGTH(transaction_number) <= 100),
    CONSTRAINT form_4473_nics_exception_length_check CHECK (exception_reason IS NULL OR CHAR_LENGTH(exception_reason) <= 500),
    CONSTRAINT form_4473_nics_under_21_check CHECK (under_21_no_response IN (0, 1)),
    CONSTRAINT form_4473_nics_contacted_format_check CHECK (contacted_at IS NULL OR contacted_at REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    CONSTRAINT form_4473_nics_response_format_check CHECK (response_at IS NULL OR response_at REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    CONSTRAINT form_4473_nics_transfer_format_check CHECK (transfer_allowed_at IS NULL OR transfer_allowed_at REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    CONSTRAINT form_4473_nics_delay_format_check CHECK (additional_delay_received_at IS NULL OR additional_delay_received_at REGEXP BINARY '^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE form_4473_document_links (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    form_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    document_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    linked_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    linked_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, form_id, document_id),
    KEY form_4473_document_links_document (organization_id, document_id),
    CONSTRAINT form_4473_document_links_form_fk FOREIGN KEY (organization_id, form_id)
        REFERENCES form_4473_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT form_4473_document_links_document_fk FOREIGN KEY (organization_id, document_id)
        REFERENCES documents (organization_id, id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE storage_locations (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    parent_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    name VARCHAR(160) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
    location_kind VARCHAR(16) NOT NULL,
    address_line1 VARCHAR(200),
    address_line2 VARCHAR(200),
    city VARCHAR(100),
    state_code CHAR(2) CHARACTER SET ascii COLLATE ascii_bin,
    postal_code VARCHAR(20),
    country_code CHAR(2) CHARACTER SET ascii COLLATE ascii_bin,
    license_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    contact_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    active TINYINT UNSIGNED NOT NULL DEFAULT 1,
    created_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    active_root_name VARCHAR(160) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
        GENERATED ALWAYS AS (IF(parent_id IS NULL AND active = 1, name, NULL)) PERSISTENT,
    active_child_name VARCHAR(160) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
        GENERATED ALWAYS AS (IF(parent_id IS NOT NULL AND active = 1, name, NULL)) PERSISTENT,
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY storage_locations_root_name (organization_id, active_root_name),
    UNIQUE KEY storage_locations_child_name (organization_id, parent_id, active_child_name),
    KEY storage_locations_parent_active_name (organization_id, parent_id, active, name),
    KEY storage_locations_license (organization_id, license_id),
    KEY storage_locations_contact (organization_id, contact_id),
    CONSTRAINT storage_locations_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT storage_locations_parent_fk FOREIGN KEY (organization_id, parent_id)
        REFERENCES storage_locations (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT storage_locations_license_fk FOREIGN KEY (organization_id, license_id)
        REFERENCES licenses (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT storage_locations_contact_fk FOREIGN KEY (organization_id, contact_id)
        REFERENCES contacts (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT storage_locations_kind_check CHECK (location_kind IN ('premises', 'container', 'position', 'mobile', 'external')),
    CONSTRAINT storage_locations_active_check CHECK (active IN (0, 1)),
    CONSTRAINT storage_locations_name_length_check CHECK (CHAR_LENGTH(name) BETWEEN 1 AND 160),
    CONSTRAINT storage_locations_hierarchy_check CHECK (
        (parent_id IS NULL AND location_kind IN ('premises', 'mobile', 'external')) OR
        (parent_id IS NOT NULL AND location_kind IN ('container', 'position'))
    ),
    CONSTRAINT storage_locations_address_check CHECK (
        (address_line1 IS NULL AND address_line2 IS NULL AND city IS NULL AND state_code IS NULL AND postal_code IS NULL AND country_code IS NULL) OR
        (address_line1 IS NOT NULL AND city IS NOT NULL AND state_code IS NOT NULL AND postal_code IS NOT NULL AND country_code IS NOT NULL)
    ),
    CONSTRAINT storage_locations_address1_length_check CHECK (address_line1 IS NULL OR CHAR_LENGTH(address_line1) BETWEEN 1 AND 200),
    CONSTRAINT storage_locations_address2_length_check CHECK (address_line2 IS NULL OR CHAR_LENGTH(address_line2) <= 200),
    CONSTRAINT storage_locations_city_length_check CHECK (city IS NULL OR CHAR_LENGTH(city) BETWEEN 1 AND 100),
    CONSTRAINT storage_locations_postal_length_check CHECK (postal_code IS NULL OR CHAR_LENGTH(postal_code) BETWEEN 1 AND 20)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE firearm_possession_events (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    event_type VARCHAR(32) NOT NULL,
    from_status VARCHAR(24),
    to_status VARCHAR(24) NOT NULL,
    from_location_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    to_location_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    custodian_contact_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    effective_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    recorded_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    performed_by_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    notes VARCHAR(1000),
    corrects_event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    party_name VARCHAR(160),
    party_address_line1 VARCHAR(200),
    party_address_line2 VARCHAR(200),
    party_city VARCHAR(100),
    party_state_code CHAR(2) CHARACTER SET ascii COLLATE ascii_bin,
    party_postal_code VARCHAR(20),
    party_country_code CHAR(2) CHARACTER SET ascii COLLATE ascii_bin,
    party_ffl_number VARCHAR(64),
    from_location_snapshot JSON NOT NULL DEFAULT ('{}'),
    to_location_snapshot JSON NOT NULL DEFAULT ('{}'),
    content_sha256 BINARY(32) NOT NULL,
    PRIMARY KEY (organization_id, id),
    UNIQUE KEY firearm_possession_events_id_firearm (organization_id, id, firearm_id),
    KEY firearm_possession_events_firearm_time (organization_id, firearm_id, effective_at DESC, recorded_at DESC, id),
    KEY firearm_possession_events_custodian_time (organization_id, custodian_contact_id, effective_at DESC),
    KEY firearm_possession_events_from_location (organization_id, from_location_id),
    KEY firearm_possession_events_to_location (organization_id, to_location_id),
    KEY firearm_possession_events_correction (organization_id, corrects_event_id),
    CONSTRAINT firearm_possession_events_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_events_firearm_fk FOREIGN KEY (organization_id, firearm_id)
        REFERENCES firearm_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_events_from_location_fk FOREIGN KEY (organization_id, from_location_id)
        REFERENCES storage_locations (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_events_to_location_fk FOREIGN KEY (organization_id, to_location_id)
        REFERENCES storage_locations (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_events_custodian_fk FOREIGN KEY (organization_id, custodian_contact_id)
        REFERENCES contacts (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_events_correction_fk FOREIGN KEY (organization_id, corrects_event_id)
        REFERENCES firearm_possession_events (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_events_type_check CHECK (event_type IN ('initialized', 'location_changed', 'departed', 'temporary_transfer', 'returned', 'loss_reported', 'recovered', 'destroyed', 'disposition_linked', 'correction')),
    CONSTRAINT firearm_possession_events_from_status_check CHECK (from_status IS NULL OR from_status IN ('unknown', 'stored', 'in_transit', 'with_gunsmith', 'on_consignment', 'stolen', 'lost', 'destroyed', 'disposed')),
    CONSTRAINT firearm_possession_events_to_status_check CHECK (to_status IN ('unknown', 'stored', 'in_transit', 'with_gunsmith', 'on_consignment', 'stolen', 'lost', 'destroyed', 'disposed')),
    CONSTRAINT firearm_possession_events_notes_check CHECK (notes IS NULL OR CHAR_LENGTH(notes) BETWEEN 1 AND 1000),
    CONSTRAINT firearm_possession_events_actor_check CHECK (performed_by_user_id IS NOT NULL OR event_type = 'initialized'),
    CONSTRAINT firearm_possession_events_correction_check CHECK (
        (event_type = 'correction' AND corrects_event_id IS NOT NULL) OR
        (event_type <> 'correction' AND corrects_event_id IS NULL)
    ),
    CONSTRAINT firearm_possession_events_party_name_check CHECK (party_name IS NULL OR CHAR_LENGTH(party_name) BETWEEN 1 AND 160),
    CONSTRAINT firearm_possession_events_from_snapshot_check CHECK (JSON_VALID(from_location_snapshot)),
    CONSTRAINT firearm_possession_events_to_snapshot_check CHECK (JSON_VALID(to_location_snapshot))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE firearm_possession_states (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status VARCHAR(24) NOT NULL,
    current_location_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    current_custodian_contact_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    last_event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    effective_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    version BIGINT UNSIGNED NOT NULL,
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, firearm_id),
    UNIQUE KEY firearm_possession_states_last_event (organization_id, last_event_id),
    KEY firearm_possession_states_status_firearm (organization_id, status, firearm_id),
    KEY firearm_possession_states_location_status (organization_id, current_location_id, status, firearm_id),
    KEY firearm_possession_states_custodian_status (organization_id, current_custodian_contact_id, status),
    CONSTRAINT firearm_possession_states_firearm_fk FOREIGN KEY (organization_id, firearm_id)
        REFERENCES firearm_records (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_states_location_fk FOREIGN KEY (organization_id, current_location_id)
        REFERENCES storage_locations (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_states_custodian_fk FOREIGN KEY (organization_id, current_custodian_contact_id)
        REFERENCES contacts (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_states_event_fk FOREIGN KEY (organization_id, last_event_id, firearm_id)
        REFERENCES firearm_possession_events (organization_id, id, firearm_id) ON DELETE RESTRICT,
    CONSTRAINT firearm_possession_states_status_check CHECK (status IN ('unknown', 'stored', 'in_transit', 'with_gunsmith', 'on_consignment', 'stolen', 'lost', 'destroyed', 'disposed')),
    CONSTRAINT firearm_possession_states_version_check CHECK (version > 0),
    CONSTRAINT firearm_possession_states_target_check CHECK (
        (status = 'stored' AND current_location_id IS NOT NULL AND current_custodian_contact_id IS NULL) OR
        (status IN ('with_gunsmith', 'on_consignment') AND current_custodian_contact_id IS NOT NULL) OR
        (status NOT IN ('stored', 'with_gunsmith', 'on_consignment') AND current_custodian_contact_id IS NULL)
    )
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

-- +goose StatementBegin
CREATE TRIGGER firearm_record_versions_prevent_update
BEFORE UPDATE ON firearm_record_versions
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'firearm record versions are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER firearm_record_versions_prevent_delete
BEFORE DELETE ON firearm_record_versions
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'firearm record versions are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER completed_audit_items_prevent_update
BEFORE UPDATE ON inventory_audit_items
FOR EACH ROW
BEGIN
    IF (SELECT status FROM inventory_audits WHERE organization_id = OLD.organization_id AND id = OLD.audit_id) = 'completed' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'completed inventory audits are immutable';
    END IF;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER completed_audit_items_prevent_delete
BEFORE DELETE ON inventory_audit_items
FOR EACH ROW
BEGIN
    IF (SELECT status FROM inventory_audits WHERE organization_id = OLD.organization_id AND id = OLD.audit_id) = 'completed' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'completed inventory audits are immutable';
    END IF;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER completed_reports_prevent_update
BEFORE UPDATE ON report_runs
FOR EACH ROW
BEGIN
    IF OLD.status = 'completed' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'completed report artifacts are immutable';
    END IF;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER completed_reports_prevent_delete
BEFORE DELETE ON report_runs
FOR EACH ROW
BEGIN
    IF OLD.status = 'completed' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'completed report artifacts are immutable';
    END IF;
END;
-- +goose StatementEnd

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

-- +goose StatementBegin
CREATE TRIGGER documents_prevent_early_deletion
BEFORE UPDATE ON documents
FOR EACH ROW
BEGIN
     IF OLD.deleted_at IS NULL
         AND NEW.deleted_at IS NOT NULL
         AND UTC_TIMESTAMP(6) < CAST(REPLACE(REPLACE(OLD.retention_until, 'T', ' '), 'Z', '') AS DATETIME(6)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'document retention period has not elapsed';
    END IF;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER documents_prevent_delete
BEFORE DELETE ON documents
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'document metadata cannot be deleted';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_definitions_prevent_update
BEFORE UPDATE ON form_4473_definitions
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 definitions are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_definitions_prevent_delete
BEFORE DELETE ON form_4473_definitions
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 definitions cannot be deleted';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_records_protect_metadata
BEFORE UPDATE ON form_4473_records
FOR EACH ROW
BEGIN
    IF NOT (NEW.organization_id <=> OLD.organization_id)
       OR NOT (NEW.id <=> OLD.id)
       OR NOT (NEW.definition_version <=> OLD.definition_version)
       OR NOT (NEW.transaction_number <=> OLD.transaction_number)
       OR NOT (NEW.created_by_user_id <=> OLD.created_by_user_id)
       OR NOT (NEW.created_at <=> OLD.created_at)
       OR NOT (NEW.retention_until <=> OLD.retention_until) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 record metadata is immutable';
    END IF;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_records_protect_lifecycle
BEFORE UPDATE ON form_4473_records
FOR EACH ROW
BEGIN
    IF OLD.status = 'voided'
       OR (OLD.status = 'draft' AND NEW.status NOT IN ('draft', 'transferee_certified', 'voided'))
       OR (OLD.status = 'transferee_certified' AND NEW.status NOT IN ('transferee_certified', 'finalized', 'voided'))
       OR (OLD.status = 'finalized' AND NEW.status NOT IN ('finalized', 'voided'))
       OR NEW.current_version < OLD.current_version THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'invalid Form 4473 lifecycle transition';
    END IF;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_records_prevent_delete
BEFORE DELETE ON form_4473_records
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 records cannot be deleted';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_versions_prevent_update
BEFORE UPDATE ON form_4473_versions
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 versions are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_versions_prevent_delete
BEFORE DELETE ON form_4473_versions
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 versions are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_firearms_prevent_update
BEFORE UPDATE ON form_4473_firearms
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 firearm snapshots are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_firearms_prevent_delete
BEFORE DELETE ON form_4473_firearms
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 firearm snapshots are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_signatures_prevent_update
BEFORE UPDATE ON form_4473_signatures
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 signatures are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_signatures_prevent_delete
BEFORE DELETE ON form_4473_signatures
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 signatures are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_nics_prevent_update
BEFORE UPDATE ON form_4473_nics_checks
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 NICS events are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_nics_prevent_delete
BEFORE DELETE ON form_4473_nics_checks
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 NICS events are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_document_links_prevent_update
BEFORE UPDATE ON form_4473_document_links
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 document links are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER form_4473_document_links_prevent_delete
BEFORE DELETE ON form_4473_document_links
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Form 4473 document links are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER firearm_possession_events_prevent_update
BEFORE UPDATE ON firearm_possession_events
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'firearm possession events are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER firearm_possession_events_prevent_delete
BEFORE DELETE ON firearm_possession_events
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'firearm possession events are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER audit_events_prevent_update
BEFORE UPDATE ON audit_events
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit events are immutable';
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER audit_events_prevent_delete
BEFORE DELETE ON audit_events
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit events are immutable';
END;
-- +goose StatementEnd

-- +goose Down
DROP TABLE firearm_possession_states;
DROP TABLE firearm_possession_events;
DROP TABLE storage_locations;
DROP TABLE form_4473_document_links;
DROP TABLE form_4473_nics_checks;
DROP TABLE form_4473_signatures;
DROP TABLE form_4473_firearms;
DROP TABLE form_4473_versions;
DROP TABLE form_4473_records;
DROP TABLE form_4473_definitions;
DROP TABLE documents;
DROP TABLE inspector_grant_books;
DROP TABLE inspector_grants;
DROP TABLE report_runs;
DROP TABLE inventory_audit_items;
DROP TABLE inventory_audits;
DROP TABLE firearm_record_versions;
DROP TABLE firearm_records;
DROP TABLE managed_list_values;
DROP TABLE contacts;
DROP TABLE book_sequences;
DROP TABLE bound_books;
DROP TABLE licenses;
DROP TABLE outbox_events;
DROP TABLE jobs;
DROP TABLE audit_chain_heads;
DROP TABLE audit_events;
DROP TABLE custom_domains;
DROP TABLE invitations;
DROP TABLE memberships;
DROP TABLE mfa_recovery_codes;
DROP TABLE mfa_methods;
DROP TABLE password_reset_tokens;
DROP TABLE email_verification_tokens;
DROP TABLE sessions;
DROP TABLE password_credentials;
DROP TABLE organizations;
DROP TABLE users;