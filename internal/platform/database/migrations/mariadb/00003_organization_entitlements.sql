-- +goose Up
CREATE TABLE organization_subscriptions (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    plan VARCHAR(32) NOT NULL DEFAULT 'starter',
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    current_period_end VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id),
    CONSTRAINT organization_subscriptions_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT organization_subscriptions_plan_check CHECK (plan IN ('starter', 'collector', 'collector_plus')),
    CONSTRAINT organization_subscriptions_status_check CHECK (status IN ('active', 'past_due', 'grace_period', 'canceled', 'expired'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE organization_usage (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lifetime_firearm_count BIGINT UNSIGNED NOT NULL DEFAULT 0,
    document_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
    reserved_document_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id),
    CONSTRAINT organization_usage_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE document_storage_reservations (
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    byte_size BIGINT UNSIGNED NOT NULL,
    expires_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at VARCHAR(35) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        DEFAULT (DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')),
    PRIMARY KEY (organization_id, id),
    KEY document_storage_reservations_expiry (organization_id, expires_at),
    CONSTRAINT document_storage_reservations_organization_fk FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT document_storage_reservations_size_check CHECK (byte_size > 0)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO organization_subscriptions (organization_id, plan, status)
SELECT id, 'starter', 'active'
FROM organizations;

INSERT INTO organization_usage (organization_id, lifetime_firearm_count, document_bytes)
SELECT organizations.id,
       (SELECT COUNT(*) FROM firearm_records WHERE firearm_records.organization_id = organizations.id),
       (SELECT COALESCE(SUM(byte_size), 0) FROM documents WHERE documents.organization_id = organizations.id)
FROM organizations;

-- +goose Down
DROP TABLE document_storage_reservations;
DROP TABLE organization_usage;
DROP TABLE organization_subscriptions;