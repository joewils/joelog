-- +goose Up
CREATE TABLE mcp_notification_outbox (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    invitation_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    encrypted_payload BLOB,
    state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'pending',
    attempts INT UNSIGNED NOT NULL DEFAULT 0,
    available_at BIGINT UNSIGNED NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    delivered_at BIGINT UNSIGNED,
    PRIMARY KEY (id),
    UNIQUE KEY mcp_notification_invitation (organization_id, invitation_id),
    KEY mcp_notification_ready (state, available_at),
    CONSTRAINT mcp_notification_state CHECK (state IN ('pending', 'delivered', 'cancelled'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

-- +goose Down
DROP TABLE mcp_notification_outbox;
