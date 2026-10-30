-- +goose Up
CREATE TABLE mcp_artifact_tickets (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    actor_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    grant_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    firearm_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    document_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    kind VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    filename VARCHAR(255) NOT NULL,
    content_type VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    byte_size BIGINT UNSIGNED NOT NULL,
    sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    staged_content LONGBLOB,
    committed BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    KEY mcp_artifact_tickets_expiry (expires_at),
    KEY mcp_artifact_tickets_owner (actor_user_id, grant_id, organization_id),
    CONSTRAINT mcp_artifact_ticket_kind CHECK (kind IN ('upload', 'download')),
    CONSTRAINT mcp_artifact_ticket_size CHECK (byte_size BETWEEN 1 AND 10485760)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

-- +goose Down
DROP TABLE mcp_artifact_tickets;
