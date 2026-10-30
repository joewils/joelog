-- +goose Up
CREATE TABLE mcp_mutation_confirmations (
    token_digest BINARY(32) NOT NULL,
    actor_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    operation VARCHAR(96) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    input_digest BINARY(32) NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    consumed_at BIGINT UNSIGNED,
    PRIMARY KEY (token_digest),
    KEY mcp_confirmation_expiry (expires_at),
    CONSTRAINT mcp_confirmation_actor_fk FOREIGN KEY (actor_user_id)
        REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

-- +goose Down
DROP TABLE mcp_mutation_confirmations;
