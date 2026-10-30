-- +goose Up
CREATE TABLE mcp_oauth_grants (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    client_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    client_name VARCHAR(160) NOT NULL,
    scopes TEXT CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    organization_ids JSON NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    revoked_at BIGINT UNSIGNED,
    last_used_at BIGINT UNSIGNED,
    PRIMARY KEY (id),
    KEY mcp_oauth_grants_user_client (user_id, client_id, revoked_at, expires_at),
    CONSTRAINT mcp_oauth_grants_user_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT mcp_oauth_grants_expiry_check CHECK (expires_at > created_at)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

-- OAuth authorization codes, access tokens, and refresh tokens are indexed only
-- by SHA-256 digests. token_data contains protocol metadata, never credentials.
CREATE TABLE mcp_oauth_tokens (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    grant_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,
    code_digest BINARY(32),
    access_digest BINARY(32),
    refresh_digest BINARY(32),
    token_data JSON NOT NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    revoked_at BIGINT UNSIGNED,
    PRIMARY KEY (id),
    UNIQUE KEY mcp_oauth_tokens_code (code_digest),
    UNIQUE KEY mcp_oauth_tokens_access (access_digest),
    UNIQUE KEY mcp_oauth_tokens_refresh (refresh_digest),
    KEY mcp_oauth_tokens_grant (grant_id, revoked_at),
    KEY mcp_oauth_tokens_expiry (expires_at),
    CONSTRAINT mcp_oauth_tokens_one_credential_check CHECK (
        code_digest IS NOT NULL OR access_digest IS NOT NULL OR refresh_digest IS NOT NULL
    ),
    CONSTRAINT mcp_oauth_tokens_grant_fk FOREIGN KEY (grant_id)
        REFERENCES mcp_oauth_grants (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE mcp_mutation_receipts (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    actor_user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    organization_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    operation VARCHAR(96) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    idempotency_key VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    input_digest BINARY(32) NOT NULL,
    result_json JSON,
    state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    completed_at BIGINT UNSIGNED,
    PRIMARY KEY (id),
    UNIQUE KEY mcp_mutation_receipt_key (
        actor_user_id, organization_id, operation, idempotency_key
    ),
    KEY mcp_mutation_receipt_expiry (created_at),
    CONSTRAINT mcp_mutation_receipts_actor_fk FOREIGN KEY (actor_user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT mcp_mutation_receipt_state_check CHECK (state IN ('pending', 'completed', 'failed'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_bin;

-- +goose Down
DROP TABLE mcp_mutation_receipts;
DROP TABLE mcp_oauth_tokens;
DROP TABLE mcp_oauth_grants;
